package acousticalert

import (
	"encoding/binary"
	"errors"
	"math"
)

const (
	SampleRate     = 48_000
	Baud           = 1_200
	MarkFrequency  = 1_300
	SpaceFrequency = 2_100
	SamplesPerBit  = SampleRate / Baud

	PreambleFlagCount = 16
	GuardMilliseconds = 20
	GuardSamples      = SampleRate * GuardMilliseconds / 1_000
	bytesPerSample    = 2
	pcmAmplitude      = 18_000

	maxToneBits   = PreambleFlagCount*bitsPerByte + RequiredRecordCount*maxFrameBits
	MaxPCMSamples = maxToneBits*SamplesPerBit + GuardSamples
	MaxPCMBytes   = MaxPCMSamples * bytesPerSample
)

var ErrPCMSize = errors.New("invalid acoustic alert PCM size")

// GeneratePCM validates exactly two fixed-length PMA2 records before making
// any frame or PCM allocation. The output is 48 kHz mono signed-int16LE: a
// flag preamble, COMPROMISE frame, a 20 ms silent guard, then the SOS frame.
func GeneratePCM(records ...[]byte) ([]byte, error) {
	if err := validateRecords(records); err != nil {
		return nil, err
	}

	first := frameValidatedRecord(records[0])
	second := frameValidatedRecord(records[1])
	toneBits := PreambleFlagCount*bitsPerByte + len(first) + len(second)
	if toneBits < 0 || toneBits > maxToneBits {
		return nil, ErrPCMSize
	}
	sampleCount := toneBits*SamplesPerBit + GuardSamples
	if sampleCount < GuardSamples || sampleCount > MaxPCMSamples ||
		sampleCount > int(^uint(0)>>1)/bytesPerSample {
		return nil, ErrPCMSize
	}

	pcm := make([]byte, sampleCount*bytesPerSample)
	writer := pcmWriter{pcm: pcm}
	for range PreambleFlagCount {
		writer.appendBits(flagBits[:])
	}
	writer.appendBits(first)
	writer.offset += GuardSamples * bytesPerSample
	writer.appendBits(second)
	if writer.offset != len(pcm) {
		return nil, ErrPCMSize
	}
	return pcm, nil
}

var flagBits = [bitsPerByte]byte{0, 1, 1, 1, 1, 1, 1, 0}

type pcmWriter struct {
	pcm    []byte
	offset int
	phase  float64
}

func (writer *pcmWriter) appendBits(bits []byte) {
	for _, bit := range bits {
		frequency := SpaceFrequency
		if bit == 1 {
			frequency = MarkFrequency
		}
		phaseStep := 2 * math.Pi * float64(frequency) / SampleRate
		for range SamplesPerBit {
			sample := int16(math.Round(math.Sin(writer.phase) * pcmAmplitude))
			binary.LittleEndian.PutUint16(
				writer.pcm[writer.offset:writer.offset+bytesPerSample],
				uint16(sample),
			)
			writer.offset += bytesPerSample
			writer.phase += phaseStep
			if writer.phase >= 2*math.Pi {
				writer.phase -= 2 * math.Pi
			}
		}
	}
}
