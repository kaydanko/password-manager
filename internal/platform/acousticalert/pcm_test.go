package acousticalert

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math"
	"testing"
)

func TestGeneratePCMSampleCountAndGuard(t *testing.T) {
	t.Parallel()
	first := testRecord(0x10)
	second := testRecord(0x80)
	firstFrame, err := FrameBits(first)
	if err != nil {
		t.Fatalf("first FrameBits: %v", err)
	}
	secondFrame, err := FrameBits(second)
	if err != nil {
		t.Fatalf("second FrameBits: %v", err)
	}
	pcm, err := GeneratePCM(first, second)
	if err != nil {
		t.Fatalf("GeneratePCM: %v", err)
	}
	wantSamples := (PreambleFlagCount*bitsPerByte + len(firstFrame) + len(secondFrame)) * SamplesPerBit
	wantSamples += GuardSamples
	if got := len(pcm) / bytesPerSample; got != wantSamples {
		t.Fatalf("sample count = %d, want %d", got, wantSamples)
	}
	if len(pcm) > MaxPCMBytes {
		t.Fatalf("PCM bytes = %d, max %d", len(pcm), MaxPCMBytes)
	}

	guardStartSamples := (PreambleFlagCount*bitsPerByte + len(firstFrame)) * SamplesPerBit
	guard := pcm[guardStartSamples*bytesPerSample : (guardStartSamples+GuardSamples)*bytesPerSample]
	for index, value := range guard {
		if value != 0 {
			t.Fatalf("guard byte %d = %d, want silence", index, value)
		}
	}
}

func TestFSKToneFrequencies(t *testing.T) {
	t.Parallel()
	const bitCount = 120
	for _, test := range []struct {
		name      string
		bit       byte
		frequency int
	}{
		{name: "mark", bit: 1, frequency: MarkFrequency},
		{name: "space", bit: 0, frequency: SpaceFrequency},
	} {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			bits := make([]byte, bitCount)
			for index := range bits {
				bits[index] = test.bit
			}
			pcm := make([]byte, bitCount*SamplesPerBit*bytesPerSample)
			writer := pcmWriter{pcm: pcm}
			writer.appendBits(bits)
			samples := decodeSamples(pcm)
			crossings := zeroCrossings(samples)
			measured := float64(crossings*SampleRate) / (2 * float64(len(samples)))
			if math.Abs(measured-float64(test.frequency)) > 15 {
				t.Fatalf("measured frequency = %.1f Hz, want %d Hz", measured, test.frequency)
			}
		})
	}
}

func TestFSKPreservesPhaseAcrossFrequencyChange(t *testing.T) {
	t.Parallel()
	pcm := make([]byte, 2*SamplesPerBit*bytesPerSample)
	writer := pcmWriter{pcm: pcm}
	writer.appendBits([]byte{1, 0})
	samples := decodeSamples(pcm)

	phaseAtTransition := math.Mod(
		SamplesPerBit*2*math.Pi*float64(MarkFrequency)/SampleRate,
		2*math.Pi,
	)
	want := int16(math.Round(math.Sin(phaseAtTransition) * pcmAmplitude))
	if got := samples[SamplesPerBit]; got != want {
		t.Fatalf("first space sample = %d, want continuous-phase value %d", got, want)
	}
	if want == 0 {
		t.Fatal("test vector accidentally permits a phase reset")
	}
}

func TestGeneratePCMDeterministicVector(t *testing.T) {
	t.Parallel()
	pcm, err := GeneratePCM(testRecord(0x10), testRecord(0x80))
	if err != nil {
		t.Fatalf("GeneratePCM: %v", err)
	}
	digest := sha256.Sum256(pcm)
	const wantHex = "8fbf2c897a27f74e2ab4205a9cf889797ef199e9ae4de894e34e7b074550303f"
	if got := hex.EncodeToString(digest[:]); got != wantHex {
		t.Fatalf("PCM SHA-256 = %s, want %s", got, wantHex)
	}
}

func TestGeneratePCMRejectsInvalidAndOversizeInputs(t *testing.T) {
	t.Parallel()
	valid := testRecord(0x33)
	oversize := append(append([]byte(nil), valid...), make([]byte, MaxPCMBytes)...)
	tests := []struct {
		name    string
		records [][]byte
		want    error
	}{
		{name: "none", records: nil, want: ErrInvalidRecordCount},
		{name: "one", records: [][]byte{valid}, want: ErrInvalidRecordCount},
		{name: "three", records: [][]byte{valid, valid, valid}, want: ErrInvalidRecordCount},
		{name: "nil first", records: [][]byte{nil, valid}, want: ErrInvalidRecord},
		{name: "oversize", records: [][]byte{valid, oversize}, want: ErrInvalidRecord},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			if _, err := GeneratePCM(test.records...); !errors.Is(err, test.want) {
				t.Fatalf("GeneratePCM error = %v, want %v", err, test.want)
			}
		})
	}
}

func decodeSamples(pcm []byte) []int16 {
	samples := make([]int16, len(pcm)/bytesPerSample)
	for index := range samples {
		samples[index] = int16(binary.LittleEndian.Uint16(pcm[index*2 : index*2+2]))
	}
	return samples
}

func zeroCrossings(samples []int16) int {
	crossings := 0
	previousPositive := samples[0] >= 0
	for _, sample := range samples[1:] {
		positive := sample >= 0
		if positive != previousPositive {
			crossings++
		}
		previousPositive = positive
	}
	return crossings
}
