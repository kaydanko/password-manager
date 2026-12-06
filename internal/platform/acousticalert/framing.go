// Package acousticalert frames opaque encrypted PMA1 records and modulates
// them as deterministic FSK PCM. It deliberately has no knowledge of vaults,
// sessions, credentials, or the plaintext protected by the records.
package acousticalert

import (
	"encoding/binary"
	"errors"
)

const (
	// PMA1 version 1 has a fixed 7-byte header and a fixed 90-byte sealed box.
	RecordLength        = 97
	RequiredRecordCount = 2

	flagByte           = byte(0x7e)
	wireVersion        = byte(1)
	wireHeaderLength   = 7
	sealedRecordLength = 90
	fcsLength          = 2
	bitsPerByte        = 8

	frameDataBits = (RecordLength + fcsLength) * bitsPerByte
	// A zero is inserted after every run of five one bits. This is an upper
	// bound independent of record contents and is checked before allocation.
	maxStuffedFrameDataBits = frameDataBits + frameDataBits/5
	maxFrameBits            = bitsPerByte + maxStuffedFrameDataBits + bitsPerByte
)

var (
	ErrInvalidRecordCount   = errors.New("invalid acoustic alert record count")
	ErrInvalidRecord        = errors.New("invalid acoustic alert record")
	ErrInvalidRecordVersion = errors.New("unsupported acoustic alert record version")
)

var recordMagic = [4]byte{'P', 'M', 'A', '1'}

// CRC16X25 returns the RFC-1662 16-bit FCS value: reflected polynomial
// 0x8408, initial value 0xffff, and complemented result.
func CRC16X25(data []byte) uint16 {
	fcs := uint16(0xffff)
	for _, value := range data {
		fcs ^= uint16(value)
		for range 8 {
			if fcs&1 != 0 {
				fcs = fcs>>1 ^ 0x8408
			} else {
				fcs >>= 1
			}
		}
	}
	return ^fcs
}

// FrameBits wraps one exact PMA1 version 1 record in RFC-1662-style flags,
// appends the FCS low byte first, emits octets least-significant bit first,
// and inserts a zero after every run of five one bits between the flags.
func FrameBits(record []byte) ([]byte, error) {
	if err := validateRecord(record); err != nil {
		return nil, err
	}
	return frameValidatedRecord(record), nil
}

func validateRecords(records [][]byte) error {
	if len(records) != RequiredRecordCount {
		return ErrInvalidRecordCount
	}
	for _, record := range records {
		if err := validateRecord(record); err != nil {
			return err
		}
	}
	return nil
}

func validateRecord(record []byte) error {
	if len(record) != RecordLength {
		return ErrInvalidRecord
	}
	if record[0] != recordMagic[0] || record[1] != recordMagic[1] ||
		record[2] != recordMagic[2] || record[3] != recordMagic[3] {
		return ErrInvalidRecord
	}
	if record[4] != wireVersion {
		return ErrInvalidRecordVersion
	}
	if int(binary.BigEndian.Uint16(record[5:wireHeaderLength])) != sealedRecordLength {
		return ErrInvalidRecord
	}
	return nil
}

func frameValidatedRecord(record []byte) []byte {
	bits := make([]byte, 0, maxFrameBits)
	bits = appendByteLSB(bits, flagByte)

	fcs := CRC16X25(record)
	payload := [RecordLength + fcsLength]byte{}
	copy(payload[:], record)
	payload[RecordLength] = byte(fcs)
	payload[RecordLength+1] = byte(fcs >> 8)
	bits = append(bits, stuffOctetsLSB(payload[:])...)

	bits = appendByteLSB(bits, flagByte)
	return bits
}

func stuffOctetsLSB(octets []byte) []byte {
	bits := make([]byte, 0, len(octets)*bitsPerByte+len(octets)*bitsPerByte/5)
	ones := 0
	for _, value := range octets {
		for bitIndex := range bitsPerByte {
			bit := (value >> bitIndex) & 1
			bits = append(bits, bit)
			if bit == 0 {
				ones = 0
				continue
			}
			ones++
			if ones == 5 {
				bits = append(bits, 0)
				ones = 0
			}
		}
	}
	return bits
}

func appendByteLSB(bits []byte, value byte) []byte {
	for bitIndex := range bitsPerByte {
		bits = append(bits, (value>>bitIndex)&1)
	}
	return bits
}
