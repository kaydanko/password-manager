package acousticalert

import (
	"bytes"
	"errors"
	"testing"
)

func TestCRC16X25CheckValue(t *testing.T) {
	t.Parallel()
	if got := CRC16X25([]byte("123456789")); got != 0x906e {
		t.Fatalf("CRC16X25(123456789) = %#04x, want 0x906e", got)
	}
}

func TestStuffOctetsLSBGolden(t *testing.T) {
	t.Parallel()
	got := stuffOctetsLSB([]byte{0xff, 0xff})
	want := bitsFromString(t, "1111101111101111101")
	if !bytes.Equal(got, want) {
		t.Fatalf("stuffed bits = %v, want %v", got, want)
	}
}

func TestFrameBitsGoldenAndFCSOrder(t *testing.T) {
	t.Parallel()
	record := testRecord(0x11)
	got, err := FrameBits(record)
	if err != nil {
		t.Fatalf("FrameBits: %v", err)
	}
	if len(got) > maxFrameBits {
		t.Fatalf("frame bits = %d, max %d", len(got), maxFrameBits)
	}
	wantFlag := bitsFromString(t, "01111110")
	if !bytes.Equal(got[:bitsPerByte], wantFlag) ||
		!bytes.Equal(got[len(got)-bitsPerByte:], wantFlag) {
		t.Fatalf("frame flags = %v / %v, want %v", got[:8], got[len(got)-8:], wantFlag)
	}

	unstuffed := unstuffForTest(t, got[bitsPerByte:len(got)-bitsPerByte])
	wantPayload := append([]byte(nil), record...)
	fcs := CRC16X25(record)
	wantPayload = append(wantPayload, byte(fcs), byte(fcs>>8))
	if !bytes.Equal(unstuffed, wantPayload) {
		t.Fatalf("unframed payload/FCS mismatch; FCS tail = %x, want %x", unstuffed[len(record):], wantPayload[len(record):])
	}
}

func TestFrameBitsRejectsMalformedRecords(t *testing.T) {
	t.Parallel()
	valid := testRecord(0x22)
	tests := []struct {
		name   string
		record []byte
		want   error
	}{
		{name: "nil", record: nil, want: ErrInvalidRecord},
		{name: "short", record: valid[:len(valid)-1], want: ErrInvalidRecord},
		{name: "oversize", record: append(append([]byte(nil), valid...), 0), want: ErrInvalidRecord},
		{name: "magic", record: replaceTestByte(valid, 0, 'X'), want: ErrInvalidRecord},
		{name: "PMA1 magic", record: replaceTestByte(valid, 3, '1'), want: ErrInvalidRecord},
		{name: "version", record: replaceTestByte(valid, 4, 1), want: ErrInvalidRecordVersion},
		{name: "sealed length", record: replaceTestByte(valid, 6, 89), want: ErrInvalidRecord},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			if _, err := FrameBits(test.record); !errors.Is(err, test.want) {
				t.Fatalf("FrameBits error = %v, want %v", err, test.want)
			}
		})
	}
}

func FuzzFrameBits(f *testing.F) {
	f.Add(testRecord(0x42))
	f.Add([]byte("PMA2"))
	f.Add([]byte("PMA1"))
	f.Fuzz(func(t *testing.T, record []byte) {
		bits, err := FrameBits(record)
		if err != nil {
			return
		}
		if len(bits) > maxFrameBits {
			t.Fatalf("valid frame exceeded bound: %d > %d", len(bits), maxFrameBits)
		}
		for index, bit := range bits {
			if bit > 1 {
				t.Fatalf("bit %d = %d", index, bit)
			}
		}
	})
}

func testRecord(seed byte) []byte {
	record := make([]byte, RecordLength)
	copy(record, "PMA2")
	record[4] = wireVersion
	record[5] = 0
	record[6] = sealedRecordLength
	for index := wireHeaderLength; index < len(record); index++ {
		record[index] = seed + byte(index-wireHeaderLength)
	}
	return record
}

func replaceTestByte(record []byte, index int, value byte) []byte {
	clone := append([]byte(nil), record...)
	clone[index] = value
	return clone
}

func bitsFromString(t *testing.T, value string) []byte {
	t.Helper()
	bits := make([]byte, len(value))
	for index := range value {
		switch value[index] {
		case '0':
		case '1':
			bits[index] = 1
		default:
			t.Fatalf("invalid golden bit %q", value[index])
		}
	}
	return bits
}

func unstuffForTest(t *testing.T, stuffed []byte) []byte {
	t.Helper()
	bits := make([]byte, 0, len(stuffed))
	ones := 0
	for index := 0; index < len(stuffed); index++ {
		bit := stuffed[index]
		bits = append(bits, bit)
		if bit == 0 {
			ones = 0
			continue
		}
		ones++
		if ones == 5 {
			index++
			if index >= len(stuffed) || stuffed[index] != 0 {
				t.Fatal("missing stuffed zero after five one bits")
			}
			ones = 0
		}
	}
	if len(bits)%bitsPerByte != 0 {
		t.Fatalf("unstuffed bit count = %d, want octets", len(bits))
	}
	octets := make([]byte, len(bits)/bitsPerByte)
	for index, bit := range bits {
		octets[index/bitsPerByte] |= bit << (index % bitsPerByte)
	}
	return octets
}
