package storage

import "testing"

func FuzzParseContainer(f *testing.F) {
	valid := sealTestContainer(
		f,
		[]byte("fixed fuzz seed"),
		[]byte("fuzz password"),
	)
	f.Add(valid)
	f.Add([]byte{})
	f.Add([]byte(Magic))

	f.Fuzz(func(t *testing.T, encoded []byte) {
		_, _ = parseContainer(encoded)
	})
}

func FuzzOpen(f *testing.F) {
	password := []byte("fuzz password")
	valid := sealTestContainer(f, []byte("fixed fuzz seed"), password)
	f.Add(valid)
	f.Add([]byte{})
	f.Add([]byte(Magic))

	f.Fuzz(func(t *testing.T, encoded []byte) {
		_, _ = Open(encoded, password)
	})
}
