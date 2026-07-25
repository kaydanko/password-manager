package storage

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"testing"

	"passwordmanager/internal/cryptography"
)

func cheapTestParameters() cryptography.Argon2Parameters {
	return cryptography.Argon2Parameters{
		MemoryKiB:   cryptography.MinArgon2MemoryKiB,
		Iterations:  cryptography.MinArgon2Iterations,
		Parallelism: cryptography.MinArgon2Parallelism,
		SaltLength:  cryptography.MinArgon2SaltLength,
		KeyLength:   cryptography.XChaCha20Poly1305KeyLength,
	}
}

func sealTestContainer(t testing.TB, plaintext, password []byte) []byte {
	t.Helper()

	container, err := SealWithParameters(
		plaintext,
		password,
		cheapTestParameters(),
	)
	if err != nil {
		t.Fatalf("SealWithParameters: %v", err)
	}

	return container
}

func TestSealOpenRoundTrip(t *testing.T) {
	plaintext := []byte(`{"version":1,"credentials":[]}`)
	password := []byte("correct horse battery staple")

	container, err := Seal(plaintext, password)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	opened, err := Open(container, password)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	if !bytes.Equal(opened, plaintext) {
		t.Fatalf("Open() = %q, want %q", opened, plaintext)
	}
}

func TestOpenPMV1GoldenFixture(t *testing.T) {
	// This fixture was generated once by a standalone program that assembled
	// the PMV1 header directly, derived the key with argon2.IDKey (v1.3), and
	// encrypted with chacha20poly1305.NewX. Keeping only the resulting bytes
	// here ensures this compatibility test never calls the current Seal path.
	const (
		fixtureHex     = "504d56310101010000004c0000000002011020180000003e000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20212223242526276843ead280974038d16db8ae99be1712846ad6acf7a65f7672b1f6a02ca89966faccc617ad70303911848ec1bb3ee9f7b90a4df551f48623c256724c9c2c"
		masterPassword = "pmv1-golden-master-password"
		wantPlaintext  = `{"fixture":"PMV1","secret":"golden plaintext"}`
	)

	fixture, err := hex.DecodeString(fixtureHex)
	if err != nil {
		t.Fatalf("decode hard-coded PMV1 fixture: %v", err)
	}
	if fixture[4] != FormatVersion || fixture[5] != kdfArgon2idV13 {
		t.Fatalf(
			"fixture format/KDF IDs = %d/%d, want %d/%d",
			fixture[4],
			fixture[5],
			FormatVersion,
			kdfArgon2idV13,
		)
	}
	if memory := binary.BigEndian.Uint32(fixture[8:12]); memory != cryptography.MinArgon2MemoryKiB {
		t.Fatalf("fixture Argon2 memory = %d KiB, want %d", memory, cryptography.MinArgon2MemoryKiB)
	}
	if iterations := binary.BigEndian.Uint32(fixture[12:16]); iterations != cryptography.MinArgon2Iterations {
		t.Fatalf("fixture Argon2 iterations = %d, want %d", iterations, cryptography.MinArgon2Iterations)
	}

	opened, err := Open(fixture, []byte(masterPassword))
	if err != nil {
		t.Fatalf("Open(golden fixture): %v", err)
	}
	if !bytes.Equal(opened, []byte(wantPlaintext)) {
		t.Fatalf("Open(golden fixture) = %q, want %q", opened, wantPlaintext)
	}
}

func TestSealUsesFreshSaltAndNonce(t *testing.T) {
	plaintext := []byte("same plaintext")
	password := []byte("same password")

	first := sealTestContainer(t, plaintext, password)
	second := sealTestContainer(t, plaintext, password)
	firstParsed, err := parseContainer(first)
	if err != nil {
		t.Fatalf("parseContainer(first): %v", err)
	}
	secondParsed, err := parseContainer(second)
	if err != nil {
		t.Fatalf("parseContainer(second): %v", err)
	}

	if bytes.Equal(firstParsed.salt, secondParsed.salt) {
		t.Fatal("two sealed containers unexpectedly use the same salt")
	}
	if bytes.Equal(firstParsed.nonce, secondParsed.nonce) {
		t.Fatal("two sealed containers unexpectedly use the same nonce")
	}
	if bytes.Equal(first, second) {
		t.Fatal("two independently sealed containers unexpectedly match")
	}
}

func TestOpenWrongPasswordReturnsAuthenticationError(t *testing.T) {
	container := sealTestContainer(t, []byte("secret"), []byte("right password"))

	_, err := Open(container, []byte("wrong password"))
	if !errors.Is(err, ErrAuthentication) {
		t.Fatalf("Open() error = %v, want ErrAuthentication", err)
	}
}

func TestOpenTamperingReturnsAuthenticationError(t *testing.T) {
	container := sealTestContainer(t, []byte("secret"), []byte("password"))

	tests := []struct {
		name   string
		offset int
	}{
		{name: "valid KDF header field", offset: 11},
		{name: "salt", offset: fixedHeaderLength},
		{
			name:   "nonce",
			offset: fixedHeaderLength + int(cheapTestParameters().SaltLength),
		},
		{name: "ciphertext", offset: len(container) - 1},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			tampered := bytes.Clone(container)
			tampered[test.offset] ^= 0x01

			_, err := Open(tampered, []byte("password"))
			if !errors.Is(err, ErrAuthentication) {
				t.Fatalf("Open() error = %v, want ErrAuthentication", err)
			}
		})
	}
}

func TestSealRejectsInvalidParameters(t *testing.T) {
	t.Parallel()

	parameters := cheapTestParameters()
	parameters.MemoryKiB = cryptography.MaxArgon2MemoryKiB + 1
	if _, err := SealWithParameters(nil, nil, parameters); !errors.Is(
		err,
		cryptography.ErrInvalidArgon2Parameters,
	) {
		t.Fatalf("SealWithParameters(invalid memory) error = %v", err)
	}

	parameters = cheapTestParameters()
	parameters.KeyLength = cryptography.MinArgon2KeyLength
	if _, err := SealWithParameters(nil, nil, parameters); !errors.Is(
		err,
		cryptography.ErrInvalidArgon2Parameters,
	) {
		t.Fatalf("SealWithParameters(invalid cipher key length) error = %v", err)
	}
}

func TestOpenFutureVersionReturnsUnsupportedVersion(t *testing.T) {
	container := sealTestContainer(t, []byte("secret"), []byte("password"))
	if _, err := parseContainer(container); err != nil {
		t.Fatalf("parseContainer(valid baseline): %v", err)
	}
	container[4] = FormatVersion + 1

	if _, err := parseContainer(container); !errors.Is(err, ErrUnsupportedVersion) {
		t.Fatalf("parseContainer() error = %v, want ErrUnsupportedVersion", err)
	}

	_, err := Open(container, []byte("password"))
	if !errors.Is(err, ErrUnsupportedVersion) {
		t.Fatalf("Open() error = %v, want ErrUnsupportedVersion", err)
	}
	if errors.Is(err, ErrInvalidFormat) {
		t.Fatalf("future version unexpectedly reported as invalid format")
	}
	if errors.Is(err, ErrAuthentication) {
		t.Fatalf("future version unexpectedly reached authentication")
	}
}

func TestOpenRejectsMalformedContainers(t *testing.T) {
	valid := sealTestContainer(t, []byte("secret"), []byte("password"))

	mutate := func(offset int, value byte) []byte {
		result := bytes.Clone(valid)
		result[offset] = value
		return result
	}
	withUint32 := func(offset int, value uint32) []byte {
		result := bytes.Clone(valid)
		binary.BigEndian.PutUint32(result[offset:offset+4], value)
		return result
	}

	tests := []struct {
		name      string
		container []byte
	}{
		{name: "nil", container: nil},
		{name: "short header", container: []byte(Magic)},
		{name: "bad magic", container: mutate(0, 'X')},
		{name: "invalid older version", container: mutate(4, FormatVersion-1)},
		{name: "unsupported KDF", container: mutate(5, kdfArgon2idV13+1)},
		{name: "unsupported cipher", container: mutate(6, cipherXChaCha20Poly1305+1)},
		{name: "unknown flags", container: mutate(7, 1)},
		{
			name: "memory above maximum",
			container: withUint32(
				8,
				cryptography.MaxArgon2MemoryKiB+1,
			),
		},
		{name: "zero iterations", container: withUint32(12, 0)},
		{name: "zero parallelism", container: mutate(16, 0)},
		{name: "short salt", container: mutate(17, byte(cryptography.MinArgon2SaltLength-1))},
		{name: "wrong key length", container: mutate(18, cryptography.XChaCha20Poly1305KeyLength-1)},
		{name: "wrong nonce length", container: mutate(19, cryptography.XChaCha20Poly1305NonceLength-1)},
		{
			name:      "ciphertext below tag size",
			container: withUint32(20, cryptography.XChaCha20Poly1305Overhead-1),
		},
		{name: "overflow sized ciphertext", container: withUint32(20, ^uint32(0))},
		{name: "declared ciphertext too long", container: withUint32(20, uint32(len(valid)))},
		{name: "truncated", container: bytes.Clone(valid[:len(valid)-1])},
		{name: "trailing garbage", container: append(bytes.Clone(valid), 0)},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			_, err := Open(test.container, []byte("password"))
			if !errors.Is(err, ErrInvalidFormat) {
				t.Fatalf("Open() error = %v, want ErrInvalidFormat", err)
			}
			if errors.Is(err, ErrAuthentication) {
				t.Fatalf("structural error unexpectedly reported as authentication failure")
			}
		})
	}
}
