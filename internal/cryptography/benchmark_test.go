package cryptography

import (
	"testing"
)

// BenchmarkDeriveKeyDefault measures the desktop Argon2id profile. This
// benchmark exists to make an intentional cost visible: the number it reports
// is the per-guess cost an offline attacker pays, and it is also the latency a
// user waits on unlock. A change that makes it markedly faster is a security
// regression, not an optimization.
func BenchmarkDeriveKeyDefault(b *testing.B) {
	parameters := DefaultArgon2Parameters()
	salt, err := GenerateSalt(parameters)
	if err != nil {
		b.Fatalf("GenerateSalt: %v", err)
	}
	password := []byte("benchmark-master-password")

	b.ReportAllocs()
	for b.Loop() {
		key, err := DeriveKey(password, salt, parameters)
		if err != nil {
			b.Fatalf("DeriveKey: %v", err)
		}
		_ = key
	}
}

// BenchmarkDeriveKeyMinimum measures the weakest profile the format accepts,
// which bounds how cheap a legitimately parseable vault can ever be to attack.
func BenchmarkDeriveKeyMinimum(b *testing.B) {
	parameters := Argon2Parameters{
		MemoryKiB:   MinArgon2MemoryKiB,
		Iterations:  MinArgon2Iterations,
		Parallelism: DefaultArgon2Parallelism,
		SaltLength:  DefaultArgon2SaltLength,
		KeyLength:   DefaultArgon2KeyLength,
	}
	salt, err := GenerateSalt(parameters)
	if err != nil {
		b.Fatalf("GenerateSalt: %v", err)
	}
	password := []byte("benchmark-master-password")

	b.ReportAllocs()
	for b.Loop() {
		if _, err := DeriveKey(password, salt, parameters); err != nil {
			b.Fatalf("DeriveKey: %v", err)
		}
	}
}

// benchmarkSizes covers a small vault, a realistic one, and a large one.
var benchmarkSizes = []struct {
	name  string
	bytes int
}{
	{name: "1KiB", bytes: 1 << 10},
	{name: "64KiB", bytes: 64 << 10},
	{name: "1MiB", bytes: 1 << 20},
}

// BenchmarkEncrypt measures AEAD sealing throughput, which is the per-save
// cost once a session is already unlocked.
func BenchmarkEncrypt(b *testing.B) {
	key := make([]byte, 32)
	nonce, err := GenerateNonce()
	if err != nil {
		b.Fatalf("GenerateNonce: %v", err)
	}
	additionalData := []byte("PMV1 benchmark header")

	for _, size := range benchmarkSizes {
		plaintext := make([]byte, size.bytes)
		b.Run(size.name, func(b *testing.B) {
			b.SetBytes(int64(size.bytes))
			b.ReportAllocs()
			for b.Loop() {
				if _, err := Encrypt(
					key, nonce, plaintext, additionalData,
				); err != nil {
					b.Fatalf("Encrypt: %v", err)
				}
			}
		})
	}
}

// BenchmarkDecrypt measures AEAD opening throughput, excluding derivation.
func BenchmarkDecrypt(b *testing.B) {
	key := make([]byte, 32)
	nonce, err := GenerateNonce()
	if err != nil {
		b.Fatalf("GenerateNonce: %v", err)
	}
	additionalData := []byte("PMV1 benchmark header")

	for _, size := range benchmarkSizes {
		plaintext := make([]byte, size.bytes)
		ciphertext, err := Encrypt(key, nonce, plaintext, additionalData)
		if err != nil {
			b.Fatalf("Encrypt: %v", err)
		}
		b.Run(size.name, func(b *testing.B) {
			b.SetBytes(int64(size.bytes))
			b.ReportAllocs()
			for b.Loop() {
				if _, err := Decrypt(
					key, nonce, ciphertext, additionalData,
				); err != nil {
					b.Fatalf("Decrypt: %v", err)
				}
			}
		})
	}
}
