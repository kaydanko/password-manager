package cryptography

import (
	"bytes"
	"errors"
	"testing"
)

func TestXChaCha20Poly1305RoundTrip(t *testing.T) {
	t.Parallel()

	key := bytes.Repeat([]byte{0x42}, XChaCha20Poly1305KeyLength)
	nonce, err := GenerateNonce()
	if err != nil {
		t.Fatalf("GenerateNonce: %v", err)
	}
	plaintext := []byte("plaintext vault data")
	additionalData := []byte("authenticated header")

	ciphertext, err := Encrypt(key, nonce, plaintext, additionalData)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	decrypted, err := Decrypt(key, nonce, ciphertext, additionalData)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}

	if !bytes.Equal(decrypted, plaintext) {
		t.Fatalf("Decrypt() = %q, want %q", decrypted, plaintext)
	}
}

func TestGenerateNonceUsesFreshRandomness(t *testing.T) {
	t.Parallel()

	first, err := GenerateNonce()
	if err != nil {
		t.Fatalf("GenerateNonce(first): %v", err)
	}
	second, err := GenerateNonce()
	if err != nil {
		t.Fatalf("GenerateNonce(second): %v", err)
	}

	if len(first) != XChaCha20Poly1305NonceLength {
		t.Fatalf("nonce length = %d, want %d", len(first), XChaCha20Poly1305NonceLength)
	}
	if bytes.Equal(first, second) {
		t.Fatal("two generated nonces unexpectedly match")
	}
}

func TestDecryptReturnsGenericAuthenticationError(t *testing.T) {
	t.Parallel()

	key := bytes.Repeat([]byte{0x42}, XChaCha20Poly1305KeyLength)
	nonce := bytes.Repeat([]byte{0x24}, XChaCha20Poly1305NonceLength)
	ciphertext, err := Encrypt(key, nonce, []byte("secret"), []byte("header"))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	ciphertext[len(ciphertext)-1] ^= 0x01

	_, err = Decrypt(key, nonce, ciphertext, []byte("header"))
	if !errors.Is(err, ErrAuthentication) {
		t.Fatalf("Decrypt() error = %v, want ErrAuthentication", err)
	}
}

func TestXChaCha20Poly1305RejectsInvalidLengths(t *testing.T) {
	t.Parallel()

	key := make([]byte, XChaCha20Poly1305KeyLength)
	nonce := make([]byte, XChaCha20Poly1305NonceLength)

	if _, err := Encrypt(key[:len(key)-1], nonce, nil, nil); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("Encrypt(invalid key) error = %v, want ErrInvalidKey", err)
	}
	if _, err := Encrypt(key, nonce[:len(nonce)-1], nil, nil); !errors.Is(err, ErrInvalidNonce) {
		t.Fatalf("Encrypt(invalid nonce) error = %v, want ErrInvalidNonce", err)
	}
	if _, err := Decrypt(key, nonce[:len(nonce)-1], nil, nil); !errors.Is(err, ErrInvalidNonce) {
		t.Fatalf("Decrypt(invalid nonce) error = %v, want ErrInvalidNonce", err)
	}
}
