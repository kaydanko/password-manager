package cryptography

import (
	"crypto/rand"
	"errors"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	XChaCha20Poly1305KeyLength   = chacha20poly1305.KeySize
	XChaCha20Poly1305NonceLength = chacha20poly1305.NonceSizeX
	XChaCha20Poly1305Overhead    = chacha20poly1305.Overhead
)

var (
	ErrInvalidKey     = errors.New("invalid XChaCha20-Poly1305 key")
	ErrInvalidNonce   = errors.New("invalid XChaCha20-Poly1305 nonce")
	ErrAuthentication = errors.New("vault authentication failed")
)

// GenerateNonce returns a random 192-bit nonce suitable for XChaCha20-
// Poly1305.
func GenerateNonce() ([]byte, error) {
	nonce := make([]byte, XChaCha20Poly1305NonceLength)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generate XChaCha20-Poly1305 nonce: %w", err)
	}

	return nonce, nil
}

// Encrypt authenticates additionalData and encrypts plaintext with a caller-
// supplied nonce. Call GenerateNonce for each encryption operation.
func Encrypt(key, nonce, plaintext, additionalData []byte) ([]byte, error) {
	if len(key) != XChaCha20Poly1305KeyLength {
		return nil, fmt.Errorf(
			"%w: got %d bytes, want %d",
			ErrInvalidKey,
			len(key),
			XChaCha20Poly1305KeyLength,
		)
	}
	if len(nonce) != XChaCha20Poly1305NonceLength {
		return nil, fmt.Errorf(
			"%w: got %d bytes, want %d",
			ErrInvalidNonce,
			len(nonce),
			XChaCha20Poly1305NonceLength,
		)
	}

	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("initialize XChaCha20-Poly1305: %w", err)
	}

	return aead.Seal(nil, nonce, plaintext, additionalData), nil
}

// Decrypt verifies additionalData and decrypts ciphertext. All authentication
// failures have the same sentinel error.
func Decrypt(key, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	if len(key) != XChaCha20Poly1305KeyLength {
		return nil, fmt.Errorf(
			"%w: got %d bytes, want %d",
			ErrInvalidKey,
			len(key),
			XChaCha20Poly1305KeyLength,
		)
	}
	if len(nonce) != XChaCha20Poly1305NonceLength {
		return nil, fmt.Errorf(
			"%w: got %d bytes, want %d",
			ErrInvalidNonce,
			len(nonce),
			XChaCha20Poly1305NonceLength,
		)
	}

	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("initialize XChaCha20-Poly1305: %w", err)
	}

	plaintext, err := aead.Open(nil, nonce, ciphertext, additionalData)
	if err != nil {
		return nil, ErrAuthentication
	}

	return plaintext, nil
}
