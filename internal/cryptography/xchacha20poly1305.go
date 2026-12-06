package cryptography

import (
	"crypto/rand"
	"errors"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"
)

// Fixed sizes of the AEAD construction, re-exported so callers and the PMV1
// parser can validate header lengths without importing the cipher package.
const (
	// XChaCha20Poly1305KeyLength is the 256-bit key width, in bytes.
	XChaCha20Poly1305KeyLength = chacha20poly1305.KeySize
	// XChaCha20Poly1305NonceLength is the 192-bit nonce width, in bytes. The
	// extended nonce is what makes random per-seal generation safe.
	XChaCha20Poly1305NonceLength = chacha20poly1305.NonceSizeX
	// XChaCha20Poly1305Overhead is the Poly1305 authentication tag width.
	XChaCha20Poly1305Overhead = chacha20poly1305.Overhead
)

var (
	// ErrInvalidKey means the supplied key was not exactly 32 bytes.
	ErrInvalidKey = errors.New("invalid XChaCha20-Poly1305 key")
	// ErrInvalidNonce means the supplied nonce was not exactly 24 bytes.
	ErrInvalidNonce = errors.New("invalid XChaCha20-Poly1305 nonce")
	// ErrAuthentication means the AEAD tag did not verify. It deliberately
	// does not distinguish a wrong password from tampering: that distinction
	// would be an oracle and is not actionable for the user.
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
