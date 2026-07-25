package storage

import (
	"errors"
	"fmt"
	"runtime"

	"passwordmanager/internal/cryptography"
)

var (
	// ErrAuthentication intentionally covers both an incorrect master password
	// and any authentication failure caused by tampering.
	ErrAuthentication    = cryptography.ErrAuthentication
	ErrPlaintextTooLarge = errors.New("vault plaintext is too large")
)

// Seal encrypts plaintext using the default desktop Argon2id profile. All
// inputs and outputs remain in memory.
func Seal(plaintext, masterPassword []byte) ([]byte, error) {
	return SealWithParameters(
		plaintext,
		masterPassword,
		cryptography.DefaultArgon2Parameters(),
	)
}

// SealWithParameters encrypts plaintext with explicitly supplied Argon2id
// settings. It is intended for migrations, tests, and future profile tuning.
func SealWithParameters(
	plaintext, masterPassword []byte,
	parameters cryptography.Argon2Parameters,
) ([]byte, error) {
	if err := parameters.Validate(); err != nil {
		return nil, err
	}
	if parameters.KeyLength != cryptography.XChaCha20Poly1305KeyLength {
		return nil, fmt.Errorf(
			"%w: XChaCha20-Poly1305 requires a %d-byte key",
			cryptography.ErrInvalidArgon2Parameters,
			cryptography.XChaCha20Poly1305KeyLength,
		)
	}
	if len(plaintext) > MaxPlaintextLength {
		return nil, ErrPlaintextTooLarge
	}

	salt, err := cryptography.GenerateSalt(parameters)
	if err != nil {
		return nil, err
	}
	nonce, err := cryptography.GenerateNonce()
	if err != nil {
		return nil, err
	}

	key, err := cryptography.DeriveKey(masterPassword, salt, parameters)
	if err != nil {
		return nil, err
	}
	defer wipe(key)

	ciphertextLength := len(plaintext) + cryptography.XChaCha20Poly1305Overhead
	additionalData := encodeAuthenticatedHeader(
		parameters,
		salt,
		nonce,
		uint32(ciphertextLength),
	)
	ciphertext, err := cryptography.Encrypt(
		key,
		nonce,
		plaintext,
		additionalData,
	)
	if err != nil {
		return nil, err
	}

	container := make([]byte, 0, len(additionalData)+len(ciphertext))
	container = append(container, additionalData...)
	container = append(container, ciphertext...)

	return container, nil
}

// Open parses and authenticates a PMV1 container. An incorrect password and
// authenticated-data/ciphertext tampering intentionally return the same error.
func Open(container, masterPassword []byte) ([]byte, error) {
	parsed, err := parseContainer(container)
	if err != nil {
		return nil, err
	}

	key, err := cryptography.DeriveKey(
		masterPassword,
		parsed.salt,
		parsed.parameters,
	)
	if err != nil {
		// parseContainer already validates these fields, so reaching this
		// branch means the container is structurally unusable.
		return nil, ErrInvalidFormat
	}
	defer wipe(key)

	plaintext, err := cryptography.Decrypt(
		key,
		parsed.nonce,
		parsed.ciphertext,
		parsed.additionalData,
	)
	if err != nil {
		if errors.Is(err, cryptography.ErrAuthentication) {
			return nil, ErrAuthentication
		}
		return nil, ErrInvalidFormat
	}

	return plaintext, nil
}

// wipe overwrites derived key material on a best-effort basis.
func wipe(data []byte) {
	for index := range data {
		data[index] = 0
	}
	runtime.KeepAlive(data)
}
