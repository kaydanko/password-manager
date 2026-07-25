package storage

import (
	"errors"
	"fmt"
	"runtime"
	"sync"

	"passwordmanager/internal/cryptography"
)

var (
	// ErrAuthentication intentionally covers both an incorrect master password
	// and any authentication failure caused by tampering.
	ErrAuthentication    = cryptography.ErrAuthentication
	ErrPlaintextTooLarge = errors.New("vault plaintext is too large")
	ErrSessionCleared    = errors.New("vault session is cleared")
)

// Session retains only the derived encryption key and the public KDF
// parameters needed to seal subsequent versions of an unlocked vault. It
// never retains the master password.
type Session struct {
	mu         sync.Mutex
	key        []byte
	parameters cryptography.Argon2Parameters
	salt       []byte
	cleared    bool
}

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

	session, err := NewSessionWithParameters(masterPassword, parameters)
	if err != nil {
		return nil, err
	}
	defer session.Clear()

	return session.Seal(plaintext)
}

// NewSession creates an unlocked key session using the default Argon2id
// profile and a fresh random salt.
func NewSession(masterPassword []byte) (*Session, error) {
	return NewSessionWithParameters(
		masterPassword,
		cryptography.DefaultArgon2Parameters(),
	)
}

// NewSessionWithParameters creates an unlocked key session with explicitly
// supplied KDF settings and a fresh random salt.
func NewSessionWithParameters(
	masterPassword []byte,
	parameters cryptography.Argon2Parameters,
) (*Session, error) {
	if err := validateSessionParameters(parameters); err != nil {
		return nil, err
	}

	salt, err := cryptography.GenerateSalt(parameters)
	if err != nil {
		return nil, err
	}
	return newSession(masterPassword, salt, parameters)
}

func newSession(
	masterPassword, salt []byte,
	parameters cryptography.Argon2Parameters,
) (*Session, error) {
	key, err := cryptography.DeriveKey(masterPassword, salt, parameters)
	if err != nil {
		return nil, err
	}

	return &Session{
		key:        key,
		parameters: parameters,
		salt:       append([]byte(nil), salt...),
	}, nil
}

func validateSessionParameters(parameters cryptography.Argon2Parameters) error {
	if err := parameters.Validate(); err != nil {
		return err
	}
	if parameters.KeyLength != cryptography.XChaCha20Poly1305KeyLength {
		return fmt.Errorf(
			"%w: XChaCha20-Poly1305 requires a %d-byte key",
			cryptography.ErrInvalidArgon2Parameters,
			cryptography.XChaCha20Poly1305KeyLength,
		)
	}
	return nil
}

// Seal encrypts plaintext with this session's derived key and a fresh random
// nonce. The salt and KDF parameters remain stable for the lifetime of the
// session.
func (session *Session) Seal(plaintext []byte) ([]byte, error) {
	if session == nil {
		return nil, ErrSessionCleared
	}
	if len(plaintext) > MaxPlaintextLength {
		return nil, ErrPlaintextTooLarge
	}

	session.mu.Lock()
	defer session.mu.Unlock()
	if session.cleared || len(session.key) == 0 {
		return nil, ErrSessionCleared
	}

	nonce, err := cryptography.GenerateNonce()
	if err != nil {
		return nil, err
	}
	ciphertextLength := len(plaintext) + cryptography.XChaCha20Poly1305Overhead
	additionalData := encodeAuthenticatedHeader(
		session.parameters,
		session.salt,
		nonce,
		uint32(ciphertextLength),
	)
	ciphertext, err := cryptography.Encrypt(
		session.key,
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

// Parameters returns the KDF settings for an active session.
func (session *Session) Parameters() (cryptography.Argon2Parameters, error) {
	if session == nil {
		return cryptography.Argon2Parameters{}, ErrSessionCleared
	}

	session.mu.Lock()
	defer session.mu.Unlock()
	if session.cleared {
		return cryptography.Argon2Parameters{}, ErrSessionCleared
	}
	return session.parameters, nil
}

// Clear zeroes the derived key and invalidates the session. It is safe to call
// repeatedly.
func (session *Session) Clear() {
	if session == nil {
		return
	}

	session.mu.Lock()
	defer session.mu.Unlock()
	wipe(session.key)
	wipe(session.salt)
	session.key = nil
	session.salt = nil
	session.parameters = cryptography.Argon2Parameters{}
	session.cleared = true
}

// Open parses and authenticates a PMV1 container. An incorrect password and
// authenticated-data/ciphertext tampering intentionally return the same error.
func Open(container, masterPassword []byte) ([]byte, error) {
	plaintext, session, err := OpenSession(container, masterPassword)
	if session != nil {
		session.Clear()
	}
	return plaintext, err
}

// OpenSession parses and authenticates a PMV1 container, deriving the key once
// and returning it in a reusable session. The caller must Clear the returned
// session when the vault is locked.
func OpenSession(
	container, masterPassword []byte,
) ([]byte, *Session, error) {
	parsed, err := parseContainer(container)
	if err != nil {
		return nil, nil, err
	}

	session, err := newSession(
		masterPassword,
		parsed.salt,
		parsed.parameters,
	)
	if err != nil {
		// parseContainer already validates these fields, so reaching this
		// branch means the container is structurally unusable.
		return nil, nil, ErrInvalidFormat
	}

	plaintext, err := cryptography.Decrypt(
		session.key,
		parsed.nonce,
		parsed.ciphertext,
		parsed.additionalData,
	)
	if err != nil {
		session.Clear()
		if errors.Is(err, cryptography.ErrAuthentication) {
			return nil, nil, ErrAuthentication
		}
		return nil, nil, ErrInvalidFormat
	}

	return plaintext, session, nil
}

// wipe overwrites derived key material on a best-effort basis.
func wipe(data []byte) {
	for index := range data {
		data[index] = 0
	}
	runtime.KeepAlive(data)
}
