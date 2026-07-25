// Package cryptography provides the reviewed cryptographic building blocks used
// by the password-manager vault format.
package cryptography

import (
	"crypto/rand"
	"errors"
	"fmt"

	"golang.org/x/crypto/argon2"
)

const (
	// Argon2idVersion is the Argon2 v1.3 version encoded by PMV1 KDF ID 1.
	Argon2idVersion uint32 = 0x13

	// These two constant expressions only compile when x/crypto's IDKey
	// implementation still uses the version promised by the PMV1 format.
	_ uint32 = Argon2idVersion - uint32(argon2.Version)
	_ uint32 = uint32(argon2.Version) - Argon2idVersion

	// Argon2 memory is expressed in KiB, matching argon2.IDKey.
	DefaultArgon2MemoryKiB   uint32 = 64 * 1024
	DefaultArgon2Iterations  uint32 = 3
	DefaultArgon2Parallelism uint8  = 4
	DefaultArgon2SaltLength  uint32 = 16
	DefaultArgon2KeyLength   uint32 = 32

	MinArgon2MemoryKiB   uint32 = 19 * 1024
	MaxArgon2MemoryKiB   uint32 = 256 * 1024
	MinArgon2Iterations  uint32 = 2
	MaxArgon2Iterations  uint32 = 6
	MinArgon2Parallelism uint8  = 1
	MaxArgon2Parallelism uint8  = 16
	MinArgon2SaltLength  uint32 = 16
	MaxArgon2SaltLength  uint32 = 64
	MinArgon2KeyLength   uint32 = 16
	MaxArgon2KeyLength   uint32 = 64

	// MaxArgon2WorkKiBIterations caps the combined memory/time work accepted
	// from an untrusted vault header.
	MaxArgon2WorkKiBIterations uint64 = 768 * 1024
)

var (
	ErrInvalidArgon2Parameters = errors.New("invalid Argon2id parameters")
	ErrInvalidSalt             = errors.New("invalid Argon2id salt")
)

// Argon2Parameters contains all persisted Argon2id settings. MemoryKiB is in
// kibibytes, as required by golang.org/x/crypto/argon2.
type Argon2Parameters struct {
	MemoryKiB   uint32
	Iterations  uint32
	Parallelism uint8
	SaltLength  uint32
	KeyLength   uint32
}

// DefaultArgon2Parameters returns the desktop profile used for newly sealed
// vaults: 64 MiB, three iterations, four lanes, a 128-bit salt, and a 256-bit
// derived key.
func DefaultArgon2Parameters() Argon2Parameters {
	return Argon2Parameters{
		MemoryKiB:   DefaultArgon2MemoryKiB,
		Iterations:  DefaultArgon2Iterations,
		Parallelism: DefaultArgon2Parallelism,
		SaltLength:  DefaultArgon2SaltLength,
		KeyLength:   DefaultArgon2KeyLength,
	}
}

// Validate rejects weak, unsupported, or excessive parameters before they can
// reach argon2.IDKey. In particular, IDKey panics for zero iterations or lanes.
func (parameters Argon2Parameters) Validate() error {
	if parameters.MemoryKiB < MinArgon2MemoryKiB || parameters.MemoryKiB > MaxArgon2MemoryKiB {
		return fmt.Errorf(
			"%w: memory must be between %d and %d KiB",
			ErrInvalidArgon2Parameters,
			MinArgon2MemoryKiB,
			MaxArgon2MemoryKiB,
		)
	}
	if parameters.Iterations < MinArgon2Iterations || parameters.Iterations > MaxArgon2Iterations {
		return fmt.Errorf(
			"%w: iterations must be between %d and %d",
			ErrInvalidArgon2Parameters,
			MinArgon2Iterations,
			MaxArgon2Iterations,
		)
	}
	if parameters.Parallelism < MinArgon2Parallelism || parameters.Parallelism > MaxArgon2Parallelism {
		return fmt.Errorf(
			"%w: parallelism must be between %d and %d",
			ErrInvalidArgon2Parameters,
			MinArgon2Parallelism,
			MaxArgon2Parallelism,
		)
	}
	if parameters.SaltLength < MinArgon2SaltLength || parameters.SaltLength > MaxArgon2SaltLength {
		return fmt.Errorf(
			"%w: salt length must be between %d and %d bytes",
			ErrInvalidArgon2Parameters,
			MinArgon2SaltLength,
			MaxArgon2SaltLength,
		)
	}
	if parameters.KeyLength < MinArgon2KeyLength || parameters.KeyLength > MaxArgon2KeyLength {
		return fmt.Errorf(
			"%w: key length must be between %d and %d bytes",
			ErrInvalidArgon2Parameters,
			MinArgon2KeyLength,
			MaxArgon2KeyLength,
		)
	}

	work := uint64(parameters.MemoryKiB) * uint64(parameters.Iterations)
	if work > MaxArgon2WorkKiBIterations {
		return fmt.Errorf(
			"%w: combined memory and iteration cost exceeds %d KiB-iterations",
			ErrInvalidArgon2Parameters,
			MaxArgon2WorkKiBIterations,
		)
	}

	return nil
}

// GenerateSalt returns a cryptographically random salt of the configured
// length.
func GenerateSalt(parameters Argon2Parameters) ([]byte, error) {
	if err := parameters.Validate(); err != nil {
		return nil, err
	}

	salt := make([]byte, int(parameters.SaltLength))
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("generate Argon2id salt: %w", err)
	}

	return salt, nil
}

// DeriveKey derives a key using Argon2id after validating every attacker-
// controlled value.
func DeriveKey(password, salt []byte, parameters Argon2Parameters) ([]byte, error) {
	if err := parameters.Validate(); err != nil {
		return nil, err
	}
	if len(salt) != int(parameters.SaltLength) {
		return nil, fmt.Errorf(
			"%w: got %d bytes, want %d",
			ErrInvalidSalt,
			len(salt),
			parameters.SaltLength,
		)
	}

	return argon2.IDKey(
		password,
		salt,
		parameters.Iterations,
		parameters.MemoryKiB,
		parameters.Parallelism,
		parameters.KeyLength,
	), nil
}
