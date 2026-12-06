// Package storage implements the authenticated, versioned in-memory vault
// container. It does not perform filesystem I/O.
package storage

import (
	"bytes"
	"encoding/binary"
	"errors"

	"passwordmanager/internal/cryptography"
)

const (
	// Magic identifies the first password-manager vault container family.
	Magic = "PMV1"

	// FormatVersion is the PMV1 container version this build writes and is
	// the only version it accepts. A higher value is reported as unsupported
	// rather than malformed.
	FormatVersion uint8 = 1

	// kdfArgon2idV13 identifies Argon2id using Argon2 version 0x13 (v1.3).
	kdfArgon2idV13          uint8 = 1
	cipherXChaCha20Poly1305 uint8 = 1
	fixedHeaderLength             = 24
	// MaxPlaintextLength caps the vault JSON a container may carry.
	MaxPlaintextLength  = 64 * 1024 * 1024
	maxCiphertextLength = MaxPlaintextLength + cryptography.XChaCha20Poly1305Overhead
	// MaxContainerLength is the largest structurally valid PMV1 file. File
	// readers use it to reject oversized input before allocating a buffer.
	MaxContainerLength = fixedHeaderLength +
		cryptography.MaxArgon2SaltLength +
		cryptography.XChaCha20Poly1305NonceLength +
		maxCiphertextLength
)

var (
	// ErrInvalidFormat means the container was malformed: bad magic, version
	// zero, an unknown algorithm identifier, non-zero flags, an out-of-range
	// length, truncation, or trailing bytes.
	ErrInvalidFormat = errors.New("invalid vault format")
	// ErrUnsupportedVersion means the container declared a format version
	// newer than this build understands. Keeping it distinct from
	// ErrInvalidFormat lets the UI say "newer file" instead of "damaged".
	ErrUnsupportedVersion = errors.New("unsupported vault format version")
)

// The PMV1 binary layout uses network byte order for multi-byte integers:
//
//	[0:4]   magic ("PMV1")
//	[4]     format version
//	[5]     KDF identifier (1 = Argon2id v1.3, version 0x13)
//	[6]     cipher identifier (1 = XChaCha20-Poly1305)
//	[7]     flags (must be zero)
//	[8:12]  Argon2 memory in KiB
//	[12:16] Argon2 iterations
//	[16]    Argon2 parallelism
//	[17]    salt length
//	[18]    derived-key length
//	[19]    nonce length
//	[20:24] ciphertext length
//	[...]    salt, nonce, ciphertext
//
// Every byte before ciphertext is supplied to AEAD as additional data.

type parsedContainer struct {
	parameters     cryptography.Argon2Parameters
	salt           []byte
	nonce          []byte
	ciphertext     []byte
	additionalData []byte
}

func encodeAuthenticatedHeader(
	parameters cryptography.Argon2Parameters,
	salt, nonce []byte,
	ciphertextLength uint32,
) []byte {
	header := make(
		[]byte,
		fixedHeaderLength+len(salt)+len(nonce),
	)
	copy(header[0:4], Magic)
	header[4] = FormatVersion
	header[5] = kdfArgon2idV13
	header[6] = cipherXChaCha20Poly1305
	header[7] = 0
	binary.BigEndian.PutUint32(header[8:12], parameters.MemoryKiB)
	binary.BigEndian.PutUint32(header[12:16], parameters.Iterations)
	header[16] = parameters.Parallelism
	header[17] = byte(parameters.SaltLength)
	header[18] = byte(parameters.KeyLength)
	header[19] = byte(len(nonce))
	binary.BigEndian.PutUint32(header[20:24], ciphertextLength)
	copy(header[fixedHeaderLength:], salt)
	copy(header[fixedHeaderLength+len(salt):], nonce)

	return header
}

func parseContainer(encoded []byte) (parsedContainer, error) {
	if len(encoded) < fixedHeaderLength {
		return parsedContainer{}, ErrInvalidFormat
	}
	if !bytes.Equal(encoded[0:4], []byte(Magic)) {
		return parsedContainer{}, ErrInvalidFormat
	}
	if encoded[4] > FormatVersion {
		return parsedContainer{}, ErrUnsupportedVersion
	}
	if encoded[4] != FormatVersion ||
		encoded[5] != kdfArgon2idV13 ||
		encoded[6] != cipherXChaCha20Poly1305 ||
		encoded[7] != 0 {
		return parsedContainer{}, ErrInvalidFormat
	}

	parameters := cryptography.Argon2Parameters{
		MemoryKiB:   binary.BigEndian.Uint32(encoded[8:12]),
		Iterations:  binary.BigEndian.Uint32(encoded[12:16]),
		Parallelism: encoded[16],
		SaltLength:  uint32(encoded[17]),
		KeyLength:   uint32(encoded[18]),
	}
	if err := parameters.Validate(); err != nil {
		return parsedContainer{}, ErrInvalidFormat
	}
	if parameters.KeyLength != cryptography.XChaCha20Poly1305KeyLength {
		return parsedContainer{}, ErrInvalidFormat
	}

	nonceLength := uint64(encoded[19])
	if nonceLength != cryptography.XChaCha20Poly1305NonceLength {
		return parsedContainer{}, ErrInvalidFormat
	}

	ciphertextLength := uint64(binary.BigEndian.Uint32(encoded[20:24]))
	if ciphertextLength < cryptography.XChaCha20Poly1305Overhead ||
		ciphertextLength > maxCiphertextLength {
		return parsedContainer{}, ErrInvalidFormat
	}

	authenticatedLength := uint64(fixedHeaderLength) +
		uint64(parameters.SaltLength) +
		nonceLength
	totalLength := authenticatedLength + ciphertextLength
	if totalLength != uint64(len(encoded)) {
		// Exact equality rejects both truncation and trailing garbage. All
		// additions happen in uint64 after individual fields are bounded.
		return parsedContainer{}, ErrInvalidFormat
	}

	saltStart := fixedHeaderLength
	saltEnd := saltStart + int(parameters.SaltLength)
	nonceEnd := saltEnd + int(nonceLength)

	return parsedContainer{
		parameters:     parameters,
		salt:           encoded[saltStart:saltEnd],
		nonce:          encoded[saltEnd:nonceEnd],
		ciphertext:     encoded[nonceEnd:],
		additionalData: encoded[:nonceEnd],
	}, nil
}
