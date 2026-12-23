// Package generator provides cryptographically secure password generation.
package generator

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"

	"golang.org/x/crypto/chacha20"
)

const (
	// MaxPasswordLength bounds allocations and keeps random index sampling in
	// the uint16 range.
	MaxPasswordLength = 4096
	randomValueRange  = 1 << 16

	// SeedSize is the size of the seed a SeedSource supplies.
	SeedSize = 64
)

var (
	// ErrInvalidLength means the requested length was outside 1..4096.
	ErrInvalidLength = errors.New("password length must be between 1 and 4096")
	// ErrNoCharacterClass means every character class was disabled.
	ErrNoCharacterClass = errors.New("at least one character class must be enabled")
	// ErrInsufficientSpace means RequireEachClass was set but the requested
	// length cannot hold one character from every enabled class.
	ErrInsufficientSpace = errors.New("password length is smaller than the number of required character classes")
)

// PasswordOptions configures password generation.
type PasswordOptions struct {
	Length           int
	Lowercase        bool
	Uppercase        bool
	Digits           bool
	Symbols          bool
	ExcludeAmbiguous bool
	RequireEachClass bool
}

// PasswordGenerator generates a password from validated options.
type PasswordGenerator interface {
	Generate(options PasswordOptions) (string, error)
}

// SeedSource supplies a fresh, single-use, uniformly random seed for one
// password. Implementations must derive every seed from the system CSPRNG;
// anything else they fold in is supplementary. The production implementation
// is the entropy pool described in ADR-0023.
type SeedSource interface {
	Seed(seed *[SeedSize]byte) error
}

// Generator produces passwords using crypto/rand, either directly or through
// a SeedSource that builds on it.
//
// Its zero value is ready for use and reads crypto/rand.Reader.
type Generator struct {
	random io.Reader
	seeds  SeedSource
}

var _ PasswordGenerator = (*Generator)(nil)

// NewGenerator returns a password generator backed by crypto/rand.Reader.
func NewGenerator() *Generator {
	return &Generator{random: rand.Reader}
}

// NewSeededGenerator returns a generator that asks seeds for a new seed for
// every password and expands it with ChaCha20. A nil seeds falls back to
// crypto/rand.Reader.
func NewSeededGenerator(seeds SeedSource) *Generator {
	return &Generator{random: rand.Reader, seeds: seeds}
}

// keystream is an io.Reader over a ChaCha20 keystream.
type keystream struct {
	cipher *chacha20.Cipher
}

func (stream keystream) Read(buffer []byte) (int, error) {
	clear(buffer)
	stream.cipher.XORKeyStream(buffer, buffer)
	return len(buffer), nil
}

// randomSource returns the byte stream for one password. With a SeedSource
// it is the ChaCha20 keystream under a key and nonce taken from a fresh
// seed, so the stream is used once and the seed is erased before returning.
func (g *Generator) randomSource() (io.Reader, error) {
	if g == nil {
		return rand.Reader, nil
	}
	if g.seeds == nil {
		if g.random == nil {
			return rand.Reader, nil
		}
		return g.random, nil
	}

	var seed [SeedSize]byte
	defer clear(seed[:])
	if err := g.seeds.Seed(&seed); err != nil {
		return nil, fmt.Errorf("obtain password seed: %w", err)
	}
	cipher, err := chacha20.NewUnauthenticatedCipher(
		seed[:chacha20.KeySize],
		seed[chacha20.KeySize:chacha20.KeySize+chacha20.NonceSize],
	)
	if err != nil {
		return nil, fmt.Errorf("key password stream: %w", err)
	}
	return keystream{cipher: cipher}, nil
}

// Generate returns a password that satisfies options.
func (g *Generator) Generate(options PasswordOptions) (string, error) {
	classes, alphabet, err := characterSets(options)
	if err != nil {
		return "", err
	}

	source, err := g.randomSource()
	if err != nil {
		return "", err
	}

	password := make([]byte, 0, options.Length)
	// The string returned below is a copy; erase the working buffer.
	defer func() { clear(password) }()
	if options.RequireEachClass {
		for _, class := range classes {
			character, randomErr := randomCharacter(source, class)
			if randomErr != nil {
				return "", fmt.Errorf("select required character: %w", randomErr)
			}
			password = append(password, character)
		}
	}

	for len(password) < options.Length {
		character, randomErr := randomCharacter(source, alphabet)
		if randomErr != nil {
			return "", fmt.Errorf("select password character: %w", randomErr)
		}
		password = append(password, character)
	}

	if err := shuffle(source, password); err != nil {
		return "", fmt.Errorf("shuffle password: %w", err)
	}

	return string(password), nil
}

func characterSets(
	options PasswordOptions,
) (classes []string, alphabet string, err error) {
	if options.Length < 1 || options.Length > MaxPasswordLength {
		return nil, "", ErrInvalidLength
	}

	classes = make([]string, 0, 4)
	if options.Lowercase {
		classes = append(classes, Lowercase)
	}
	if options.Uppercase {
		classes = append(classes, Uppercase)
	}
	if options.Digits {
		classes = append(classes, Digits)
	}
	if options.Symbols {
		classes = append(classes, Symbols)
	}

	if len(classes) == 0 {
		return nil, "", ErrNoCharacterClass
	}
	if options.RequireEachClass && options.Length < len(classes) {
		return nil, "", ErrInsufficientSpace
	}

	var combined strings.Builder
	for i, class := range classes {
		if options.ExcludeAmbiguous {
			class = withoutAmbiguous(class)
			classes[i] = class
		}
		combined.WriteString(class)
	}

	return classes, combined.String(), nil
}

func randomCharacter(source io.Reader, alphabet string) (byte, error) {
	index, err := randomIndex(source, len(alphabet))
	if err != nil {
		return 0, err
	}
	return alphabet[index], nil
}

// randomIndex uses rejection sampling. Values in the incomplete portion of
// the uint16 range are discarded before modulo reduction, preventing bias.
func randomIndex(source io.Reader, upperBound int) (int, error) {
	if upperBound < 1 || upperBound > randomValueRange {
		return 0, fmt.Errorf("random index upper bound out of range: %d", upperBound)
	}

	bound := uint32(upperBound)
	limit := uint32(randomValueRange) - uint32(randomValueRange)%bound
	var encoded [2]byte

	for {
		if _, err := io.ReadFull(source, encoded[:]); err != nil {
			return 0, err
		}

		value := uint32(binary.BigEndian.Uint16(encoded[:]))
		if value < limit {
			return int(value % bound), nil
		}
	}
}

func shuffle(source io.Reader, password []byte) error {
	for i := len(password) - 1; i > 0; i-- {
		j, err := randomIndex(source, i+1)
		if err != nil {
			return err
		}
		password[i], password[j] = password[j], password[i]
	}
	return nil
}
