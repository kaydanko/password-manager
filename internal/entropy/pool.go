// Package entropy maintains an in-memory entropy pool that supplements the
// operating system's random number generator.
//
// The system CSPRNG stays the base of every secret: the pool is seeded from
// it, and every extracted seed absorbs 64 fresh bytes from it. Readings from
// clocks, CPU timing jitter, sensors, and user interaction are only ever
// mixed in on top. Because all mixing goes through HMAC-SHA-512, a source
// that is constant, missing, or chosen by an attacker cannot reduce the
// unpredictability the system generator already provides. See ADR-0023.
package entropy

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
)

const (
	// StateSize is the size of the pool state in bytes (512 bits).
	StateSize = 64
	// SeedSize is the size of an extracted seed in bytes.
	SeedSize = 64

	// maxSourceNameLength keeps the length prefix of a source name in one
	// byte, so the name and the sample can never be confused when hashed.
	maxSourceNameLength = 255

	mixLabel     = "passwordmanager/entropy/v1/mix"
	extractLabel = "passwordmanager/entropy/v1/extract"
	expandLabel  = "passwordmanager/entropy/v1/expand"
)

// ErrNilPool means a method was called on a nil *Pool.
var ErrNilPool = errors.New("entropy pool is nil")

// Pool is a 512-bit entropy pool. All methods are safe for concurrent use.
type Pool struct {
	// mu guards state and extractions.
	mu          sync.Mutex
	state       [StateSize]byte
	extractions uint64

	random io.Reader
	clock  func() (monotonic, wall uint64)
}

// NewPool returns a pool whose initial state comes from the system CSPRNG.
func NewPool() (*Pool, error) {
	return newPool(rand.Reader, systemClock())
}

func newPool(
	random io.Reader,
	clock func() (monotonic, wall uint64),
) (*Pool, error) {
	pool := &Pool{random: random, clock: clock}
	if _, err := io.ReadFull(random, pool.state[:]); err != nil {
		clear(pool.state[:])
		return nil, fmt.Errorf("seed entropy pool: %w", err)
	}
	return pool, nil
}

// systemClock returns a reader of the monotonic clock (nanoseconds since the
// clock was created) and the wall clock (Unix nanoseconds).
func systemClock() func() (monotonic, wall uint64) {
	start := time.Now()
	return func() (uint64, uint64) {
		now := time.Now()
		// Both values are non-negative durations; the conversion only
		// reinterprets the bits that are hashed.
		return uint64(now.Sub(start)), uint64(now.UnixNano()) //nolint:gosec // bit pattern is hashed, not used as a number
	}
}

// Mix absorbs one sample from a named source:
//
//	state = HMAC-SHA-512(key = state, label ‖ name ‖ clocks ‖ sample)
//
// The sample is hashed as given, so callers pass readings in their binary
// form rather than as rounded text. Mix never fails and never blocks on
// anything but the pool lock. An empty sample still mixes in the clocks.
func (pool *Pool) Mix(source string, sample []byte) {
	if pool == nil {
		return
	}
	if len(source) > maxSourceNameLength {
		source = source[:maxSourceNameLength]
	}

	var header [1 + 8 + 8 + 8]byte
	monotonic, wall := pool.clock()
	header[0] = byte(len(source))
	binary.LittleEndian.PutUint64(header[1:], monotonic)
	binary.LittleEndian.PutUint64(header[9:], wall)
	binary.LittleEndian.PutUint64(header[17:], uint64(len(sample)))

	pool.mu.Lock()
	defer pool.mu.Unlock()

	mac := hmac.New(sha512.New, pool.state[:])
	mac.Write([]byte(mixLabel))
	mac.Write(header[:])
	mac.Write([]byte(source))
	mac.Write(sample)
	// HMAC copied the key into its pads at construction, so the digest can
	// be written straight over the old state.
	mac.Sum(pool.state[:0])
}

// Seed writes a fresh single-use seed and re-keys the pool.
//
// It reads 64 new bytes from the system CSPRNG and runs HKDF-SHA-512 over
// them with the current state as the salt:
//
//	prk          = HKDF-Extract(salt = state, ikm = label ‖ fresh ‖ clocks ‖ counter)
//	state ‖ seed = HKDF-Expand(prk, 128 bytes)
//
// The new state and the seed are separate halves of one-way output, so a
// later compromise of the pool does not reveal earlier seeds, and a seed
// does not reveal the state. Seed fails only if the system CSPRNG fails; in
// that case the seed is zeroed and the pool is unchanged.
func (pool *Pool) Seed(seed *[SeedSize]byte) error {
	if seed == nil {
		return errors.New("entropy seed destination is nil")
	}
	clear(seed[:])
	if pool == nil {
		return ErrNilPool
	}

	const labelSize = len(extractLabel)
	var material [labelSize + StateSize + 8 + 8 + 8]byte
	defer clear(material[:])

	copy(material[:], extractLabel)
	// Read outside the lock: the system generator may take a moment and
	// must not hold up Mix calls coming from the UI.
	if _, err := io.ReadFull(
		pool.random,
		material[labelSize:labelSize+StateSize],
	); err != nil {
		return fmt.Errorf("read system randomness: %w", err)
	}
	monotonic, wall := pool.clock()
	tail := material[labelSize+StateSize:]
	binary.LittleEndian.PutUint64(tail[0:], monotonic)
	binary.LittleEndian.PutUint64(tail[8:], wall)

	pool.mu.Lock()
	defer pool.mu.Unlock()

	pool.extractions++
	binary.LittleEndian.PutUint64(tail[16:], pool.extractions)

	key, err := hkdf.Extract(sha512.New, material[:], pool.state[:])
	if err != nil {
		return fmt.Errorf("extract entropy seed: %w", err)
	}
	defer clear(key)

	output, err := hkdf.Expand(
		sha512.New,
		key,
		expandLabel,
		StateSize+SeedSize,
	)
	if err != nil {
		return fmt.Errorf("expand entropy seed: %w", err)
	}
	defer clear(output)

	copy(pool.state[:], output[:StateSize])
	copy(seed[:], output[StateSize:])
	return nil
}
