package entropy

import (
	"bytes"
	"errors"
	"io"
	"sync"
	"testing"
)

// fakeClock returns a clock that advances by one on every reading, so tests
// are reproducible.
func fakeClock() func() (uint64, uint64) {
	var ticks uint64
	return func() (uint64, uint64) {
		ticks++
		return ticks, 1_000_000 + ticks
	}
}

// repeatReader yields the same byte forever: a system generator that an
// attacker fully knows.
type repeatReader byte

func (reader repeatReader) Read(buffer []byte) (int, error) {
	for index := range buffer {
		buffer[index] = byte(reader)
	}
	return len(buffer), nil
}

// failAfter reads from the wrapped reader until limit bytes were served.
type failAfter struct {
	reader io.Reader
	limit  int
	err    error
}

func (reader *failAfter) Read(buffer []byte) (int, error) {
	if reader.limit <= 0 {
		return 0, reader.err
	}
	if len(buffer) > reader.limit {
		buffer = buffer[:reader.limit]
	}
	read, err := reader.reader.Read(buffer)
	reader.limit -= read
	return read, err
}

func newTestPool(t *testing.T, random io.Reader) *Pool {
	t.Helper()
	pool, err := newPool(random, fakeClock())
	if err != nil {
		t.Fatalf("newPool() error = %v", err)
	}
	return pool
}

func snapshot(pool *Pool) [StateSize]byte {
	pool.mu.Lock()
	defer pool.mu.Unlock()
	return pool.state
}

func TestNewPoolSeedsStateFromSystemGenerator(t *testing.T) {
	t.Parallel()

	pool, err := NewPool()
	if err != nil {
		t.Fatalf("NewPool() error = %v", err)
	}
	if snapshot(pool) == [StateSize]byte{} {
		t.Fatal("NewPool() left the state zeroed")
	}

	other, err := NewPool()
	if err != nil {
		t.Fatalf("NewPool() error = %v", err)
	}
	if snapshot(pool) == snapshot(other) {
		t.Fatal("two pools started from the same state")
	}

	seeded := newTestPool(t, repeatReader(0xa5))
	want := bytes.Repeat([]byte{0xa5}, StateSize)
	state := snapshot(seeded)
	if !bytes.Equal(state[:], want) {
		t.Fatal("initial state is not the system generator output")
	}
}

func TestNewPoolFailsWithoutSystemGenerator(t *testing.T) {
	t.Parallel()

	wantErr := errors.New("no randomness")
	pool, err := newPool(
		&failAfter{reader: repeatReader(1), limit: 10, err: wantErr},
		fakeClock(),
	)
	if !errors.Is(err, wantErr) {
		t.Fatalf("newPool() error = %v, want wrapped %v", err, wantErr)
	}
	if pool != nil {
		t.Fatal("newPool() returned a pool after a seeding failure")
	}
}

func TestSeedRekeysThePool(t *testing.T) {
	t.Parallel()

	pool := newTestPool(t, repeatReader(7))
	before := snapshot(pool)

	var first, second [SeedSize]byte
	if err := pool.Seed(&first); err != nil {
		t.Fatalf("Seed() error = %v", err)
	}
	afterFirst := snapshot(pool)
	if err := pool.Seed(&second); err != nil {
		t.Fatalf("Seed() error = %v", err)
	}
	afterSecond := snapshot(pool)

	if first == ([SeedSize]byte{}) {
		t.Fatal("Seed() returned zeros")
	}
	// The system generator and the clock gap are constant here, so only
	// re-keying can make consecutive seeds differ.
	if first == second {
		t.Fatal("consecutive seeds are identical: the pool was not re-keyed")
	}
	if before == afterFirst || afterFirst == afterSecond {
		t.Fatal("Seed() left the state unchanged")
	}
	if first == afterFirst || second == afterSecond {
		t.Fatal("a seed equals the state it left behind")
	}
}

func TestSeedIsDeterministicForIdenticalInputs(t *testing.T) {
	t.Parallel()

	derive := func(mix func(*Pool)) [SeedSize]byte {
		pool := newTestPool(t, repeatReader(3))
		if mix != nil {
			mix(pool)
		}
		var seed [SeedSize]byte
		if err := pool.Seed(&seed); err != nil {
			t.Fatalf("Seed() error = %v", err)
		}
		return seed
	}

	sample := func(pool *Pool) { pool.Mix("sensor", []byte{1, 2, 3}) }
	plain := derive(nil)
	if plain != derive(nil) {
		t.Fatal("identical inputs produced different seeds")
	}
	mixed := derive(sample)
	if mixed != derive(sample) {
		t.Fatal("identical mixed inputs produced different seeds")
	}

	variants := map[string][SeedSize]byte{
		"no mix":      plain,
		"mix":         mixed,
		"other bytes": derive(func(pool *Pool) { pool.Mix("sensor", []byte{1, 2, 4}) }),
		"other name":  derive(func(pool *Pool) { pool.Mix("sensos", []byte{1, 2, 3}) }),
		"empty":       derive(func(pool *Pool) { pool.Mix("sensor", nil) }),
		// The same bytes split differently between name and sample must
		// not collide.
		"moved boundary": derive(func(pool *Pool) { pool.Mix("sensor\x01", []byte{2, 3}) }),
		"mixed twice": derive(func(pool *Pool) {
			sample(pool)
			sample(pool)
		}),
	}
	seen := make(map[[SeedSize]byte]string, len(variants))
	for name, seed := range variants {
		if previous, duplicate := seen[seed]; duplicate {
			t.Errorf("%q and %q produced the same seed", name, previous)
		}
		seen[seed] = name
	}
}

// The system generator must stay the base: with the extra sources fully
// known and identical, fresh system randomness alone decides the seed.
func TestSeedAlwaysAbsorbsFreshSystemRandomness(t *testing.T) {
	t.Parallel()

	derive := func(freshByte byte) [SeedSize]byte {
		initial := bytes.Repeat([]byte{9}, StateSize)
		pool := newTestPool(t, io.MultiReader(
			bytes.NewReader(initial),
			repeatReader(freshByte),
		))
		pool.Mix("sensor", []byte("identical on both sides"))
		var seed [SeedSize]byte
		if err := pool.Seed(&seed); err != nil {
			t.Fatalf("Seed() error = %v", err)
		}
		return seed
	}

	if derive(1) == derive(2) {
		t.Fatal("seed ignores fresh system randomness")
	}
}

func TestMixIsNotReversible(t *testing.T) {
	t.Parallel()

	pool := newTestPool(t, repeatReader(5))
	start := snapshot(pool)
	sample := []byte{0xde, 0xad, 0xbe, 0xef}

	pool.Mix("sensor", sample)
	once := snapshot(pool)
	pool.Mix("sensor", sample)
	twice := snapshot(pool)

	if once == start {
		t.Fatal("Mix() left the state unchanged")
	}
	// Under XOR, mixing the same sample twice would cancel out.
	if twice == start || twice == once {
		t.Fatal("mixing a sample twice cancelled out or had no effect")
	}

	var xored [StateSize]byte
	for index := range xored {
		xored[index] = start[index] ^ sample[index%len(sample)]
	}
	if once == xored {
		t.Fatal("Mix() combined the sample with XOR")
	}
}

func TestSeedFailureLeavesPoolUntouched(t *testing.T) {
	t.Parallel()

	wantErr := errors.New("generator unplugged")
	pool := newTestPool(t, &failAfter{
		reader: repeatReader(1),
		limit:  StateSize + 5,
		err:    wantErr,
	})
	before := snapshot(pool)

	seed := [SeedSize]byte{1, 2, 3}
	err := pool.Seed(&seed)
	if !errors.Is(err, wantErr) {
		t.Fatalf("Seed() error = %v, want wrapped %v", err, wantErr)
	}
	if seed != ([SeedSize]byte{}) {
		t.Fatal("Seed() left data in the destination after a failure")
	}
	if snapshot(pool) != before {
		t.Fatal("Seed() changed the state after a failure")
	}
}

func TestNilPoolIsSafe(t *testing.T) {
	t.Parallel()

	var pool *Pool
	pool.Mix("sensor", []byte{1})

	var seed [SeedSize]byte
	if err := pool.Seed(&seed); !errors.Is(err, ErrNilPool) {
		t.Fatalf("nil Seed() error = %v, want %v", err, ErrNilPool)
	}
	if err := newTestPool(t, repeatReader(1)).Seed(nil); err == nil {
		t.Fatal("Seed(nil) succeeded")
	}
}

func TestLongSourceNameIsTruncated(t *testing.T) {
	t.Parallel()

	pool := newTestPool(t, repeatReader(1))
	before := snapshot(pool)
	pool.Mix(string(bytes.Repeat([]byte{'n'}, 1000)), []byte{1})
	if snapshot(pool) == before {
		t.Fatal("Mix() with a long source name did nothing")
	}
}

// Run with -race: many goroutines mix and extract at once.
func TestPoolIsSafeForConcurrentUse(t *testing.T) {
	t.Parallel()

	pool, err := NewPool()
	if err != nil {
		t.Fatalf("NewPool() error = %v", err)
	}

	const (
		workers = 16
		rounds  = 200
	)
	seeds := make(chan [SeedSize]byte, workers*rounds)
	var group sync.WaitGroup
	for worker := range workers {
		group.Add(2)
		go func() {
			defer group.Done()
			for round := range rounds {
				pool.Mix("worker", []byte{byte(worker), byte(round)})
			}
		}()
		go func() {
			defer group.Done()
			for range rounds {
				var seed [SeedSize]byte
				if seedErr := pool.Seed(&seed); seedErr != nil {
					t.Errorf("Seed() error = %v", seedErr)
					return
				}
				seeds <- seed
			}
		}()
	}
	group.Wait()
	close(seeds)

	seen := make(map[[SeedSize]byte]struct{}, workers*rounds)
	for seed := range seeds {
		if _, duplicate := seen[seed]; duplicate {
			t.Fatal("two extractions returned the same seed")
		}
		seen[seed] = struct{}{}
	}
	if len(seen) != workers*rounds {
		t.Fatalf("collected %d seeds, want %d", len(seen), workers*rounds)
	}
}
