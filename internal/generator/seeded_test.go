package generator

import (
	"bytes"
	"crypto/rand"
	"errors"
	"math"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/chacha20"
)

// fixedSeeds hands out the same seed every time and counts the requests.
type fixedSeeds struct {
	mu    sync.Mutex
	seed  [SeedSize]byte
	calls int
	err   error
}

func (seeds *fixedSeeds) Seed(seed *[SeedSize]byte) error {
	seeds.mu.Lock()
	defer seeds.mu.Unlock()
	seeds.calls++
	if seeds.err != nil {
		return seeds.err
	}
	*seed = seeds.seed
	return nil
}

// systemSeeds stands in for the entropy pool: a fresh seed from crypto/rand
// for every password.
type systemSeeds struct{}

func (systemSeeds) Seed(seed *[SeedSize]byte) error {
	_, err := rand.Read(seed[:])
	return err
}

var allClasses = PasswordOptions{
	Length:    64,
	Lowercase: true,
	Uppercase: true,
	Digits:    true,
	Symbols:   true,
}

func TestSeededGeneratorRequestsOneSeedPerPassword(t *testing.T) {
	t.Parallel()

	seeds := &fixedSeeds{}
	generator := NewSeededGenerator(seeds)
	for range 3 {
		if _, err := generator.Generate(allClasses); err != nil {
			t.Fatalf("Generate() error = %v", err)
		}
	}
	if seeds.calls != 3 {
		t.Fatalf("seed source called %d times, want 3", seeds.calls)
	}
}

func TestSeededGeneratorIsAFunctionOfTheSeed(t *testing.T) {
	t.Parallel()

	generate := func(seedByte byte) string {
		seeds := &fixedSeeds{}
		seeds.seed[0] = seedByte
		password, err := NewSeededGenerator(seeds).Generate(allClasses)
		if err != nil {
			t.Fatalf("Generate() error = %v", err)
		}
		return password
	}

	first, repeated, other := generate(1), generate(1), generate(2)
	if first != repeated {
		t.Fatal("the same seed produced different passwords")
	}
	if first == other {
		t.Fatal("different seeds produced the same password")
	}
}

// The stream must be the standard ChaCha20 keystream under the seed's key
// and nonce, not a home-made expansion.
func TestKeystreamIsChaCha20(t *testing.T) {
	t.Parallel()

	seeds := &fixedSeeds{}
	for index := range seeds.seed {
		seeds.seed[index] = byte(index)
	}
	source, err := NewSeededGenerator(seeds).randomSource()
	if err != nil {
		t.Fatalf("randomSource() error = %v", err)
	}
	got := bytes.Repeat([]byte{0xff}, 200)
	if _, err := source.Read(got); err != nil {
		t.Fatalf("Read() error = %v", err)
	}

	cipher, err := chacha20.NewUnauthenticatedCipher(
		seeds.seed[:32],
		seeds.seed[32:44],
	)
	if err != nil {
		t.Fatalf("NewUnauthenticatedCipher() error = %v", err)
	}
	want := make([]byte, 200)
	cipher.XORKeyStream(want, want)

	if !bytes.Equal(got, want) {
		t.Fatal("keystream differs from ChaCha20 under the seed")
	}
}

func TestSeededGeneratorPropagatesSeedError(t *testing.T) {
	t.Parallel()

	wantErr := errors.New("entropy pool failed")
	password, err := NewSeededGenerator(&fixedSeeds{err: wantErr}).
		Generate(allClasses)
	if !errors.Is(err, wantErr) {
		t.Fatalf("Generate() error = %v, want wrapped %v", err, wantErr)
	}
	if password != "" {
		t.Fatalf("Generate() password = %q after a seed error, want empty", password)
	}
}

func TestSeededGeneratorWithoutSeedSourceUsesSystemGenerator(t *testing.T) {
	t.Parallel()

	password, err := NewSeededGenerator(nil).Generate(allClasses)
	if err != nil {
		t.Fatalf("Generate() error = %v", err)
	}
	if len(password) != allClasses.Length {
		t.Fatalf("len(password) = %d, want %d", len(password), allClasses.Length)
	}
}

func TestSeededGeneratorHonorsOptions(t *testing.T) {
	t.Parallel()

	options := allClasses
	options.Length = 12
	options.ExcludeAmbiguous = true
	options.RequireEachClass = true

	generator := NewSeededGenerator(systemSeeds{})
	for range 200 {
		password, err := generator.Generate(options)
		if err != nil {
			t.Fatalf("Generate() error = %v", err)
		}
		if len(password) != options.Length {
			t.Fatalf("len(password) = %d, want %d", len(password), options.Length)
		}
		if strings.ContainsAny(password, AmbiguousCharacters) {
			t.Fatalf("password %q contains an ambiguous character", password)
		}
		for _, class := range []string{Lowercase, Uppercase, Digits, Symbols} {
			if !strings.ContainsAny(password, class) {
				t.Fatalf("password %q has no character from %q", password, class)
			}
		}
	}
}

// Run with -race: one generator shared by many goroutines.
func TestSeededGeneratorIsSafeForConcurrentUse(t *testing.T) {
	t.Parallel()

	generator := NewSeededGenerator(systemSeeds{})
	const workers, rounds = 16, 50

	passwords := make(chan string, workers*rounds)
	var group sync.WaitGroup
	for range workers {
		group.Add(1)
		go func() {
			defer group.Done()
			for range rounds {
				password, err := generator.Generate(allClasses)
				if err != nil {
					t.Errorf("Generate() error = %v", err)
					return
				}
				passwords <- password
			}
		}()
	}
	group.Wait()
	close(passwords)

	seen := make(map[string]struct{}, workers*rounds)
	for password := range passwords {
		if _, duplicate := seen[password]; duplicate {
			t.Fatalf("password %q was generated twice", password)
		}
		seen[password] = struct{}{}
	}
}

// Every 16-bit value is fed through randomIndex once. Rejection sampling is
// unbiased exactly when each index is then accepted the same number of
// times; `value % bound` without rejection would favor the low indexes.
func TestRandomIndexHasNoModuloBias(t *testing.T) {
	t.Parallel()

	bounds := []int{
		2, 3, 10, 26, 62,
		len(Lowercase + Uppercase + Digits + Symbols),
		len(withoutAmbiguous(Lowercase + Uppercase + Digits + Symbols)),
		255, 256, 257, 1000, 4096, 40000, 65535, 65536,
	}
	for _, bound := range bounds {
		counts := make([]int, bound)
		rejected := 0
		for value := range randomValueRange {
			// The sentinel 0x0000 is always accepted, so a rejected value
			// shows up as a read of all four bytes.
			source := bytes.NewReader([]byte{
				byte(value >> 8), byte(value), 0x00, 0x00,
			})
			index, err := randomIndex(source, bound)
			if err != nil {
				t.Fatalf("randomIndex(%d) error = %v", bound, err)
			}
			if source.Len() == 0 {
				rejected++
				continue
			}
			counts[index]++
		}

		want := randomValueRange / bound
		for index, count := range counts {
			if count != want {
				t.Fatalf(
					"bound %d: index %d accepted %d values, want %d for every index",
					bound, index, count, want,
				)
			}
		}
		if wantRejected := randomValueRange % bound; rejected != wantRejected {
			t.Fatalf("bound %d: rejected %d values, want %d", bound, rejected, wantRejected)
		}
	}
}

// chiSquareLimit approximates the chi-square quantile for the given degrees
// of freedom at a standard-normal deviate (Wilson-Hilferty).
func chiSquareLimit(degrees int, deviate float64) float64 {
	spread := 2.0 / (9.0 * float64(degrees))
	return float64(degrees) *
		math.Pow(1-spread+deviate*math.Sqrt(spread), 3)
}

// A uniform generator exceeds this limit about once in a hundred million
// runs, while a 3% skew on one character fails it reliably.
const uniformityDeviate = 5.6

func TestSeededGeneratorCharactersAreUniform(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		options PasswordOptions
	}{
		{name: "all classes", options: allClasses},
		{
			name: "without ambiguous",
			options: PasswordOptions{
				Lowercase: true, Uppercase: true, Digits: true,
				Symbols: true, ExcludeAmbiguous: true,
			},
		},
		{name: "digits", options: PasswordOptions{Digits: true}},
		{
			name:    "alphanumeric",
			options: PasswordOptions{Lowercase: true, Uppercase: true, Digits: true},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			options := test.options
			options.Length = MaxPasswordLength
			_, alphabet, err := characterSets(options)
			if err != nil {
				t.Fatalf("characterSets() error = %v", err)
			}

			const passwords = 100
			generator := NewSeededGenerator(systemSeeds{})
			counts := make(map[byte]int, len(alphabet))
			positions := make([][]int, 2)
			for half := range positions {
				positions[half] = make([]int, len(alphabet))
			}
			for range passwords {
				password, generateErr := generator.Generate(options)
				if generateErr != nil {
					t.Fatalf("Generate() error = %v", generateErr)
				}
				for position := range len(password) {
					counts[password[position]]++
					// Each half of the password must be uniform on its
					// own, which a biased shuffle would break.
					half := position * 2 / len(password)
					positions[half][strings.IndexByte(alphabet, password[position])]++
				}
			}

			total := passwords * options.Length
			observed := make([]int, len(alphabet))
			for index := range len(alphabet) {
				observed[index] = counts[alphabet[index]]
			}
			if len(counts) != len(alphabet) {
				t.Fatalf("saw %d distinct characters, want %d", len(counts), len(alphabet))
			}

			limit := chiSquareLimit(len(alphabet)-1, uniformityDeviate)
			check := func(label string, observed []int, total int) {
				expected := float64(total) / float64(len(observed))
				statistic := 0.0
				for _, count := range observed {
					difference := float64(count) - expected
					statistic += difference * difference / expected
				}
				if statistic > limit {
					t.Errorf(
						"%s: chi-square = %.1f over %d characters, limit %.1f",
						label, statistic, len(observed), limit,
					)
				}
			}
			check("whole password", observed, total)
			check("first half", positions[0], total/2)
			check("second half", positions[1], total/2)
		})
	}
}

// The uniformity check has to be able to fail: a generator with the classic
// `byte % len(alphabet)` bug must not pass it.
func TestUniformityCheckDetectsModuloBias(t *testing.T) {
	t.Parallel()

	const alphabetSize = 84
	observed := make([]int, alphabetSize)
	buffer := make([]byte, 400_000)
	if _, err := rand.Read(buffer); err != nil {
		t.Fatalf("rand.Read() error = %v", err)
	}
	for _, value := range buffer {
		observed[int(value)%alphabetSize]++
	}

	expected := float64(len(buffer)) / alphabetSize
	statistic := 0.0
	for _, count := range observed {
		difference := float64(count) - expected
		statistic += difference * difference / expected
	}
	if limit := chiSquareLimit(alphabetSize-1, uniformityDeviate); statistic <= limit {
		t.Fatalf("biased sampling scored %.1f, under the limit %.1f", statistic, limit)
	}
}
