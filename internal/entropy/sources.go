package entropy

import (
	"encoding/binary"
	"math"
	"os"
	"runtime"
	"time"
)

// Source is one provider of raw readings.
//
// Sample appends whatever it can read to dst and returns the extended slice.
// A source that is unavailable on this device, or has nothing new, returns
// dst unchanged; it must not return an error, panic, or wait for hardware
// longer than a fraction of a second. Readings are appended in their binary
// form (for example the IEEE-754 bits of a float), not as rounded text, so
// the noise in the low bits survives.
//
// The collector calls Sample from a single background goroutine.
type Source interface {
	Name() string
	Sample(dst []byte) []byte
}

const (
	jitterRounds      = 64
	jitterScratchSize = 64 << 10
)

// JitterSource measures how long a small memory-bound computation takes,
// many times over. The differences between rounds reflect the scheduler,
// CPU caches, frequency scaling, and whatever else the machine is doing.
type JitterSource struct{}

// Name identifies the source inside the pool.
func (JitterSource) Name() string { return "cpu-jitter" }

// Sample appends the duration of each round in nanoseconds.
func (JitterSource) Sample(dst []byte) []byte {
	// A fresh allocation larger than a typical L1 cache makes both the
	// allocator and the cache hierarchy contribute to the timing.
	scratch := make([]byte, jitterScratchSize)
	var accumulator uint64 = 0x9e3779b97f4a7c15

	for range jitterRounds {
		start := time.Now()
		for step := range 512 {
			accumulator ^= accumulator << 13
			accumulator ^= accumulator >> 7
			accumulator ^= accumulator << 17
			index := (accumulator + uint64(step)) % jitterScratchSize
			scratch[index] += byte(accumulator)
			accumulator += uint64(scratch[(index*31)%jitterScratchSize])
		}
		elapsed := time.Since(start)
		dst = binary.LittleEndian.AppendUint64(dst, uint64(elapsed)) //nolint:gosec // elapsed time is never negative
		// Feeding the measurement back makes the next round's memory
		// accesses depend on this round's timing.
		accumulator += uint64(elapsed) //nolint:gosec // see above
	}
	return dst
}

// RuntimeSource reports the state of the Go runtime: allocator counters,
// garbage-collector pause history, and the number of goroutines.
type RuntimeSource struct{}

// Name identifies the source inside the pool.
func (RuntimeSource) Name() string { return "go-runtime" }

// Sample appends the current runtime counters.
func (RuntimeSource) Sample(dst []byte) []byte {
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)

	for _, value := range [...]uint64{
		stats.Alloc,
		stats.TotalAlloc,
		stats.Sys,
		stats.Mallocs,
		stats.Frees,
		stats.HeapInuse,
		stats.HeapIdle,
		stats.HeapObjects,
		stats.StackInuse,
		stats.NextGC,
		stats.LastGC,
		stats.PauseTotalNs,
		uint64(stats.NumGC),
		stats.PauseNs[(stats.NumGC+255)%256],
		uint64(runtime.NumGoroutine()), //nolint:gosec // a count
		uint64(runtime.NumCgoCall()),   //nolint:gosec // a count
	} {
		dst = binary.LittleEndian.AppendUint64(dst, value)
	}
	// The raw IEEE-754 bits keep the noise in the low end of the mantissa.
	return binary.LittleEndian.AppendUint64(
		dst,
		math.Float64bits(stats.GCCPUFraction),
	)
}

// EnvironmentSource describes the process and the machine it runs on:
// process IDs, host name, executable path, working directory, environment,
// and CPU count. Most of it never changes while the process runs, so the
// collector reads it once. It adds no secrecy against someone on the same
// machine; it makes two devices in the same state diverge.
type EnvironmentSource struct{}

// Name identifies the source inside the pool.
func (EnvironmentSource) Name() string { return "environment" }

// Sample appends the process and machine description. Every lookup that
// fails on the current platform is skipped.
func (EnvironmentSource) Sample(dst []byte) []byte {
	for _, value := range [...]int{
		os.Getpid(),
		os.Getppid(),
		os.Getuid(),
		runtime.NumCPU(),
	} {
		dst = binary.LittleEndian.AppendUint64(dst, uint64(value)) //nolint:gosec // bit pattern is hashed
	}

	appendText := func(text string) {
		dst = binary.LittleEndian.AppendUint32(dst, uint32(len(text))) //nolint:gosec // length prefix only separates fields
		dst = append(dst, text...)
	}
	appendText(runtime.GOOS + "/" + runtime.GOARCH)
	if host, err := os.Hostname(); err == nil {
		appendText(host)
	}
	if executable, err := os.Executable(); err == nil {
		appendText(executable)
	}
	if directory, err := os.Getwd(); err == nil {
		appendText(directory)
	}
	for _, variable := range os.Environ() {
		appendText(variable)
	}
	return dst
}

// Once wraps a source whose readings do not change, so that it is sampled a
// single time instead of on every poll.
func Once(source Source) Source {
	return &onceSource{source: source}
}

type onceSource struct {
	source Source
	done   bool
}

func (once *onceSource) Name() string { return once.source.Name() }

func (once *onceSource) Sample(dst []byte) []byte {
	if once.done {
		return dst
	}
	once.done = true
	return once.source.Sample(dst)
}
