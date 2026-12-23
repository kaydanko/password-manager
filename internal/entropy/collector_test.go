package entropy

import (
	"sync/atomic"
	"testing"
	"time"
)

// stubSource returns a fixed sample and counts how often it is polled.
type stubSource struct {
	name   string
	sample []byte
	polls  atomic.Int64
	panics bool
}

func (source *stubSource) Name() string { return source.name }

func (source *stubSource) Sample(dst []byte) []byte {
	source.polls.Add(1)
	if source.panics {
		panic("sensor driver crashed")
	}
	return append(dst, source.sample...)
}

func waitFor(t *testing.T, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met within 5s")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestCollectorMixesAvailableSources(t *testing.T) {
	t.Parallel()

	pool := newTestPool(t, repeatReader(1))
	before := snapshot(pool)
	source := &stubSource{name: "stub", sample: []byte{1, 2, 3}}

	collector := NewCollector(pool, time.Millisecond, source)
	collector.Start()
	collector.Start() // a second Start must not launch more goroutines
	waitFor(t, func() bool { return source.polls.Load() >= 3 })
	collector.Stop()

	if snapshot(pool) == before {
		t.Fatal("collector did not mix the source into the pool")
	}
}

// A device with no sensors at all, or with sensors that return nothing,
// must behave exactly like one that has them.
func TestCollectorToleratesMissingAndEmptySources(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		sources []Source
	}{
		{name: "no sources"},
		{name: "nil source", sources: []Source{nil}},
		{name: "empty source", sources: []Source{&stubSource{name: "empty"}}},
		{
			name: "panicking source",
			sources: []Source{
				&stubSource{name: "broken", sample: []byte{1}, panics: true},
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			pool := newTestPool(t, repeatReader(1))
			before := snapshot(pool)

			collector := NewCollector(pool, time.Millisecond, test.sources...)
			collector.Start()
			for _, source := range test.sources {
				if stub, ok := source.(*stubSource); ok {
					waitFor(t, func() bool { return stub.polls.Load() >= 2 })
				}
			}
			collector.Stop()

			if snapshot(pool) != before {
				t.Fatal("a source with nothing to report changed the pool")
			}
			var seed [SeedSize]byte
			if err := pool.Seed(&seed); err != nil {
				t.Fatalf("Seed() without sources error = %v", err)
			}
			if seed == ([SeedSize]byte{}) {
				t.Fatal("Seed() without sources returned zeros")
			}
		})
	}
}

func TestCollectorKeepsPollingAfterSourcePanics(t *testing.T) {
	t.Parallel()

	pool := newTestPool(t, repeatReader(1))
	broken := &stubSource{name: "broken", panics: true}
	healthy := &stubSource{name: "healthy", sample: []byte{1}}

	collector := NewCollector(pool, time.Millisecond, broken, healthy)
	collector.Start()
	waitFor(t, func() bool { return healthy.polls.Load() >= 3 })
	collector.Stop()

	if broken.polls.Load() < 3 {
		t.Fatalf("broken source polled %d times, want >= 3", broken.polls.Load())
	}
}

func TestCollectorMixesInteractionEvents(t *testing.T) {
	t.Parallel()

	pool := newTestPool(t, repeatReader(1))
	before := snapshot(pool)

	collector := NewCollector(pool, time.Hour)
	collector.Start()
	collector.AddInteraction(1, 12.5, 99.25)
	waitFor(t, func() bool { return snapshot(pool) != before })
	collector.Stop()
}

// The UI calls AddInteraction for every pointer movement. It must return
// at once even when nothing drains the queue.
func TestAddInteractionNeverBlocks(t *testing.T) {
	t.Parallel()

	pool := newTestPool(t, repeatReader(1))
	collector := NewCollector(pool, time.Hour) // never started

	finished := make(chan struct{})
	go func() {
		defer close(finished)
		for index := range eventQueueSize * 4 {
			collector.AddInteraction(2, float32(index), 0)
		}
	}()
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		t.Fatal("AddInteraction blocked on a full queue")
	}
	if queued := len(collector.events); queued != eventQueueSize {
		t.Fatalf("queued %d events, want the queue bound %d", queued, eventQueueSize)
	}
}

func TestCollectorLifecycleEdgeCases(t *testing.T) {
	t.Parallel()

	var missing *Collector
	missing.Start()
	missing.AddInteraction(1, 0, 0)
	missing.Stop()

	withoutPool := NewCollector(nil, 0)
	withoutPool.Start()
	withoutPool.AddInteraction(1, 0, 0)
	withoutPool.Stop()
	if withoutPool.interval != DefaultInterval {
		t.Fatalf("interval = %v, want default %v", withoutPool.interval, DefaultInterval)
	}

	collector := NewCollector(newTestPool(t, repeatReader(1)), time.Millisecond)
	collector.Stop() // before Start
	collector.Start()
	collector.Stop()
	collector.Stop()
	collector.AddInteraction(1, 0, 0) // after Stop
}

func TestUniversalSources(t *testing.T) {
	t.Parallel()

	jitter := JitterSource{}.Sample(nil)
	if len(jitter) != jitterRounds*8 {
		t.Fatalf("jitter sample is %d bytes, want %d", len(jitter), jitterRounds*8)
	}
	if len(RuntimeSource{}.Sample(nil)) == 0 {
		t.Fatal("runtime source returned nothing")
	}
	if len(EnvironmentSource{}.Sample(nil)) == 0 {
		t.Fatal("environment source returned nothing")
	}

	prefix := []byte{0xaa}
	for _, source := range []Source{
		JitterSource{}, RuntimeSource{}, EnvironmentSource{},
	} {
		if source.Name() == "" {
			t.Errorf("%T has no name", source)
		}
		sample := source.Sample(prefix)
		if len(sample) <= 1 || sample[0] != 0xaa {
			t.Errorf("%s did not append to the given slice", source.Name())
		}
	}
}

func TestOnceSamplesASingleTime(t *testing.T) {
	t.Parallel()

	stub := &stubSource{name: "static", sample: []byte{1, 2}}
	once := Once(stub)
	if once.Name() != "static" {
		t.Fatalf("Name() = %q, want %q", once.Name(), "static")
	}
	if first := once.Sample(nil); len(first) != 2 {
		t.Fatalf("first sample is %d bytes, want 2", len(first))
	}
	if second := once.Sample(nil); len(second) != 0 {
		t.Fatalf("second sample is %d bytes, want 0", len(second))
	}
	if stub.polls.Load() != 1 {
		t.Fatalf("wrapped source polled %d times, want 1", stub.polls.Load())
	}
}
