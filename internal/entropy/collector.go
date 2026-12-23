package entropy

import (
	"encoding/binary"
	"math"
	"sync"
	"time"
)

const (
	// DefaultInterval is how often the collector polls its sources.
	DefaultInterval = 5 * time.Second

	// eventQueueSize bounds the interaction events waiting to be mixed. A
	// burst larger than this is dropped rather than slowing the UI down.
	eventQueueSize = 256
	eventSize      = 1 + 4 + 4 + 8

	interactionSource = "interaction"
)

// event is one user-interaction reading, stamped when it happened.
type event struct {
	kind      uint8
	x, y      float32
	monotonic uint64
}

// Collector feeds a Pool in the background: it polls sources on a timer and
// mixes in user-interaction events as they arrive. Nothing it does can block
// or fail the caller that asks the pool for a seed.
type Collector struct {
	pool     *Pool
	sources  []Source
	interval time.Duration

	events chan event
	stop   chan struct{}
	done   sync.WaitGroup

	startOnce sync.Once
	stopOnce  sync.Once
}

// NewCollector returns a stopped collector for pool. Nil sources are
// ignored. A non-positive interval selects DefaultInterval.
func NewCollector(
	pool *Pool,
	interval time.Duration,
	sources ...Source,
) *Collector {
	if interval <= 0 {
		interval = DefaultInterval
	}
	usable := make([]Source, 0, len(sources))
	for _, source := range sources {
		if source != nil {
			usable = append(usable, source)
		}
	}
	return &Collector{
		pool:     pool,
		sources:  usable,
		interval: interval,
		events:   make(chan event, eventQueueSize),
		stop:     make(chan struct{}),
	}
}

// Start launches the background goroutines. It returns immediately; the
// first poll happens in the background. Calling it again does nothing.
func (collector *Collector) Start() {
	if collector == nil || collector.pool == nil {
		return
	}
	collector.startOnce.Do(func() {
		collector.done.Add(2)
		go collector.pollSources()
		go collector.mixEvents()
	})
}

// Stop ends the background goroutines and waits for them. It is safe to
// call more than once, and before Start.
func (collector *Collector) Stop() {
	if collector == nil {
		return
	}
	collector.stopOnce.Do(func() { close(collector.stop) })
	collector.done.Wait()
}

// AddInteraction records one user-interaction reading, such as a pointer
// position or the moment of a key press. It never blocks: the reading is
// queued for the background goroutine, and dropped if the queue is full.
// kind tells readings apart; x and y are hashed as raw IEEE-754 bits.
func (collector *Collector) AddInteraction(kind uint8, x, y float32) {
	if collector == nil || collector.pool == nil {
		return
	}
	monotonic, _ := collector.pool.clock()
	select {
	case collector.events <- event{
		kind:      kind,
		x:         x,
		y:         y,
		monotonic: monotonic,
	}:
	default:
	}
}

func (collector *Collector) pollSources() {
	defer collector.done.Done()

	var buffer []byte
	poll := func(sources []Source) {
		for _, source := range sources {
			select {
			case <-collector.stop:
				return
			default:
			}
			buffer = collector.sample(source, buffer[:0])
			if len(buffer) > 0 {
				collector.pool.Mix(source.Name(), buffer)
			}
			// Clear the whole backing array: a shorter sample must not
			// leave the tail of a longer one behind.
			clear(buffer[:cap(buffer)])
		}
	}

	poll(collector.sources)

	ticker := time.NewTicker(collector.interval)
	defer ticker.Stop()
	for {
		select {
		case <-collector.stop:
			return
		case <-ticker.C:
			poll(collector.sources)
		}
	}
}

// sample reads one source. A provider that panics is treated as having
// nothing to report: optional telemetry must never take the application down.
func (collector *Collector) sample(
	source Source,
	buffer []byte,
) (result []byte) {
	defer func() {
		if recover() != nil {
			result = buffer[:0]
		}
	}()
	return source.Sample(buffer)
}

func (collector *Collector) mixEvents() {
	defer collector.done.Done()

	var encoded [eventSize]byte
	for {
		select {
		case <-collector.stop:
			return
		case received := <-collector.events:
			encoded[0] = received.kind
			binary.LittleEndian.PutUint32(
				encoded[1:],
				math.Float32bits(received.x),
			)
			binary.LittleEndian.PutUint32(
				encoded[5:],
				math.Float32bits(received.y),
			)
			binary.LittleEndian.PutUint64(encoded[9:], received.monotonic)
			collector.pool.Mix(interactionSource, encoded[:])
			clear(encoded[:])
		}
	}
}
