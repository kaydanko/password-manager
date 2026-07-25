package clipboard

import (
	"sync"
	"testing"
	"time"
)

type fakeClipboard struct {
	mu      sync.Mutex
	content string
}

func (clipboard *fakeClipboard) Content() string {
	clipboard.mu.Lock()
	defer clipboard.mu.Unlock()
	return clipboard.content
}

func (clipboard *fakeClipboard) SetContent(content string) {
	clipboard.mu.Lock()
	defer clipboard.mu.Unlock()
	clipboard.content = content
}

type manualTimer struct {
	mu       sync.Mutex
	callback func()
	stopped  bool
}

func (timer *manualTimer) Stop() bool {
	timer.mu.Lock()
	defer timer.mu.Unlock()
	wasActive := !timer.stopped
	timer.stopped = true
	return wasActive
}

func (timer *manualTimer) Fire() {
	timer.mu.Lock()
	callback := timer.callback
	stopped := timer.stopped
	timer.mu.Unlock()
	if !stopped {
		callback()
	}
}

type manualTimers struct {
	mu     sync.Mutex
	timers []*manualTimer
}

func (timers *manualTimers) After(
	_ time.Duration,
	callback func(),
) Timer {
	timer := &manualTimer{callback: callback}
	timers.mu.Lock()
	timers.timers = append(timers.timers, timer)
	timers.mu.Unlock()
	return timer
}

func (timers *manualTimers) At(index int) *manualTimer {
	timers.mu.Lock()
	defer timers.mu.Unlock()
	return timers.timers[index]
}

func TestAdapterClearsOnlyUnchangedSecret(t *testing.T) {
	backend := &fakeClipboard{}
	timers := &manualTimers{}
	adapter := NewAdapter(backend, timers.After, nil)

	adapter.WriteSecret("secret", time.Minute)
	if got := backend.Content(); got != "secret" {
		t.Fatalf("clipboard content = %q, want secret", got)
	}
	backend.SetContent("user replacement")
	timers.At(0).Fire()
	if got := backend.Content(); got != "user replacement" {
		t.Fatalf("expiry overwrote newer clipboard content: %q", got)
	}
}

func TestAdapterTokenPreventsLateClear(t *testing.T) {
	backend := &fakeClipboard{}
	timers := &manualTimers{}
	adapter := NewAdapter(backend, timers.After, nil)

	adapter.WriteSecret("first", time.Minute)
	first := timers.At(0)
	adapter.WriteSecret("second", time.Minute)
	first.callback()
	if got := backend.Content(); got != "second" {
		t.Fatalf("late callback cleared current secret: %q", got)
	}

	timers.At(1).Fire()
	if got := backend.Content(); got != "" {
		t.Fatalf("current expiry did not clear clipboard: %q", got)
	}
}

func TestAdapterClearAndCloseCancelTimers(t *testing.T) {
	backend := &fakeClipboard{}
	timers := &manualTimers{}
	adapter := NewAdapter(backend, timers.After, nil)

	adapter.WriteSecret("first", time.Minute)
	adapter.Clear()
	if got := backend.Content(); got != "" {
		t.Fatalf("Clear content = %q", got)
	}
	timers.At(0).Fire()

	adapter.WriteSecret("second", time.Minute)
	adapter.Close()
	if got := backend.Content(); got != "second" {
		t.Fatalf("Close touched native content: %q", got)
	}
	adapter.WriteSecret("ignored", time.Minute)
	if got := backend.Content(); got != "second" {
		t.Fatalf("closed adapter accepted write: %q", got)
	}
}
