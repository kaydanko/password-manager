// Package clipboard provides time-limited secret clipboard handling.
package clipboard

import (
	"crypto/sha256"
	"sync"
	"time"
)

// SecretClipboard is the interface used by the UI.
type SecretClipboard interface {
	WriteSecret(value string, ttl time.Duration)
	Clear()
	Close()
}

// Backend is the small clipboard capability needed by Adapter.
type Backend interface {
	Content() string
	SetContent(string)
}

// Timer is the stoppable subset of time.Timer used by Adapter.
type Timer interface {
	Stop() bool
}

// AfterFunc creates a one-shot timer.
type AfterFunc func(time.Duration, func()) Timer

// Dispatch moves a callback onto the clipboard/UI runtime thread when needed.
type Dispatch func(func())

// Adapter writes secrets to a clipboard and removes only the exact value it
// wrote. It retains a digest, not a second plaintext copy, while waiting.
type Adapter struct {
	mu       sync.Mutex
	backend  Backend
	after    AfterFunc
	dispatch Dispatch
	timer    Timer
	token    uint64
	closed   bool
}

var _ SecretClipboard = (*Adapter)(nil)

// NewAdapter creates a clipboard adapter with injectable timing and dispatch.
//
// This package intentionally knows nothing about the UI toolkit: Backend is
// satisfied structurally by fyne.Clipboard, and the toolkit-specific wiring
// lives in the composition root. That keeps the timing and
// clear-only-what-we-wrote logic reusable behind any interface, and is
// enforced by TestUIFrameworkIsConfinedToPresentation in tests/.
func NewAdapter(
	backend Backend,
	after AfterFunc,
	dispatch Dispatch,
) *Adapter {
	if after == nil {
		after = func(delay time.Duration, callback func()) Timer {
			return time.AfterFunc(delay, callback)
		}
	}
	if dispatch == nil {
		dispatch = func(callback func()) { callback() }
	}
	return &Adapter{
		backend:  backend,
		after:    after,
		dispatch: dispatch,
	}
}

// WriteSecret replaces the clipboard and schedules a conditional clear.
func (adapter *Adapter) WriteSecret(value string, ttl time.Duration) {
	if adapter == nil || adapter.backend == nil {
		return
	}

	digest := sha256.Sum256([]byte(value))
	adapter.mu.Lock()
	if adapter.closed {
		adapter.mu.Unlock()
		return
	}
	adapter.token++
	token := adapter.token
	if adapter.timer != nil {
		adapter.timer.Stop()
		adapter.timer = nil
	}
	adapter.backend.SetContent(value)
	adapter.timer = adapter.after(ttl, func() {
		adapter.expire(token, digest)
	})
	adapter.mu.Unlock()
}

func (adapter *Adapter) expire(token uint64, digest [sha256.Size]byte) {
	adapter.dispatch(func() {
		adapter.mu.Lock()
		defer adapter.mu.Unlock()
		if adapter.closed || token != adapter.token ||
			adapter.backend == nil {
			return
		}
		current := sha256.Sum256([]byte(adapter.backend.Content()))
		if current == digest {
			adapter.backend.SetContent("")
		}
		adapter.timer = nil
	})
}

// Clear cancels pending expiry and immediately clears the clipboard.
func (adapter *Adapter) Clear() {
	if adapter == nil {
		return
	}
	adapter.mu.Lock()
	defer adapter.mu.Unlock()
	adapter.token++
	if adapter.timer != nil {
		adapter.timer.Stop()
		adapter.timer = nil
	}
	if adapter.backend != nil {
		adapter.backend.SetContent("")
	}
}

// Close cancels future callbacks without touching the native backend. Call
// Clear before Close while the UI driver is still running when clipboard
// clearing is required. Keeping Close backend-free makes it safe to call from
// Fyne's stopped lifecycle hook, which runs after GLFW has terminated.
func (adapter *Adapter) Close() {
	if adapter == nil {
		return
	}
	adapter.mu.Lock()
	defer adapter.mu.Unlock()
	if adapter.closed {
		return
	}
	adapter.closed = true
	adapter.token++
	if adapter.timer != nil {
		adapter.timer.Stop()
		adapter.timer = nil
	}
	adapter.backend = nil
}
