// Package autolock provides a race-safe inactivity timer.
package autolock

import (
	"sync"
	"time"
)

// Timer is the stoppable subset of time.Timer used by Service.
type Timer interface {
	Stop() bool
}

// AfterFunc creates a one-shot timer.
type AfterFunc func(time.Duration, func()) Timer

// Service invokes a callback after a configurable period without Reset.
type Service struct {
	mu       sync.Mutex
	timeout  time.Duration
	callback func()
	after    AfterFunc
	timer    Timer
	token    uint64
	stopped  bool
}

// New creates and starts an inactivity service when timeout is positive.
func New(timeout time.Duration, callback func()) *Service {
	return NewWithTimer(timeout, callback, func(
		delay time.Duration,
		fire func(),
	) Timer {
		return time.AfterFunc(delay, fire)
	})
}

// NewWithTimer creates a service with deterministic timer injection.
func NewWithTimer(
	timeout time.Duration,
	callback func(),
	after AfterFunc,
) *Service {
	if after == nil {
		after = func(delay time.Duration, fire func()) Timer {
			return time.AfterFunc(delay, fire)
		}
	}
	service := &Service{
		timeout:  timeout,
		callback: callback,
		after:    after,
	}
	service.Reset()
	return service
}

// Reset restarts the inactivity countdown after meaningful activity.
func (service *Service) Reset() {
	if service == nil {
		return
	}
	service.mu.Lock()
	defer service.mu.Unlock()
	if service.stopped {
		return
	}
	service.token++
	if service.timer != nil {
		service.timer.Stop()
		service.timer = nil
	}
	if service.timeout <= 0 {
		return
	}
	token := service.token
	service.timer = service.after(service.timeout, func() {
		service.fire(token)
	})
}

// SetTimeout applies a new timeout and restarts the countdown.
// A non-positive timeout disables automatic locking.
func (service *Service) SetTimeout(timeout time.Duration) {
	if service == nil {
		return
	}
	service.mu.Lock()
	if service.stopped {
		service.mu.Unlock()
		return
	}
	service.timeout = timeout
	service.mu.Unlock()
	service.Reset()
}

// Timeout returns the current configured duration.
func (service *Service) Timeout() time.Duration {
	if service == nil {
		return 0
	}
	service.mu.Lock()
	defer service.mu.Unlock()
	return service.timeout
}

func (service *Service) fire(token uint64) {
	service.mu.Lock()
	if service.stopped || token != service.token {
		service.mu.Unlock()
		return
	}
	service.timer = nil
	service.token++
	callback := service.callback
	service.mu.Unlock()
	if callback != nil {
		callback()
	}
}

// Stop permanently cancels the service. It is safe to call more than once.
func (service *Service) Stop() {
	if service == nil {
		return
	}
	service.mu.Lock()
	defer service.mu.Unlock()
	if service.stopped {
		return
	}
	service.stopped = true
	service.token++
	if service.timer != nil {
		service.timer.Stop()
		service.timer = nil
	}
}

// Close implements common lifecycle cleanup semantics.
func (service *Service) Close() {
	service.Stop()
}
