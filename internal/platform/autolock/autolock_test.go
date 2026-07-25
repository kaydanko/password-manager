package autolock

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeTimer struct {
	mu       sync.Mutex
	callback func()
	stopped  bool
}

func (timer *fakeTimer) Stop() bool {
	timer.mu.Lock()
	defer timer.mu.Unlock()
	active := !timer.stopped
	timer.stopped = true
	return active
}

func (timer *fakeTimer) FireIgnoringStop() {
	timer.mu.Lock()
	callback := timer.callback
	timer.mu.Unlock()
	callback()
}

type fakeTimers struct {
	mu     sync.Mutex
	timers []*fakeTimer
	delays []time.Duration
}

func (timers *fakeTimers) After(
	delay time.Duration,
	callback func(),
) Timer {
	timer := &fakeTimer{callback: callback}
	timers.mu.Lock()
	timers.timers = append(timers.timers, timer)
	timers.delays = append(timers.delays, delay)
	timers.mu.Unlock()
	return timer
}

func (timers *fakeTimers) At(index int) *fakeTimer {
	timers.mu.Lock()
	defer timers.mu.Unlock()
	return timers.timers[index]
}

func TestServiceResetRejectsLateTimerAndFiresCurrent(t *testing.T) {
	timers := &fakeTimers{}
	var fired atomic.Int32
	service := NewWithTimer(
		time.Minute,
		func() { fired.Add(1) },
		timers.After,
	)
	first := timers.At(0)

	service.Reset()
	first.FireIgnoringStop()
	if got := fired.Load(); got != 0 {
		t.Fatalf("late timer fired callback %d times", got)
	}
	timers.At(1).FireIgnoringStop()
	if got := fired.Load(); got != 1 {
		t.Fatalf("current timer fired callback %d times, want 1", got)
	}
}

func TestServiceSetTimeoutAndDisable(t *testing.T) {
	timers := &fakeTimers{}
	service := NewWithTimer(time.Minute, nil, timers.After)

	service.SetTimeout(5 * time.Minute)
	if got := service.Timeout(); got != 5*time.Minute {
		t.Fatalf("Timeout = %v", got)
	}
	timers.mu.Lock()
	gotDelay := timers.delays[1]
	timers.mu.Unlock()
	if gotDelay != 5*time.Minute {
		t.Fatalf("scheduled delay = %v", gotDelay)
	}

	service.SetTimeout(0)
	if got := len(timers.timers); got != 2 {
		t.Fatalf("disabled service created timer; count = %d", got)
	}
}

func TestServiceStopPreventsFireAndReset(t *testing.T) {
	timers := &fakeTimers{}
	var fired atomic.Int32
	service := NewWithTimer(
		time.Minute,
		func() { fired.Add(1) },
		timers.After,
	)
	timer := timers.At(0)

	service.Stop()
	service.Stop()
	service.Reset()
	timer.FireIgnoringStop()
	if got := fired.Load(); got != 0 {
		t.Fatalf("stopped service fired callback %d times", got)
	}
	if got := len(timers.timers); got != 1 {
		t.Fatalf("stopped Reset created timer; count = %d", got)
	}
}
