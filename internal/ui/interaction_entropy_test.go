package ui

import (
	"sync"
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/driver/desktop"
)

type recordedInteraction struct {
	kind uint8
	x, y float32
}

type interactionRecorder struct {
	mu       sync.Mutex
	readings []recordedInteraction
}

func (recorder *interactionRecorder) AddInteraction(kind uint8, x, y float32) {
	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	recorder.readings = append(recorder.readings, recordedInteraction{kind, x, y})
}

func (recorder *interactionRecorder) count(want recordedInteraction) int {
	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	matches := 0
	for _, reading := range recorder.readings {
		if reading == want {
			matches++
		}
	}
	return matches
}

// Not parallel: the sink is process-wide. Other tests may add readings of
// their own while this one runs, so it looks for its own distinctive
// coordinates instead of counting everything.
func TestInteractionReadingsReachTheSink(t *testing.T) {
	recorder := &interactionRecorder{}
	application := &Application{}
	application.SetInteractionEntropy(recorder)
	t.Cleanup(func() { application.SetInteractionEntropy(nil) })

	application.touch()
	if recorder.count(recordedInteraction{kind: interactionActivity}) == 0 {
		t.Error("touch() did not report the moment of the action")
	}

	move := &desktop.MouseEvent{PointEvent: fyne.PointEvent{
		AbsolutePosition: fyne.NewPos(7001.25, 7002.5),
	}}
	(&sidebarIcon{}).MouseMoved(move)
	(&sidebarRow{}).MouseMoved(move)
	(&toggleSwitch{}).MouseMoved(move)
	(&gradientButton{}).MouseMoved(move)
	wantMove := recordedInteraction{interactionPointerMove, 7001.25, 7002.5}
	if got := recorder.count(wantMove); got != 4 {
		t.Errorf("pointer movement reported %d times, want 4", got)
	}

	tap := &fyne.PointEvent{AbsolutePosition: fyne.NewPos(7003.75, 7004.125)}
	(&sidebarIcon{}).Tapped(tap)
	(&mobileNavAction{}).Tapped(tap)
	wantTap := recordedInteraction{interactionTap, 7003.75, 7004.125}
	if got := recorder.count(wantTap); got != 2 {
		t.Errorf("tap reported %d times, want 2", got)
	}

	// Events without a position, and a removed sink, must be harmless.
	stirMouse(nil)
	stirPointer(interactionTap, nil)
	application.SetInteractionEntropy(nil)
	application.touch()
	stirInteraction(interactionScroll, 1, 2)
	if got := recorder.count(recordedInteraction{interactionScroll, 1, 2}); got != 0 {
		t.Errorf("a removed sink still received %d readings", got)
	}
}
