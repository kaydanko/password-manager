package ui

import (
	"testing"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	fynetest "fyne.io/fyne/v2/test"
)

// The scrollbar seen floating over the interface during a window drag was an
// offset problem, not a painting one. A glide holds a target worked out against
// the viewport it started in; dragging the window edge changes that viewport on
// every frame, so a tick landing mid-drag wrote an offset derived from a scroll
// range that no longer existed. Past the end of the content, Fyne's bar is laid
// out beyond its own track — which is what put it somewhere it did not belong.

func newTestScroll(t *testing.T) (*smoothScroll, func()) {
	t.Helper()
	fyneApp := fynetest.NewApp()

	content := canvas.NewRectangle(nil)
	content.SetMinSize(fyne.NewSize(300, 2000))
	scroll := newSmoothScroll(content, func(work func()) { work() })
	scroll.Resize(fyne.NewSize(300, 400))
	scroll.Content.Resize(scroll.Content.MinSize())

	return scroll, func() {
		scroll.stop()
		fyneApp.Quit()
	}
}

func TestResizeClampsTheOffsetIntoRange(t *testing.T) {
	scroll, cleanup := newTestScroll(t)
	defer cleanup()

	scroll.ScrollToOffset(fyne.NewPos(0, scroll.maxOffset()))
	if scroll.Offset.Y <= 0 {
		t.Fatal("the fixture did not scroll, so nothing is under test")
	}

	// Growing the viewport shrinks the scrollable range under the current
	// offset — the exact moment the stray bar used to appear.
	scroll.Resize(fyne.NewSize(300, 1600))

	maximum := scroll.maxOffset()
	if scroll.Offset.Y > maximum {
		t.Fatalf(
			"offset %.0f is past the %.0fpx of range left after the resize",
			scroll.Offset.Y,
			maximum,
		)
	}
	if scroll.target > maximum {
		t.Fatalf(
			"the glide is still aiming at %.0f with only %.0fpx of range",
			scroll.target,
			maximum,
		)
	}
}

func TestResizeStopsAnimationsInFlight(t *testing.T) {
	scroll, cleanup := newTestScroll(t)
	defer cleanup()

	// Assembled by hand rather than by scrolling: the test driver has no
	// animation loop and runs a glide to completion the moment it is started
	// (fyne.io/fyne/v2/test/driver.go, StartAnimation), so a real one is never
	// in flight long enough to resize into.
	scroll.mu.Lock()
	scroll.animation = fyne.NewAnimation(
		glideDuration, func(float32) {},
	)
	scroll.snapTimer = time.AfterFunc(time.Hour, func() {})
	scroll.mu.Unlock()

	scroll.Resize(fyne.NewSize(300, 500))

	scroll.mu.Lock()
	defer scroll.mu.Unlock()
	if scroll.animation != nil {
		t.Fatal(
			"a glide survived the resize, so it will keep writing offsets " +
				"computed against the old viewport",
		)
	}
	if scroll.snapTimer != nil {
		t.Fatal("a pending snap survived the resize")
	}
}

// TestGlideNeverLeavesTheTrack shrinks the content under a glide and checks the
// offset it lands on. Before the per-frame clamp, a target worked out against
// the old range was written straight through, and an offset past the end of the
// content is what laid the scrollbar out beyond its own track.
func TestGlideNeverLeavesTheTrack(t *testing.T) {
	scroll, cleanup := newTestScroll(t)
	defer cleanup()

	scroll.Content.Resize(fyne.NewSize(300, 420))
	scroll.Scrolled(&fyne.ScrollEvent{Scrolled: fyne.NewDelta(0, -900)})

	maximum := scroll.maxOffset()
	if scroll.Offset.Y < 0 || scroll.Offset.Y > maximum {
		t.Fatalf(
			"the glide left the offset at %.0f, outside 0..%.0f",
			scroll.Offset.Y,
			maximum,
		)
	}
}
