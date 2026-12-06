package ui

import (
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
)

func TestPublishDetailAnchorsCapturesPositionsBeforeDeferredPublication(
	t *testing.T,
) {
	const initialY float32 = 23

	section := container.NewWithoutLayout()
	section.Move(fyne.NewPos(0, initialY))

	scroll := newSmoothScroll(container.NewWithoutLayout(), nil)
	dispatchStarted := make(chan struct{})
	releaseDispatch := make(chan struct{})
	dispatchDone := make(chan struct{})
	application := &Application{
		detailScroll: scroll,
		dispatch: func(callback func()) {
			close(dispatchStarted)
			<-releaseDispatch
			callback()
			close(dispatchDone)
		},
	}

	application.publishDetailAnchors([]*fyne.Container{section})
	<-dispatchStarted
	section.Move(fyne.NewPos(0, initialY+1))
	close(releaseDispatch)
	<-dispatchDone

	scroll.mu.Lock()
	anchors := append([]float32(nil), scroll.anchors...)
	scroll.mu.Unlock()
	if len(anchors) != 2 {
		t.Fatalf("anchor count = %d, want 2", len(anchors))
	}
	if anchors[1] != initialY {
		t.Fatalf("anchor = %v, want captured y=%v", anchors[1], initialY)
	}
}
