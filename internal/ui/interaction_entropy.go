package ui

import (
	"sync/atomic"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/driver/desktop"
)

// InteractionEntropy receives raw readings of user interaction: when
// something happened and, for pointer events, where. The entropy pool mixes
// them in as a supplement to the system random number generator.
//
// Implementations must return immediately, because they are called on the UI
// goroutine for every pointer movement. Readings never include which key was
// pressed or what was typed.
type InteractionEntropy interface {
	AddInteraction(kind uint8, x, y float32)
}

// Kinds of interaction reading. The values only tell readings apart inside
// the pool; they carry no other meaning.
const (
	interactionActivity uint8 = iota + 1
	interactionPointerMove
	interactionTap
	interactionScroll
)

// interactionEntropySink is process-wide because pointer events are
// delivered to leaf widgets, which hold no reference to the Application.
// It is only ever a write-only sink, so sharing it leaks nothing between
// shells.
var interactionEntropySink atomic.Pointer[InteractionEntropy]

// SetInteractionEntropy installs the sink for interaction readings. A nil
// sink stops the readings.
func (application *Application) SetInteractionEntropy(
	sink InteractionEntropy,
) {
	if sink == nil {
		interactionEntropySink.Store(nil)
		return
	}
	interactionEntropySink.Store(&sink)
}

func stirInteraction(kind uint8, x, y float32) {
	if sink := interactionEntropySink.Load(); sink != nil {
		(*sink).AddInteraction(kind, x, y)
	}
}

func stirPointer(kind uint8, event *fyne.PointEvent) {
	if event == nil {
		stirInteraction(kind, 0, 0)
		return
	}
	stirInteraction(
		kind,
		event.AbsolutePosition.X,
		event.AbsolutePosition.Y,
	)
}

func stirMouse(event *desktop.MouseEvent) {
	if event == nil {
		return
	}
	stirPointer(interactionPointerMove, &event.PointEvent)
}
