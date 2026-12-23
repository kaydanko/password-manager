package ui

import (
	"image/color"
	"math"
	"sync"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"
)

// Scrolling behaviour constants.
const (
	// glideDuration is how long the view takes to reach a new target after a
	// wheel notch. Short enough not to feel laggy, long enough to read as
	// motion rather than a jump.
	glideDuration = 130 * time.Millisecond

	// snapDelay is how long scrolling must be idle before the view settles
	// onto a section anchor. Snapping sooner fights the user mid-gesture.
	snapDelay = 180 * time.Millisecond

	// snapAnimation is the duration of the settle itself.
	snapAnimation = 200 * time.Millisecond

	// snapThreshold is how near an anchor must be, in pixels, to attract the
	// view. Beyond this the user is reading between sections and moving them
	// would be obnoxious.
	snapThreshold = 56

	// wheelAmplification converts a discrete wheel notch into a travel
	// distance. Trackpads deliver many small deltas, which accumulate into
	// the same target and therefore stay pixel-smooth.
	wheelAmplification = 2.2

	// inputScrollDamping is the share of a wheel delta that still reaches the
	// surrounding scroll container while the pointer rests over an input
	// field.
	//
	// Passing all of it through would make the field indistinguishable from
	// empty space; passing none is the behaviour this exists to remove. A
	// fraction reads as the field gently resisting, which is what a control
	// that could plausibly have scrolled itself should feel like.
	inputScrollDamping = 0.45
)

// smoothScroll wraps container.Scroll with eased scrolling and optional
// snapping to section anchors.
//
// Fyne applies scroll deltas to the offset directly, so a mouse wheel moves
// the view in visible steps and nothing decelerates. This widget keeps a
// target offset, animates the real offset toward it, and — once the user
// stops — settles on the nearest registered anchor so a section heading lands
// at the top of the viewport instead of halfway up it.
//
// Trackpad input is deliberately not slowed down: many small deltas converge
// on the target within a frame or two, so the gesture still tracks the finger.
type smoothScroll struct {
	*container.Scroll

	mu        sync.Mutex
	target    float32
	animation *fyne.Animation
	snapTimer *time.Timer

	// anchors are content-space Y offsets that the view prefers to rest on.
	anchors []float32

	// dispatch marshals work onto the UI thread. Injected so tests can run
	// without a driver.
	dispatch func(func())
}

// newSmoothScroll wraps content in an eased, snapping scroll container.
func newSmoothScroll(
	content fyne.CanvasObject,
	dispatch func(func()),
) *smoothScroll {
	if dispatch == nil {
		dispatch = func(work func()) { work() }
	}
	scroll := &smoothScroll{
		Scroll:   container.NewVScroll(content),
		dispatch: dispatch,
	}
	return scroll
}

// SetAnchors replaces the snap points, in content coordinates.
func (scroll *smoothScroll) SetAnchors(anchors []float32) {
	scroll.mu.Lock()
	defer scroll.mu.Unlock()
	scroll.anchors = append([]float32(nil), anchors...)
}

// Scrolled intercepts wheel and trackpad input.
func (scroll *smoothScroll) Scrolled(event *fyne.ScrollEvent) {
	if event != nil {
		stirInteraction(
			interactionScroll,
			event.Scrolled.DX,
			event.Scrolled.DY,
		)
	}
	maximum := scroll.maxOffset()
	if maximum <= 0 {
		scroll.Scroll.Scrolled(event)
		return
	}

	scroll.mu.Lock()
	// Start from the current position when no glide is in flight, so an
	// interrupted gesture does not jump back to a stale target.
	if scroll.animation == nil {
		scroll.target = scroll.Offset.Y
	}
	scroll.target = clampOffset(
		scroll.target-event.Scrolled.DY*wheelAmplification,
		maximum,
	)
	target := scroll.target
	scroll.mu.Unlock()

	scroll.glideTo(target, glideDuration)
	scroll.scheduleSnap()
}

// Resize takes the view out of motion before the new size is applied.
//
// A glide holds a target computed against the old viewport. Dragging the window
// edge changes the viewport on every frame, so a tick that lands mid-drag writes
// an offset derived from a scroll range that no longer exists — past the end of
// the content, which moves the content up under the header and leaves the
// scrollbar drawn at a position outside its own track. That is the stray bar
// seen floating over the interface during a resize.
//
// Stopping the animation and re-clamping the target is what makes a resize
// settle instead of fight: after it, the only thing deciding the offset is
// Fyne's own clamp inside ScrollToOffset.
func (scroll *smoothScroll) Resize(size fyne.Size) {
	if size == scroll.Size() {
		return
	}
	scroll.stop()
	scroll.Scroll.Resize(size)

	scroll.mu.Lock()
	scroll.target = clampOffset(scroll.Offset.Y, scroll.maxOffset())
	scroll.mu.Unlock()
}

// glideTo animates the offset toward a target with an ease-out curve.
func (scroll *smoothScroll) glideTo(target float32, duration time.Duration) {
	start := scroll.Offset.Y
	if math.Abs(float64(target-start)) < 0.5 {
		return
	}

	scroll.mu.Lock()
	if scroll.animation != nil {
		scroll.animation.Stop()
	}
	animation := fyne.NewAnimation(duration, func(progress float32) {
		// Cubic ease-out: fast departure, gentle arrival.
		eased := 1 - float32(math.Pow(float64(1-progress), 3))
		// Re-clamped every frame rather than once at the start: the viewport can
		// change under a running glide, and an offset past the end of the
		// content is what draws a scrollbar outside its track.
		offset := clampOffset(start+(target-start)*eased, scroll.maxOffset())
		// ScrollToOffset rather than writing Offset and calling Refresh.
		// Scroll.Refresh refreshes the whole content tree, so the old form
		// re-measured every field in the detail pane sixty times a second for
		// the length of a wheel gesture; this updates the bars and the position
		// and nothing else.
		scroll.ScrollToOffset(fyne.NewPos(scroll.Offset.X, offset))
		if progress >= 1 {
			scroll.mu.Lock()
			scroll.animation = nil
			scroll.mu.Unlock()
		}
	})
	animation.Curve = func(value float32) float32 { return value }
	scroll.animation = animation
	scroll.mu.Unlock()

	animation.Start()
}

// scheduleSnap settles the view on the nearest anchor once scrolling stops.
func (scroll *smoothScroll) scheduleSnap() {
	scroll.mu.Lock()
	if len(scroll.anchors) == 0 {
		scroll.mu.Unlock()
		return
	}
	if scroll.snapTimer != nil {
		scroll.snapTimer.Stop()
	}
	scroll.snapTimer = time.AfterFunc(snapDelay, func() {
		scroll.dispatch(scroll.snapToNearestAnchor)
	})
	scroll.mu.Unlock()
}

func (scroll *smoothScroll) snapToNearestAnchor() {
	maximum := scroll.maxOffset()
	if maximum <= 0 {
		return
	}

	scroll.mu.Lock()
	anchors := scroll.anchors
	current := scroll.target
	scroll.mu.Unlock()

	best := float32(-1)
	bestDistance := float32(snapThreshold)
	for _, anchor := range anchors {
		candidate := clampOffset(anchor, maximum)
		distance := float32(math.Abs(float64(candidate - current)))
		if distance < bestDistance {
			bestDistance = distance
			best = candidate
		}
	}
	if best < 0 {
		return
	}

	scroll.mu.Lock()
	scroll.target = best
	scroll.mu.Unlock()
	scroll.glideTo(best, snapAnimation)
}

func (scroll *smoothScroll) maxOffset() float32 {
	content := scroll.Content.Size().Height
	viewport := scroll.Size().Height
	if content <= viewport {
		return 0
	}
	return content - viewport
}

// stop cancels any pending animation or snap, so a screen teardown cannot
// leave a timer running against a discarded widget.
func (scroll *smoothScroll) stop() {
	scroll.mu.Lock()
	defer scroll.mu.Unlock()
	if scroll.animation != nil {
		scroll.animation.Stop()
		scroll.animation = nil
	}
	if scroll.snapTimer != nil {
		scroll.snapTimer.Stop()
		scroll.snapTimer = nil
	}
}

// wheelRelay hands wheel input that lands on an input field to the scroll
// container the field sits in.
//
// Fyne delivers a scroll event to the innermost object implementing
// fyne.Scrollable, and nothing else. widget.Entry carries a scroller of its
// own so the caret can stay visible, and that scroller answers the event even
// when it has nothing left to move — so resting the pointer over any text
// field makes a scrollable dialog feel frozen.
//
// The container to forward to only exists once its content has been
// assembled, so a relay starts empty, hands out shields while the form is
// built, and is bound at the end.
type wheelRelay struct {
	target fyne.Scrollable
}

// shield covers object with a layer that intercepts wheel input only.
//
// The layer implements fyne.Scrollable and nothing else. Fyne resolves each
// kind of input against its own interface, so clicks, drags, text selection,
// hover, the I-beam cursor and keyboard focus all still reach the widget
// underneath — only the wheel is taken.
func (relay *wheelRelay) shield(object fyne.CanvasObject) fyne.CanvasObject {
	return container.NewStack(object, newScrollShield(relay))
}

// bind names the scroll container that should move instead of the fields.
func (relay *wheelRelay) bind(target fyne.Scrollable) {
	relay.target = target
}

// scrollShield is the invisible layer handed out by wheelRelay.shield.
type scrollShield struct {
	widget.BaseWidget
	relay *wheelRelay
}

var _ fyne.Scrollable = (*scrollShield)(nil)

func newScrollShield(relay *wheelRelay) *scrollShield {
	shield := &scrollShield{relay: relay}
	shield.ExtendBaseWidget(shield)
	return shield
}

// CreateRenderer implements fyne.Widget with nothing to draw. The shield
// reports no minimum size of its own, so stacking it over a field cannot
// change that field's layout.
func (shield *scrollShield) CreateRenderer() fyne.WidgetRenderer {
	return widget.NewSimpleRenderer(canvas.NewRectangle(color.Transparent))
}

// Scrolled forwards a damped copy of the event to the bound container.
func (shield *scrollShield) Scrolled(event *fyne.ScrollEvent) {
	if shield.relay == nil || shield.relay.target == nil {
		return
	}
	damped := *event
	damped.Scrolled = fyne.NewDelta(
		event.Scrolled.DX*inputScrollDamping,
		event.Scrolled.DY*inputScrollDamping,
	)
	shield.relay.target.Scrolled(&damped)
}

func clampOffset(value, maximum float32) float32 {
	if value < 0 {
		return 0
	}
	if value > maximum {
		return maximum
	}
	return value
}
