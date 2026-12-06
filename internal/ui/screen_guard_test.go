package ui

import (
	"strings"
	"testing"

	"fyne.io/fyne/v2"
	fynetest "fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/widget"

	"passwordmanager/internal/platform/autolock"
	"passwordmanager/internal/platform/screenguard"
)

// fakeGuard is an in-memory stand-in for the platform's capture exclusion,
// recording what it was asked to do so the settings switch can be driven
// without a native window.
type fakeGuard struct {
	available bool
	protected map[uintptr]bool
	protects  int
	unprotect int
}

func newFakeGuard() *fakeGuard {
	return &fakeGuard{available: true, protected: map[uintptr]bool{}}
}

func (guard *fakeGuard) Available() bool { return guard.available }

func (guard *fakeGuard) Protect(handle uintptr) error {
	guard.protects++
	guard.protected[handle] = true
	return nil
}

func (guard *fakeGuard) Unprotect(handle uintptr) error {
	guard.unprotect++
	guard.protected[handle] = false
	return nil
}

func (guard *fakeGuard) Protected(handle uintptr) bool {
	return guard.protected[handle]
}

var _ screenguard.Guard = (*fakeGuard)(nil)

const fakeWindowHandle = uintptr(0xC0FFEE)

func newGuardShell(t *testing.T) (*Application, *fakeGuard, func()) {
	t.Helper()
	fyneApp := fynetest.NewApp()
	fyneApp.Settings().SetTheme(NewAtelierTheme())
	shell := NewApplication(
		fyneApp,
		NewController(&fakeService{}, &fakeGenerator{}),
		inertClipboard{},
		autolock.New(0, nil),
		false,
		t.TempDir(),
	)
	guard := newFakeGuard()
	shell.guard = guard
	shell.runNative = func(run func(uintptr)) { run(fakeWindowHandle) }
	// The launch-time attempt ran before the stand-ins were installed, exactly
	// as the real one runs before the native window exists. Apply the stored
	// preference now, which is what Show does once the window is on screen.
	if err := shell.applyScreenGuard(
		shell.preferences.BoolWithFallback(preferenceScreenGuard, true),
	); err != nil {
		t.Fatalf("applying the stored capture preference failed: %v", err)
	}
	shell.unlocked = true
	shell.showMain()
	return shell, guard, func() {
		shell.Shutdown()
		fyneApp.Quit()
	}
}

func findToggle(root fyne.CanvasObject) *toggleSwitch {
	var found *toggleSwitch
	walkObjects(root, func(object fyne.CanvasObject) {
		if toggle, ok := object.(*toggleSwitch); ok && found == nil {
			found = toggle
		}
	})
	return found
}

// TestCaptureToggleTurnsProtectionOffAndOnAgain is the settings switch driven
// exactly as a click drives it.
func TestCaptureToggleTurnsProtectionOffAndOnAgain(t *testing.T) {
	shell, guard, cleanup := newGuardShell(t)
	defer cleanup()

	if !shell.ScreenGuardActive() {
		t.Fatal("capture exclusion is not on by default, so nothing is under test")
	}

	shell.showSecuritySection()
	card := shell.captureCard()
	toggle := findToggle(card)
	if toggle == nil {
		t.Fatal("the capture card has no switch")
	}
	if !toggle.Checked() {
		t.Fatal("the switch opened off while protection was on")
	}

	toggle.Tapped(&fyne.PointEvent{})
	if toggle.Checked() {
		t.Fatal(
			"the switch snapped back on: a tap that changes nothing on screen " +
				"is the reported symptom",
		)
	}
	if guard.unprotect != 1 {
		t.Fatalf("Unprotect called %d times, want 1", guard.unprotect)
	}
	if shell.ScreenGuardActive() {
		t.Fatal("the window is still excluded from capture after turning it off")
	}
	if shell.preferences.Bool(preferenceScreenGuard) {
		t.Fatal("the preference still reads on")
	}

	toggle.Tapped(&fyne.PointEvent{})
	if !toggle.Checked() {
		t.Fatal("the switch would not go back on")
	}
	if !shell.ScreenGuardActive() {
		t.Fatal("the window was not re-excluded from capture")
	}
	if !shell.preferences.Bool(preferenceScreenGuard) {
		t.Fatal("the enabled capture preference was not persisted")
	}

	restarted := NewApplication(
		shell.app,
		NewController(&fakeService{}, &fakeGenerator{}),
		inertClipboard{},
		autolock.New(0, nil),
		false,
		t.TempDir(),
	)
	defer restarted.Shutdown()
	restartedGuard := newFakeGuard()
	restarted.guard = restartedGuard
	restarted.runNative = func(run func(uintptr)) { run(fakeWindowHandle) }
	if err := restarted.applyScreenGuard(
		restarted.preferences.BoolWithFallback(preferenceScreenGuard, true),
	); err != nil {
		t.Fatalf("restoring capture protection after restart failed: %v", err)
	}
	if !restarted.ScreenGuardActive() {
		t.Fatal("capture protection came back off after restart")
	}
}

// TestCaptureTogglePersistsIntentWhenTheWindowTransitionLags covers a native
// window that does not change immediately. The switch is the user's durable
// policy; live OS state is reported separately and must not undo that policy.
func TestCaptureTogglePersistsIntentWhenTheWindowTransitionLags(t *testing.T) {
	shell, guard, cleanup := newGuardShell(t)
	defer cleanup()

	// A platform that accepts the call and changes nothing.
	guard.protected[fakeWindowHandle] = true
	stuck := &stuckGuard{fakeGuard: guard}
	shell.guard = stuck

	card := shell.captureCard()
	toggle := findToggle(card)
	if toggle == nil {
		t.Fatal("the capture card has no switch")
	}

	toggle.Tapped(&fyne.PointEvent{})
	if toggle.Checked() {
		t.Fatal(
			"the switch ignored the requested off state because the current " +
				"window transition lagged",
		)
	}

	// The current window can remain protected until AppKit catches up or the
	// app restarts, but the UI must say so without discarding the saved choice.
	explained := false
	walkObjects(card, func(object fyne.CanvasObject) {
		label, ok := object.(*widget.Label)
		if ok && strings.Contains(strings.ToLower(label.Text), "restart") {
			explained = true
		}
	})
	if !explained {
		t.Fatal("the card does not explain the pending current-window state")
	}
	if shell.preferences.Bool(preferenceScreenGuard) {
		t.Fatal(
			"the requested disable was not persisted for the next launch",
		)
	}
}

// TestCaptureCardKeepsStoredProtectionVisibleWhileRestoreIsPending is the
// restart regression: a persisted ON policy must not render as OFF merely
// because the native window has not accepted the launch-time restore yet.
func TestCaptureCardKeepsStoredProtectionVisibleWhileRestoreIsPending(
	t *testing.T,
) {
	shell, guard, cleanup := newGuardShell(t)
	defer cleanup()

	shell.preferences.SetBool(preferenceScreenGuard, true)
	guard.protected[fakeWindowHandle] = false

	card := shell.captureCard()
	toggle := findToggle(card)
	if toggle == nil {
		t.Fatal("the capture card has no switch")
	}
	if !toggle.Checked() {
		t.Fatal("persisted capture protection appeared disabled after restart")
	}

	warned := false
	walkObjects(card, func(object fyne.CanvasObject) {
		label, ok := object.(*widget.Label)
		if ok && strings.Contains(label.Text, "not active") {
			warned = true
		}
	})
	if !warned {
		t.Fatal("pending native protection is not distinguished from active protection")
	}
}

// TestStoredCapturePolicyRestoresWhenNativeWindowStarts covers the packaged
// lifecycle: Show can run before a platform handle exists, while Fyne's Started
// callback runs after the event loop has created one.
func TestStoredCapturePolicyRestoresWhenNativeWindowStarts(t *testing.T) {
	shell, guard, cleanup := newGuardShell(t)
	defer cleanup()

	shell.preferences.SetBool(preferenceScreenGuard, true)
	guard.protected[fakeWindowHandle] = false
	handle := uintptr(0)
	shell.runNative = func(run func(uintptr)) { run(handle) }

	shell.RestoreScreenGuard()
	if shell.ScreenGuardActive() {
		t.Fatal("capture protection activated without a native window")
	}

	handle = fakeWindowHandle
	shell.RestoreScreenGuard()
	if !shell.ScreenGuardActive() {
		t.Fatal("stored capture policy was not restored after native startup")
	}
}

// stuckGuard accepts every call and never changes state.
type stuckGuard struct{ *fakeGuard }

func (guard *stuckGuard) Unprotect(uintptr) error { return nil }

// TestSettingsRowsRespondToTheirLabel is the reported symptom stated as a rule.
//
// The switch is 44px wide and sits at the far right of a card several hundred
// pixels across, so almost every plausible click on a setting used to land on
// dead space — the row's own name did nothing. This taps the title, at a real
// screen position, through Fyne's own hit testing.
func TestSettingsRowsRespondToTheirLabel(t *testing.T) {
	shell, _, cleanup := newGuardShell(t)
	defer cleanup()

	// A Mac with Touch ID, so both settings rows on the screen are exercised.
	shell.controller.SetBiometrics(&countingKeyStore{}, "vault-id")
	shell.window.Resize(fyne.NewSize(1400, 900))
	shell.showSecuritySection()

	driver := fyne.CurrentApp().Driver()
	windowCanvas := shell.window.Canvas()

	scroll := findScroll(windowCanvas.Content())
	if scroll == nil {
		t.Fatal("the security screen has no scroll container")
	}
	var rows []*switchRow
	walkObjects(windowCanvas.Content(), func(object fyne.CanvasObject) {
		if row, ok := object.(*switchRow); ok {
			rows = append(rows, row)
		}
	})
	if len(rows) == 0 {
		t.Fatal("the security screen has no settings rows")
	}

	for index, row := range rows {
		// Bring the row into view, the way the user does before clicking it.
		for step := 0; step < 80; step++ {
			position := driver.AbsolutePositionForObject(row)
			if position.Y > 60 && position.Y+row.Size().Height < 840 {
				break
			}
			scroll.Scrolled(&fyne.ScrollEvent{Scrolled: fyne.NewDelta(0, -40)})
		}

		position := driver.AbsolutePositionForObject(row)
		if row.Size().Width < 200 {
			t.Fatalf("row %d is only %.0fpx wide", index, row.Size().Width)
		}
		// Well inside the title, and nowhere near the switch.
		spot := position.Add(fyne.NewPos(40, row.Size().Height/2))
		before := row.toggle.Checked()

		fynetest.TapCanvas(windowCanvas, spot)

		if row.toggle.Checked() == before {
			t.Fatalf(
				"clicking the name of settings row %d at %v changed nothing; "+
					"only the %.0fpx switch at the far right responded",
				index,
				spot,
				row.toggle.Size().Width,
			)
		}
	}
}
