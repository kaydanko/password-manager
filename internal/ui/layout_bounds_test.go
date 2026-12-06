package ui

import (
	"errors"
	"image/color"
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	fynetest "fyne.io/fyne/v2/test"

	"passwordmanager/internal/domain"
	"passwordmanager/internal/platform/autolock"
)

// newMinSizeRect is a stand-in child for the custom layouts below: the only
// thing they read off their objects is a minimum size.
func newMinSizeRect(minimum fyne.Size) *canvas.Rectangle {
	rectangle := canvas.NewRectangle(color.Transparent)
	rectangle.SetMinSize(minimum)
	return rectangle
}

// What these tests are actually guarding.
//
// Fyne turns a window's content minimum size into the OS window's size limits
// (internal/driver/glfw/window_desktop.go, fitContent), so every element that
// reports a width it cannot give up becomes a width the user can never resize
// below. That is not a cosmetic problem: the shell used to demand 1060px, which
// is more than half of a laptop display, so the app could not be put beside
// anything — and any pane squeezed under what it demanded had its right-hand
// edge cut away, taking the record's edit and delete buttons with it.
//
// The rule these tests encode is therefore: no screen and no modal may demand
// more room than the smallest window the shell declares it supports.

// shellWidthBudget is the width every screen must fit inside.
//
// It is deliberately a little above desktopMinimumSize.Width rather than equal
// to it: the floor is what the app claims to support, and a test that allowed
// exactly the floor would pass on the day some screen consumed all of it.
const shellWidthBudget = 700

func newBoundsShell(t *testing.T) (*Application, func()) {
	t.Helper()
	fyneApp := fynetest.NewApp()
	fyneApp.Settings().SetTheme(NewAtelierTheme())
	shell := NewApplication(
		fyneApp,
		NewController(&fakeService{
			credentials: []domain.Credential{
				{
					ID:       "one",
					Title:    "Primary account",
					Username: "owner@example.com",
					Password: "Correct-Horse-Battery-Staple-42!",
					URL:      "https://example.com/login",
					Notes:    "private note",
					Tags:     []string{"Work"},
				},
			},
		}, &fakeGenerator{}),
		inertClipboard{},
		autolock.New(0, nil),
		false,
		t.TempDir(),
	)
	shell.unlocked = true
	shell.showMain()
	return shell, func() {
		shell.Shutdown()
		fyneApp.Quit()
	}
}

func TestScreensFitTheSmallestSupportedWindow(t *testing.T) {
	tests := []struct {
		name string
		show func(*Application)
	}{
		{name: "vault", show: func(*Application) {}},
		{
			name: "security",
			show: func(shell *Application) { shell.showSecuritySection() },
		},
		{
			name: "unlock",
			show: func(shell *Application) { shell.showUnlock("Locked.") },
		},
		{
			name: "create vault",
			show: func(shell *Application) { shell.showCreateVault() },
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			shell, cleanup := newBoundsShell(t)
			defer cleanup()

			test.show(shell)
			minimum := shell.window.Content().MinSize()
			if minimum.Width > shellWidthBudget {
				t.Fatalf(
					"screen demands %.0fpx of width, so the window can never "+
						"be narrower than that; budget is %d",
					minimum.Width,
					shellWidthBudget,
				)
			}
		})
	}
}

// TestSelectedRecordDoesNotWidenTheWindow covers the specific report: choosing
// a credential put the record's own prose — the health verdict, the timeline —
// into the detail pane, and drawn as unbreakable text it widened the pane past
// the window, which cut the edit and delete buttons off the right edge.
func TestSelectedRecordDoesNotWidenTheWindow(t *testing.T) {
	shell, cleanup := newBoundsShell(t)
	defer cleanup()

	if shell.selectedID == "" {
		t.Fatal("no record was selected, so the detail pane is not under test")
	}
	minimum := shell.window.Content().MinSize()
	if minimum.Width > shellWidthBudget {
		t.Fatalf(
			"a selected record pushes the window minimum to %.0fpx, budget %d",
			minimum.Width,
			shellWidthBudget,
		)
	}
}

// TestModalsFitTheSmallestSupportedWindow is the same guarantee for the sheets.
// A dialog is drawn in the window's own overlay, so one larger than the window
// is not scrolled or shrunk — it is clipped, buttons included.
func TestModalsFitTheSmallestSupportedWindow(t *testing.T) {
	tests := []struct {
		name string
		open func(*Application)
	}{
		{
			name: "credential form",
			open: func(shell *Application) { shell.showCredentialForm(nil) },
		},
		{
			name: "preferences",
			open: func(shell *Application) { shell.showSettings() },
		},
		{
			name: "generator",
			open: func(shell *Application) {
				shell.showGenerator(func(string) {})
			},
		},
		{
			name: "delete confirmation",
			open: func(shell *Application) {
				shell.confirmDelete(domain.Credential{
					ID:    "one",
					Title: "Primary account",
				})
			},
		},
		{
			name: "error notice",
			open: func(shell *Application) {
				shell.showError(errors.New("boom"))
			},
		},
		{
			name: "vault reset",
			open: func(shell *Application) { shell.confirmVaultReset() },
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			shell, cleanup := newBoundsShell(t)
			defer cleanup()

			test.open(shell)
			overlay := shell.window.Canvas().Overlays().Top()
			if overlay == nil {
				t.Fatal("dialog did not open")
			}
			minimum := overlay.MinSize()
			if minimum.Width > desktopMinimumSize.Width ||
				minimum.Height > desktopMinimumSize.Height {
				t.Fatalf(
					"modal needs %v, which does not fit the smallest window %v",
					minimum,
					desktopMinimumSize,
				)
			}
		})
	}
}

// TestModalSizeIsCappedToTheWindow covers the other half: the requested size is
// treated as an upper bound on what the window can show, not as a demand.
func TestModalSizeIsCappedToTheWindow(t *testing.T) {
	shell, cleanup := newBoundsShell(t)
	defer cleanup()

	shell.window.Resize(fyne.NewSize(700, 600))
	capped := shell.modalSize(fyne.NewSize(900, 900))

	canvasSize := shell.window.Canvas().Size()
	if capped.Width > canvasSize.Width-dialogWindowMargin.Width {
		t.Fatalf(
			"modal width %.0f exceeds the %.0fpx canvas less its margin",
			capped.Width,
			canvasSize.Width,
		)
	}
	if capped.Height > canvasSize.Height-dialogWindowMargin.Height {
		t.Fatalf(
			"modal height %.0f exceeds the %.0fpx canvas less its margin",
			capped.Height,
			canvasSize.Height,
		)
	}
}

// TestHeaderActionsFoldRatherThanOverflow states the layout contract behind the
// buttons that used to go missing: narrow enough, and they take a row of their
// own instead of being pushed off the side.
func TestHeaderActionsFoldRatherThanOverflow(t *testing.T) {
	header := &headerActions{gap: 10, floor: headerTitleFloor}
	titleBlock := newMinSizeRect(fyne.NewSize(150, 60))
	actions := newMinSizeRect(fyne.NewSize(80, 30))
	objects := []fyne.CanvasObject{titleBlock, actions}

	wide := fyne.NewSize(headerTitleFloor+10+80, 60)
	header.Layout(objects, wide)
	if actions.Position().Y != 0 {
		t.Fatalf("actions left the title's row at %.0fpx of width", wide.Width)
	}
	if right := actions.Position().X + actions.Size().Width; right > wide.Width {
		t.Fatalf("actions end at %.0f, past the %.0fpx header", right, wide.Width)
	}

	narrow := fyne.NewSize(200, 60)
	header.Layout(objects, narrow)
	if actions.Position().Y == 0 {
		t.Fatal("actions stayed on the title's row with no room for them")
	}
	if right := actions.Position().X + actions.Size().Width; right > narrow.Width {
		t.Fatalf(
			"actions end at %.0f, past the %.0fpx header",
			right,
			narrow.Width,
		)
	}
}

// TestStatusBarDropsTheHintBeforeItWidensTheWindow records why the shortcut
// strip is allowed to disappear: printed in full it was the widest thing in the
// application, and the keys keep working whether or not they are on screen.
func TestStatusBarDropsTheHintBeforeItWidensTheWindow(t *testing.T) {
	row := &statusBarRow{floor: statusBarShortcutFloor}
	status := newMinSizeRect(fyne.NewSize(300, 20))
	shortcuts := newMinSizeRect(fyne.NewSize(320, 20))
	objects := []fyne.CanvasObject{status, shortcuts}

	if demanded := row.MinSize(objects).Width; demanded > statusBarShortcutFloor {
		t.Fatalf(
			"status bar demands %.0fpx, more than its %d floor",
			demanded,
			statusBarShortcutFloor,
		)
	}

	row.Layout(objects, fyne.NewSize(400, 20))
	if shortcuts.Visible() {
		t.Fatal("keyboard hints kept their place in a 400px status bar")
	}

	row.Layout(objects, fyne.NewSize(statusBarShortcutFloor+320, 20))
	if !shortcuts.Visible() {
		t.Fatal("keyboard hints stayed hidden with room for them")
	}
}
