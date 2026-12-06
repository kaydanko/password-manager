package ui

import (
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	fynetest "fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/widget"

	"passwordmanager/internal/platform/autolock"
)

// walkObjects visits an object and everything drawn inside it, descending
// through both containers and widget renderers.
func walkObjects(object fyne.CanvasObject, visit func(fyne.CanvasObject)) {
	if object == nil {
		return
	}
	visit(object)
	switch typed := object.(type) {
	case *fyne.Container:
		for _, child := range typed.Objects {
			walkObjects(child, visit)
		}
	case fyne.Widget:
		for _, child := range fynetest.WidgetRenderer(typed).Objects() {
			walkObjects(child, visit)
		}
	}
}

func findScroll(root fyne.CanvasObject) *container.Scroll {
	var found *container.Scroll
	walkObjects(root, func(object fyne.CanvasObject) {
		if scroll, ok := object.(*container.Scroll); ok && found == nil {
			found = scroll
		}
	})
	return found
}

func findShield(root fyne.CanvasObject) *scrollShield {
	var found *scrollShield
	walkObjects(root, func(object fyne.CanvasObject) {
		if shield, ok := object.(*scrollShield); ok && found == nil {
			found = shield
		}
	})
	return found
}

func newDialogShell(t *testing.T) (*Application, fyne.App) {
	t.Helper()
	fyneApp := fynetest.NewApp()
	fyneApp.Settings().SetTheme(NewAtelierTheme())
	shell := NewApplication(
		fyneApp,
		NewController(&fakeService{}, &fakeGenerator{}),
		&recordingClipboard{},
		autolock.New(0, nil),
		false,
		t.TempDir(),
	)
	shell.unlocked = true
	shell.showMain()
	return shell, fyneApp
}

// TestDialogContentFitsItsViewportWidth guards the layout failure that made the
// "Change master password" button render its label off to the right: a single
// unwrapped label reported its whole string as a minimum width, stretching the
// column — and every button in it — far past the dialog.
func TestDialogContentFitsItsViewportWidth(t *testing.T) {
	tests := []struct {
		name string
		open func(*Application)
	}{
		{
			name: "settings",
			open: func(shell *Application) { shell.showSettings() },
		},
		{
			name: "credential form",
			open: func(shell *Application) {
				shell.showCredentialForm(nil)
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			shell, fyneApp := newDialogShell(t)
			defer func() {
				shell.Shutdown()
				fyneApp.Quit()
			}()

			test.open(shell)
			overlay := shell.window.Canvas().Overlays().Top()
			if overlay == nil {
				t.Fatal("dialog did not open")
			}
			scroll := findScroll(overlay)
			if scroll == nil {
				t.Fatal("dialog has no scroll container")
			}

			viewport := scroll.MinSize().Width
			if content := scroll.Content.MinSize().Width; content > viewport {
				t.Fatalf(
					"content needs %.0fpx of width in a %.0fpx viewport, "+
						"so its rows are pushed sideways",
					content,
					viewport,
				)
			}
		})
	}
}

// TestInputFieldsHandWheelBackToTheDialog covers the second half of the same
// report: an entry's own scroller answered every wheel event and moved
// nothing, so a dialog stopped scrolling whenever the pointer crossed a field.
func TestInputFieldsHandWheelBackToTheDialog(t *testing.T) {
	shell, fyneApp := newDialogShell(t)
	defer func() {
		shell.Shutdown()
		fyneApp.Quit()
	}()

	shell.showCredentialForm(nil)
	overlay := shell.window.Canvas().Overlays().Top()
	scroll := findScroll(overlay)
	shield := findShield(overlay)
	if scroll == nil || shield == nil {
		t.Fatal("credential form is missing its scroll container or shield")
	}

	// Give the container a viewport smaller than its content so an offset
	// change is possible at all.
	//
	// The overflow is constructed here rather than borrowed from the dialog's
	// declared minimum size. Whether the form happens to be taller than its
	// viewport is a layout detail that changes whenever a field is added or
	// two fields share a row; what is under test is that the shield relays the
	// wheel, which has to hold at any size.
	content := scroll.Content.MinSize()
	scroll.Content.Resize(content)
	scroll.Resize(fyne.NewSize(content.Width, content.Height/2))
	scroll.Offset = fyne.NewPos(0, 0)

	const notch = 100
	shield.Scrolled(&fyne.ScrollEvent{Scrolled: fyne.NewDelta(0, -notch)})

	switch moved := scroll.Offset.Y; {
	case moved <= 0:
		t.Fatal("wheel over an input field did not scroll the dialog at all")
	case moved >= notch:
		t.Fatalf(
			"wheel over an input field scrolled %.0fpx of %d, expected it "+
				"to be damped",
			moved,
			notch,
		)
	}
}

// TestScrollShieldCoversItsFieldFromAbove records an ordering requirement that
// is easy to undo by accident. Fyne routes a scroll event to the last matching
// object in the drawing order, so the shield only wins if it is stacked after
// the field it protects.
func TestScrollShieldCoversItsFieldFromAbove(t *testing.T) {
	fyneApp := fynetest.NewApp()
	defer fyneApp.Quit()

	relay := &wheelRelay{}
	entry := widget.NewEntry()
	shielded, ok := relay.shield(entry).(*fyne.Container)
	if !ok {
		t.Fatal("shield did not return a container")
	}
	if got := len(shielded.Objects); got != 2 {
		t.Fatalf("shielded field has %d objects, want 2", got)
	}
	if shielded.Objects[0] != entry {
		t.Fatal("field is not the lower layer")
	}
	if _, ok := shielded.Objects[1].(*scrollShield); !ok {
		t.Fatal("shield is not the upper layer")
	}
}

// TestScrollShieldIgnoresWheelBeforeBinding guards the window between building
// a form and binding its scroll container.
func TestScrollShieldIgnoresWheelBeforeBinding(t *testing.T) {
	fyneApp := fynetest.NewApp()
	defer fyneApp.Quit()

	shield := newScrollShield(&wheelRelay{})
	shield.Scrolled(&fyne.ScrollEvent{Scrolled: fyne.NewDelta(0, -100)})
}
