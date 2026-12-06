package ui

import (
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"

	"passwordmanager/internal/domain"
)

var mobileDialogViewports = []struct {
	name string
	size fyne.Size
}{
	{name: "narrow-portrait", size: fyne.NewSize(320, 640)},
	{name: "portrait", size: fyne.NewSize(360, 640)},
	{name: "landscape", size: fyne.NewSize(640, 360)},
}

func findDialogAction(
	root fyne.CanvasObject,
	label string,
) fyne.CanvasObject {
	var found fyne.CanvasObject
	walkObjects(root, func(object fyne.CanvasObject) {
		if found != nil {
			return
		}
		switch button := object.(type) {
		case *widget.Button:
			if button.Text == label {
				found = button
			}
		case *gradientButton:
			if button.text == label {
				found = button
			}
		}
	})
	return found
}

func assertMobileDialogFits(
	t *testing.T,
	shell *Application,
	viewport fyne.Size,
	actions ...string,
) {
	t.Helper()

	overlay := shell.window.Canvas().Overlays().Top()
	if overlay == nil {
		t.Fatal("dialog did not open")
	}
	if size := overlay.Size(); size.Width > viewport.Width ||
		size.Height > viewport.Height {
		t.Fatalf("dialog size %v exceeds viewport %v", size, viewport)
	}
	if minimum, size := overlay.MinSize(), overlay.Size(); minimum.Width > size.Width || minimum.Height > size.Height {
		t.Fatalf("dialog minimum %v is clipped by its laid-out size %v", minimum, size)
	}

	scroll := findScroll(overlay)
	if scroll == nil {
		t.Fatal("dialog has no scroll container")
	}
	if scroll.Direction != container.ScrollVerticalOnly {
		t.Fatalf("scroll direction = %v, want vertical only", scroll.Direction)
	}
	if width := scroll.MinSize().Width; width >= 360 {
		t.Fatalf("mobile dialog still imposes a %.0fpx desktop width", width)
	}

	for _, label := range actions {
		action := findDialogAction(overlay, label)
		if action == nil {
			t.Fatalf("missing dialog action %q", label)
		}
		if !action.Visible() || action.Size().IsZero() {
			t.Fatalf("dialog action %q is not laid out and visible", label)
		}
	}

	if scroll.Content.MinSize().Height > scroll.Size().Height {
		scroll.ScrollToTop()
		scroll.ScrollToBottom()
		if scroll.Offset.Y <= 0 {
			t.Fatal("dialog content below the fold cannot be reached")
		}
	}
}

func TestMobileCredentialDialogsFitPhoneViewports(t *testing.T) {
	existing := domain.Credential{
		ID:       "existing",
		Title:    "Primary account",
		Username: "owner@example.com",
		Password: "Correct-Horse-Battery-Staple-42!",
		URL:      "https://example.com/login",
		Notes:    "A note that exercises the edit form.",
		Tags:     []string{"Work", "Important"},
	}
	dialogs := []struct {
		name     string
		existing *domain.Credential
	}{
		{name: "add"},
		{name: "edit", existing: &existing},
	}

	for _, dialog := range dialogs {
		for _, viewport := range mobileDialogViewports {
			t.Run(dialog.name+"/"+viewport.name, func(t *testing.T) {
				shell := newMobilePreferencesShell(t)
				shell.window.Resize(viewport.size)
				shell.showCredentialForm(dialog.existing)

				assertMobileDialogFits(
					t, shell, viewport.size, "Cancel", "Save",
				)
			})
		}
	}
}

func TestMobileGeneratorDialogFitsPhoneViewports(t *testing.T) {
	for _, viewport := range mobileDialogViewports {
		t.Run(viewport.name, func(t *testing.T) {
			shell := newMobilePreferencesShell(t)
			shell.window.Resize(viewport.size)
			shell.showGenerator(func(string) {})

			assertMobileDialogFits(
				t, shell, viewport.size, "Close", "Use",
			)
		})
	}
}

func TestDesktopCredentialAndGeneratorKeepTheirMinimumWidths(t *testing.T) {
	tests := []struct {
		name    string
		open    func(*Application)
		minimum fyne.Size
	}{
		{
			name:    "credential",
			open:    func(shell *Application) { shell.showCredentialForm(nil) },
			minimum: fyne.NewSize(420, 300),
		},
		{
			name: "generator",
			open: func(shell *Application) {
				shell.showGenerator(func(string) {})
			},
			minimum: fyne.NewSize(360, 260),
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
			if got := scroll.MinSize(); got.Width < test.minimum.Width ||
				got.Height < test.minimum.Height {
				t.Fatalf(
					"desktop minimum = %v, want at least %v",
					got,
					test.minimum,
				)
			}
		})
	}
}
