package ui

import (
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/widget"
)

func TestPreferencesBrandFooterShowsLogoAndCurrentVersion(t *testing.T) {
	const version = "1.2.3"
	footer := preferencesBrandFooter(DefaultPalette(), version)
	foundBackdrop := false
	foundLogo := false
	foundVersion := false

	walkObjects(footer, func(object fyne.CanvasObject) {
		switch typed := object.(type) {
		case *gradientFill:
			foundBackdrop = true
		case *canvas.Image:
			foundLogo = typed.Resource != nil &&
				typed.Resource.Name() == logoMark.Name()
		case *widget.Label:
			foundVersion = typed.Text == "Version "+version
		}
	})

	if !foundBackdrop {
		t.Fatal("preferences footer has no brand background")
	}
	if !foundLogo {
		t.Fatal("preferences footer has no product logo")
	}
	if !foundVersion {
		t.Fatalf(
			"preferences footer has no current version %q",
			version,
		)
	}
}

func TestVaultListRowAvatarHasLeadingInset(t *testing.T) {
	application := &Application{}
	row := application.newListRow(DefaultPalette())
	row.Resize(fyne.NewSize(300, 60))
	test.WidgetRenderer(row).Layout(row.Size())

	found := false
	var avatarPosition fyne.Position
	walkObjectPositions(
		row.content,
		fyne.Position{},
		func(object fyne.CanvasObject, position fyne.Position) {
			if object == row.tile {
				found = true
				avatarPosition = position
			}
		},
	)

	if !found {
		t.Fatal("list row avatar tile was not rendered")
	}
	if avatarPosition.X < 12 {
		t.Fatalf(
			"list row avatar x = %v, want at least 12px leading inset",
			avatarPosition.X,
		)
	}
}
