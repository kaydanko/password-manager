package ui

import (
	"bytes"
	"image/png"
	"testing"
)

func TestProductIconForWindowsUsesRoundedApplicationTile(t *testing.T) {
	icon := productIconFor("windows")
	if icon == nil || icon.Name() != "windows-app-icon.png" {
		t.Fatalf("Windows product icon = %v", icon)
	}

	decoded, err := png.Decode(bytes.NewReader(icon.Content()))
	if err != nil {
		t.Fatalf("decode Windows product icon: %v", err)
	}
	bounds := decoded.Bounds()
	_, _, _, cornerAlpha := decoded.At(bounds.Min.X, bounds.Min.Y).RGBA()
	if cornerAlpha > 0x2000 {
		t.Fatalf("Windows product icon corner alpha = %d", cornerAlpha)
	}
	_, _, _, centerAlpha := decoded.At(
		bounds.Min.X+bounds.Dx()/2,
		bounds.Min.Y+bounds.Dy()/2,
	).RGBA()
	if centerAlpha != 0xffff {
		t.Fatalf("Windows product icon center alpha = %d", centerAlpha)
	}
}

func TestProductIconForOtherPlatformsUsesTransparentBrandMark(t *testing.T) {
	icon := productIconFor("darwin")
	if icon == nil || icon.Name() != logoMark.Name() {
		t.Fatalf("macOS product icon = %v, want %v", icon, logoMark)
	}

	decoded, err := png.Decode(bytes.NewReader(icon.Content()))
	if err != nil {
		t.Fatalf("decode transparent product mark: %v", err)
	}
	bounds := decoded.Bounds()
	for _, point := range []struct{ x, y int }{
		{bounds.Min.X, bounds.Min.Y},
		{bounds.Max.X - 1, bounds.Min.Y},
		{bounds.Min.X, bounds.Max.Y - 1},
		{bounds.Max.X - 1, bounds.Max.Y - 1},
	} {
		_, _, _, alpha := decoded.At(point.x, point.y).RGBA()
		if alpha != 0 {
			t.Fatalf(
				"transparent product mark corner (%d,%d) alpha = %d",
				point.x,
				point.y,
				alpha,
			)
		}
	}
}
