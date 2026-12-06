package ui

import (
	"image"
	"testing"

	"fyne.io/fyne/v2/canvas"
)

// The backdrop is regenerated at device-pixel resolution every time the raster
// changes size, which on a window drag means once per frame. These tests hold
// it to the two properties that makes bearable: it is generated in one pass,
// and an unchanged size costs nothing at all.

func backdropGenerator(t testing.TB) func(int, int) image.Image {
	t.Helper()
	object := backdrop(DefaultPalette())
	raster, ok := object.(*canvas.Raster)
	if !ok {
		t.Fatalf("backdrop is %T, not a raster", object)
	}
	return raster.Generator
}

func TestBackdropReusesTheImageAtAnUnchangedSize(t *testing.T) {
	generate := backdropGenerator(t)

	first := generate(320, 200)
	second := generate(320, 200)
	if first != second {
		t.Fatal(
			"a repeat generation at the same size built a second image; " +
				"Fyne refreshes a raster for reasons other than a resize, and " +
				"re-deriving megabytes for each of them is the cost this cache " +
				"exists to remove",
		)
	}
	if third := generate(320, 201); third == first {
		t.Fatal("a changed height returned the cached image")
	}
}

// TestBackdropIsOpaqueAndDithered checks the two things the ramp is for: it
// covers the window, and neighbouring pixels on a row differ, which is the
// dither that keeps a fourteen-level gradient from banding.
func TestBackdropIsOpaqueAndDithered(t *testing.T) {
	generate := backdropGenerator(t)
	rendered, ok := generate(64, 64).(*image.NRGBA)
	if !ok {
		t.Fatal("backdrop did not render into an NRGBA image")
	}

	for _, point := range []image.Point{{}, {X: 63}, {Y: 63}, {X: 63, Y: 63}} {
		if alpha := rendered.NRGBAAt(point.X, point.Y).A; alpha != 255 {
			t.Fatalf("pixel %v has alpha %d, want an opaque backdrop", point, alpha)
		}
	}

	varied := false
	for x := 1; x < 8; x++ {
		if rendered.NRGBAAt(x, 3) != rendered.NRGBAAt(0, 3) {
			varied = true
			break
		}
	}
	if !varied {
		t.Fatal("a row is a flat colour, so the dither is not being applied")
	}

	// The tile repeats every eight pixels; anything else means the replication
	// across the row lost its phase.
	if rendered.NRGBAAt(2, 5) != rendered.NRGBAAt(58, 5) {
		t.Fatal("the dither tile did not repeat cleanly across the row")
	}
}

func BenchmarkBackdrop(b *testing.B) {
	generate := backdropGenerator(b)
	// A fullscreen laptop window at 2x, which is the size a resize regenerates.
	const width, height = 3024, 1890

	b.ReportAllocs()
	for index := 0; b.Loop(); index++ {
		// Alternate the height so the cache never answers: this measures the
		// generation itself, which is what a live resize pays for.
		generate(width, height+index%2)
	}
}
