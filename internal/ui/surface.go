package ui

import (
	"image"
	"image/color"
	"sync"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
)

// Surfaces build the layered look: a tinted gradient backdrop with
// translucent panels floating above it.
//
// This is the honest limit of what the toolkit allows. Fyne's Window exposes
// no transparency or vibrancy API, so the app cannot blur the desktop behind
// itself the way a native NSVisualEffectView would. What it can do — and what
// these helpers do — is composite genuinely translucent panels over a gradient
// the app draws itself, so depth comes from real alpha compositing rather than
// from painted-on fake highlights.

// bayer8 is an 8x8 ordered dither matrix, normalised to -0.5..+0.5 at use.
//
// A vertical gradient across a tall window traverses only a few dozen 8-bit
// values, so neighbouring rows quantise to the same byte and the eye sees
// horizontal bands. Adding well under one level of structured noise before
// rounding pushes each pixel to whichever side of the boundary preserves the
// true average, which removes the banding without any visible texture.
var bayer8 = [8][8]float64{
	{0, 32, 8, 40, 2, 34, 10, 42},
	{48, 16, 56, 24, 50, 18, 58, 26},
	{12, 44, 4, 36, 14, 46, 6, 38},
	{60, 28, 52, 20, 62, 30, 54, 22},
	{3, 35, 11, 43, 1, 33, 9, 41},
	{51, 19, 59, 27, 49, 17, 57, 25},
	{15, 47, 7, 39, 13, 45, 5, 37},
	{63, 31, 55, 23, 61, 29, 53, 21},
}

// backdrop returns the window's base layer: a dithered vertical gradient from
// a slightly lifted tint down to the palette's darkest value.
//
// This is a raster rather than canvas.NewLinearGradient because that gradient
// interpolates in 8-bit and bands visibly over a window-height ramp. The
// raster is regenerated at the real pixel size, so the gradient is computed at
// native resolution and never resampled.
//
// It is deliberately NOT canvas.NewRasterWithPixels. That helper calls a Go
// closure per pixel, boxes the result into a color.Color interface, and pushes
// it through draw.Image.Set — several million times per generation on a Retina
// window, and once per resize step, which is what made dragging a window edge
// stutter. This generator exploits what the gradient actually is: a ramp that
// varies only down the window, dithered by an 8x8 tile. One row costs eight
// colour computations and a memory copy, so a full regeneration is a few
// milliseconds rather than a few hundred.
func backdrop(palette Palette) fyne.CanvasObject {
	gradient := &backdropGradient{
		top:    palette.lift(0.06, 255),
		bottom: palette.Base,
		// The accent wash fades out over the upper third, keeping the chosen
		// palette identifiable without tinting content underneath.
		wash: palette.tint(0.5, 255),
	}
	return canvas.NewRaster(gradient.generate)
}

// backdropGradient renders and caches the window's base layer.
//
// The cache is what makes a refresh free. Fyne regenerates a raster for reasons
// other than a size change — a theme refresh, a sibling being replaced, a
// repaint after an overlay closes — and re-deriving an identical multi-megabyte
// image for each of those is pure waste.
type backdropGradient struct {
	top, bottom, wash color.NRGBA

	mu     sync.Mutex
	cached *image.NRGBA
}

func (gradient *backdropGradient) generate(width, height int) image.Image {
	gradient.mu.Lock()
	defer gradient.mu.Unlock()

	if width <= 0 || height <= 0 {
		return image.NewNRGBA(image.Rect(0, 0, 1, 1))
	}
	if cached := gradient.cached; cached != nil {
		if bounds := cached.Bounds(); bounds.Dx() == width &&
			bounds.Dy() == height {
			return cached
		}
	}

	canvasImage := image.NewNRGBA(image.Rect(0, 0, width, height))
	// One tile of the dither pattern, rewritten per row and then replicated
	// across it. Eight pixels is the Bayer matrix's period, so every pixel in
	// the row is one of these eight values.
	var tile [8 * 4]uint8

	for y := 0; y < height; y++ {
		position := 0.0
		if height > 1 {
			position = float64(y) / float64(height-1)
		}
		// Ease the ramp so the darkest region occupies more of the window; a
		// straight linear fade reads as a grey wall.
		eased := position * position * (3 - 2*position)

		washStrength := 0.0
		if position < 0.45 {
			// Accent wash, strongest at the very top.
			washStrength = (1 - position/0.45) * 0.09
		}

		for x := 0; x < 8; x++ {
			noise := bayer8[y&7][x&7]/64.0 - 0.5
			channel := func(from, to uint8, mix float64) uint8 {
				value := float64(from) + (float64(to)-float64(from))*mix
				value += noise
				if value < 0 {
					value = 0
				}
				if value > 255 {
					value = 255
				}
				return uint8(value + 0.5)
			}

			red := channel(gradient.top.R, gradient.bottom.R, eased)
			green := channel(gradient.top.G, gradient.bottom.G, eased)
			blue := channel(gradient.top.B, gradient.bottom.B, eased)
			if washStrength > 0 {
				red = channel(red, gradient.wash.R, washStrength)
				green = channel(green, gradient.wash.G, washStrength)
				blue = channel(blue, gradient.wash.B, washStrength)
			}

			tile[x*4] = red
			tile[x*4+1] = green
			tile[x*4+2] = blue
			tile[x*4+3] = 255
		}

		row := canvasImage.Pix[y*canvasImage.Stride : y*canvasImage.Stride+width*4]
		filled := copy(row, tile[:])
		// Doubling copy: each pass writes as much as has already been written,
		// so the row is filled in log2(width/8) passes of memmove.
		for filled < len(row) {
			filled += copy(row[filled:], row[:filled])
		}
	}

	gradient.cached = canvasImage
	return canvasImage
}

// The panel helper that used to live here is gone: the redesign gives each
// region its own opaque surface — the rail, the list column, the cards — rather
// than floating one translucent panel style over everything. The backdrop
// remains, because it is still what the window is painted on and what the
// gradient at the top of the app comes from.
