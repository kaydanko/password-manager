package ui

import (
	"image/color"
	"math"
	"strconv"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/layout"
)

// The two measurement displays the design uses: a four-segment strength bar
// beside every password, and the donut gauge heading the security screen.

const (
	// strengthSegments is fixed by the design, which draws four bars and four
	// verdicts. The classifier in health.go returns the same four levels, so
	// the two cannot drift apart.
	strengthSegments  = 4
	strengthBarWidth  = 26
	strengthBarHeight = 4
	strengthBarGap    = 4
)

// strengthMeter draws the filled-segment bar and its verdict.
//
// Segments are coloured by the verdict rather than one hue per segment: the
// design's meter is a single judgement rendered at four resolutions, not a
// gradient, so a "Fair" password shows two amber bars and not one red plus one
// amber.
func strengthMeter(
	palette Palette,
	strength PasswordStrength,
	barWidth float32,
) fyne.CanvasObject {
	hue := strengthColor(strength.Level)
	bars := make([]fyne.CanvasObject, 0, strengthSegments)
	for segment := range strengthSegments {
		bar := canvas.NewRectangle(palette.surfaceChip())
		if segment < strength.Level {
			bar.FillColor = hue
		}
		bar.CornerRadius = strengthBarHeight / 2
		bar.SetMinSize(fyne.NewSize(barWidth, strengthBarHeight))
		bars = append(bars, bar)
	}

	verdict := canvas.NewText(strength.Label, hue)
	verdict.TextSize = textSizeSmall
	verdict.TextStyle = fyne.TextStyle{Bold: true}

	return container.New(
		layout.NewCustomPaddedHBoxLayout(8),
		container.New(
			layout.NewCustomPaddedHBoxLayout(strengthBarGap),
			bars...,
		),
		container.NewCenter(verdict),
	)
}

// strengthColor maps a level to the design's semantic hues. Level 0 means "no
// password at all", which is a failure rather than a weak result.
func strengthColor(level int) color.NRGBA {
	switch level {
	case 0, 1:
		return dangerColor
	case 2:
		return warningColor
	default:
		return successColor
	}
}

// scoreRing draws the design's 82/100 gauge: a track circle, an arc of progress
// starting at twelve o'clock and running clockwise, and the score in the hole.
//
// Fyne has no arc primitive, so the ring is rasterised. Working in polar
// coordinates per pixel also makes the antialiasing free: the same coverage
// term smooths the inner edge, the outer edge, and the arc's end cap.
func scoreRing(
	palette Palette,
	score int,
	diameter float32,
) fyne.CanvasObject {
	progress := float64(score) / 100
	if progress < 0 {
		progress = 0
	}
	if progress > 1 {
		progress = 1
	}
	hue := scoreColor(score)
	track := palette.surfaceRaised()

	var raster *canvas.Raster
	raster = canvas.NewRasterWithPixels(
		func(x, y, width, height int) color.Color {
			if width <= 0 || height <= 0 {
				return transparentPixel
			}
			scale := 1.0
			if size := raster.Size(); size.Width > 0 {
				scale = float64(width) / float64(size.Width)
			}
			// The design's proportions: r=52 and a 10px stroke in a 120px box.
			outer := float64(width) / 2
			ringRadius := outer * (52.0 / 60.0)
			halfStroke := 5 * scale

			centreX, centreY := outer, float64(height)/2
			offsetX := float64(x) + 0.5 - centreX
			offsetY := float64(y) + 0.5 - centreY
			distance := math.Hypot(offsetX, offsetY)

			// Coverage of the annulus, antialiased on both edges.
			band := halfStroke - math.Abs(distance-ringRadius)
			coverage := math.Min(math.Max(band+0.5, 0), 1)
			if coverage <= 0 {
				return transparentPixel
			}

			// Angle measured clockwise from twelve o'clock, as the design's
			// rotate(-90) dash offset does.
			angle := math.Atan2(offsetX, -offsetY)
			if angle < 0 {
				angle += 2 * math.Pi
			}
			position := angle / (2 * math.Pi)

			paint := track
			if position <= progress {
				paint = hue
			}
			paint.A = uint8(float64(paint.A)*coverage + 0.5)
			return paint
		},
	)

	value := canvas.NewText(strconv.Itoa(score), palette.Text)
	value.TextSize = diameter * 0.25
	value.TextStyle = fyne.TextStyle{Bold: true}
	value.Alignment = fyne.TextAlignCenter

	outOf := canvas.NewText("/ 100", palette.textMuted())
	outOf.TextSize = diameter * 0.092
	outOf.Alignment = fyne.TextAlignCenter

	sizer := canvas.NewRectangle(color.Transparent)
	sizer.SetMinSize(fyne.NewSize(diameter, diameter))

	return container.New(
		layout.NewStackLayout(),
		sizer,
		raster,
		container.NewCenter(container.New(
			layout.NewCustomPaddedVBoxLayout(0),
			container.NewCenter(value),
			container.NewCenter(outOf),
		)),
	)
}

// scoreColor grades the gauge. The bands match the verdicts in
// scoreVerdict so the colour and the wording can never disagree.
func scoreColor(score int) color.NRGBA {
	switch {
	case score >= 80:
		return successColor
	case score >= 60:
		return warningColor
	default:
		return dangerColor
	}
}
