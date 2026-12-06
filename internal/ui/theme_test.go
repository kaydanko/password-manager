package ui

import (
	"image/color"
	"math"
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/theme"
)

// composite paints src over dst and returns the visible result, which is what
// the eye actually judges: every surface in this theme is translucent, so a
// colour constant on its own says nothing about how a field will read.
func composite(source, destination color.NRGBA) color.NRGBA {
	alpha := float64(source.A) / 255
	blend := func(over, under uint8) uint8 {
		return uint8(float64(over)*alpha + float64(under)*(1-alpha) + 0.5)
	}
	return color.NRGBA{
		R: blend(source.R, destination.R),
		G: blend(source.G, destination.G),
		B: blend(source.B, destination.B),
		A: 255,
	}
}

func luminance(value color.NRGBA) float64 {
	return 0.2126*float64(value.R) +
		0.7152*float64(value.G) +
		0.0722*float64(value.B)
}

func themeColor(
	palette Palette,
	name fyne.ThemeColorName,
) color.NRGBA {
	atelier := NewAtelierThemeWithPalette(palette)
	value, ok := atelier.Color(name, theme.VariantDark).(color.NRGBA)
	if !ok {
		panic("theme colour is not NRGBA")
	}
	return value
}

// TestInputSurfacesLiftOffTheirPanel covers the defect where every text field
// disappeared into the panel behind it.
//
// The old input colour was mixed from the palette base, so on a dark scheme it
// landed within one 8-bit level of the surface it sat on and only the focus
// ring marked a field out. The fill is asserted here against the two surfaces
// fields actually sit on, for every palette, because a scheme added later must
// not be able to reintroduce the problem quietly.
func TestInputSurfacesLiftOffTheirPanel(t *testing.T) {
	// Below this the fill is not reliably distinguishable from its panel on a
	// dark scheme; it is a floor, not a target.
	const minimumLift = 12.0

	for _, palette := range Palettes() {
		t.Run(palette.Key, func(t *testing.T) {
			fill := themeColor(palette, theme.ColorNameInputBackground)
			border := themeColor(palette, theme.ColorNameInputBorder)

			surfaces := map[string]color.NRGBA{
				// A dialog or card, which is where most fields live.
				"overlay": composite(
					themeColor(palette, theme.ColorNameOverlayBackground),
					palette.Base,
				),
				// The translucent panels on the main vault screen.
				"panel": composite(palette.lift(0.055, 168), palette.Base),
			}

			for name, surface := range surfaces {
				field := composite(fill, surface)
				lift := luminance(field) - luminance(surface)
				if lift < minimumLift {
					t.Errorf(
						"field on %s lifts by %.1f, want at least %.1f "+
							"(field %v, surface %v)",
						name, lift, minimumLift, field, surface,
					)
				}
				edge := composite(border, field)
				if luminance(edge) <= luminance(field) {
					t.Errorf(
						"field edge on %s is not visible against its own "+
							"fill (edge %v, fill %v)",
						name, edge, field,
					)
				}
			}
		})
	}
}

// TestInputSurfacesCarryNoHueOfTheirOwn is the palette-independence property:
// a field must take its colour from whatever it is painted on, so switching
// schemes keeps every field inside the new scheme's family instead of leaving
// one surface tinted from the old one.
func TestInputSurfacesCarryNoHueOfTheirOwn(t *testing.T) {
	for _, name := range []fyne.ThemeColorName{
		theme.ColorNameInputBackground,
		theme.ColorNameInputBorder,
	} {
		for _, palette := range Palettes() {
			value := themeColor(palette, name)
			if value.R != 255 || value.G != 255 || value.B != 255 {
				t.Errorf(
					"%s on %s is %v, want white so it inherits the hue "+
						"beneath it",
					name, palette.Key, value,
				)
			}
			if value.A == 0 || value.A == 255 {
				t.Errorf(
					"%s on %s has alpha %d; opaque white would ignore the "+
						"palette and full transparency would hide the field",
					name, palette.Key, value.A,
				)
			}
		}
	}
}

// relativeLuminance is the WCAG 2.1 definition, which is gamma-corrected and
// therefore not interchangeable with the plain weighted average used above for
// judging how far one surface sits above another.
func relativeLuminance(value color.NRGBA) float64 {
	channel := func(component uint8) float64 {
		scaled := float64(component) / 255
		if scaled <= 0.04045 {
			return scaled / 12.92
		}
		return math.Pow((scaled+0.055)/1.055, 2.4)
	}
	return 0.2126*channel(value.R) +
		0.7152*channel(value.G) +
		0.0722*channel(value.B)
}

func contrastRatio(first, second color.NRGBA) float64 {
	lighter := relativeLuminance(first)
	darker := relativeLuminance(second)
	if darker > lighter {
		lighter, darker = darker, lighter
	}
	return (lighter + 0.05) / (darker + 0.05)
}

// TestInputTextStaysReadableOnTheLighterFill bounds how light the fill may
// become. Raising it is what makes a field visible, and the same move eats the
// contrast of the secret typed into it, so the limit is fixed here at the
// accessibility thresholds rather than left to taste.
func TestInputTextStaysReadableOnTheLighterFill(t *testing.T) {
	// WCAG AA for body text is 4.5:1. Entry content is held to AAA (7:1)
	// because a mistyped character in a masked password is not recoverable
	// from context the way a mistyped word is.
	const (
		minimumTextContrast        = 7.0
		minimumPlaceholderContrast = 3.0
	)

	for _, palette := range Palettes() {
		surface := composite(
			themeColor(palette, theme.ColorNameOverlayBackground),
			palette.Base,
		)
		field := composite(
			themeColor(palette, theme.ColorNameInputBackground),
			surface,
		)
		if ratio := contrastRatio(
			palette.Text, field,
		); ratio < minimumTextContrast {
			t.Errorf(
				"%s: entry text on the field fill is %.1f:1, want at least "+
					"%.1f:1",
				palette.Key, ratio, minimumTextContrast,
			)
		}
		placeholder := themeColor(palette, theme.ColorNamePlaceHolder)
		if ratio := contrastRatio(
			placeholder, field,
		); ratio < minimumPlaceholderContrast {
			t.Errorf(
				"%s: placeholder text on the field fill is %.1f:1, want at "+
					"least %.1f:1",
				palette.Key, ratio, minimumPlaceholderContrast,
			)
		}
	}
}
