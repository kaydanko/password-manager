package ui

import "image/color"

// Palette is a selectable colour scheme.
//
// Only the base tint and the accent vary between palettes; every other colour
// the theme returns is derived from those two. That keeps contrast ratios
// consistent no matter which scheme the user picks, instead of requiring each
// palette to hand-tune twenty values and getting one of them wrong.
type Palette struct {
	// Key is the stable identifier persisted in preferences. Never change an
	// existing key: a stored value that no longer resolves falls back to the
	// default and silently discards the user's choice.
	Key string
	// Name is the label shown in the appearance settings.
	Name string
	// Base is the darkest surface, used for the window backdrop.
	Base color.NRGBA
	// Accent drives primary buttons, focus, and selection.
	Accent color.NRGBA
	// AccentTo is the far stop of the accent gradient. Leave it zero to have
	// one derived from Accent; see Palette.accentGradient.
	AccentTo color.NRGBA
	// OnAccent is text drawn on top of Accent.
	OnAccent color.NRGBA
	// Text is the primary foreground.
	Text color.NRGBA
}

// palettes are the built-in schemes. Vaultic is first because it is the
// default: it is the scheme the redesign was drawn in, so it is the one whose
// derived surfaces land on the design's own hex values.
var palettes = []Palette{
	{
		Key:      "vaultic",
		Name:     "Vaultic (ember on ink)",
		Base:     color.NRGBA{R: 7, G: 7, B: 10, A: 255},
		Accent:   color.NRGBA{R: 255, G: 154, B: 77, A: 255},
		AccentTo: color.NRGBA{R: 255, G: 87, B: 34, A: 255},
		OnAccent: color.NRGBA{R: 26, G: 13, B: 5, A: 255},
		Text:     color.NRGBA{R: 244, G: 243, B: 239, A: 255},
	},
	{
		Key:      "ember",
		Name:     "Ember (copper on ink)",
		Base:     color.NRGBA{R: 20, G: 19, B: 18, A: 255},
		Accent:   color.NRGBA{R: 190, G: 126, B: 66, A: 255},
		OnAccent: color.NRGBA{R: 25, G: 20, B: 15, A: 255},
		Text:     color.NRGBA{R: 238, G: 229, B: 209, A: 255},
	},
	{
		Key:      "graphite",
		Name:     "Graphite (steel on slate)",
		Base:     color.NRGBA{R: 18, G: 19, B: 21, A: 255},
		Accent:   color.NRGBA{R: 156, G: 168, B: 184, A: 255},
		OnAccent: color.NRGBA{R: 16, G: 18, B: 22, A: 255},
		Text:     color.NRGBA{R: 226, G: 231, B: 238, A: 255},
	},
	{
		Key:      "indigo",
		Name:     "Indigo (violet on midnight)",
		Base:     color.NRGBA{R: 16, G: 17, B: 27, A: 255},
		Accent:   color.NRGBA{R: 129, G: 132, B: 226, A: 255},
		OnAccent: color.NRGBA{R: 14, G: 15, B: 24, A: 255},
		Text:     color.NRGBA{R: 226, G: 228, B: 245, A: 255},
	},
	{
		Key:      "moss",
		Name:     "Moss (green on pine)",
		Base:     color.NRGBA{R: 15, G: 21, B: 18, A: 255},
		Accent:   color.NRGBA{R: 116, G: 178, B: 130, A: 255},
		OnAccent: color.NRGBA{R: 12, G: 20, B: 15, A: 255},
		Text:     color.NRGBA{R: 224, G: 236, B: 226, A: 255},
	},
	{
		Key:      "plum",
		Name:     "Plum (rose on aubergine)",
		Base:     color.NRGBA{R: 24, G: 16, B: 22, A: 255},
		Accent:   color.NRGBA{R: 204, G: 122, B: 158, A: 255},
		OnAccent: color.NRGBA{R: 24, G: 14, B: 20, A: 255},
		Text:     color.NRGBA{R: 242, G: 227, B: 236, A: 255},
	},
}

// DefaultPalette is used on first run and whenever a stored key is unknown.
func DefaultPalette() Palette { return palettes[0] }

// Palettes returns the selectable schemes in display order.
func Palettes() []Palette {
	return append([]Palette(nil), palettes...)
}

// PaletteByKey resolves a persisted key, falling back to the default.
func PaletteByKey(key string) Palette {
	for _, candidate := range palettes {
		if candidate.Key == key {
			return candidate
		}
	}
	return DefaultPalette()
}

// PaletteByName resolves a display name, falling back to the default. The
// appearance selector works in names, preferences work in keys.
func PaletteByName(name string) Palette {
	for _, candidate := range palettes {
		if candidate.Name == name {
			return candidate
		}
	}
	return DefaultPalette()
}

// lift returns the palette's base colour raised toward the foreground by
// amount (0..1), which is how every surface above the backdrop is derived.
func (palette Palette) lift(amount float64, alpha uint8) color.NRGBA {
	blend := func(base, target uint8) uint8 {
		return uint8(float64(base) + (float64(target)-float64(base))*amount)
	}
	return color.NRGBA{
		R: blend(palette.Base.R, palette.Text.R),
		G: blend(palette.Base.G, palette.Text.G),
		B: blend(palette.Base.B, palette.Text.B),
		A: alpha,
	}
}

// glass returns translucent white at the given alpha.
//
// Input surfaces use this instead of a palette-derived tint. A tint mixed from
// the base is, by construction, almost the colour of the panel behind it, so
// fields disappeared into their own card: the only thing marking one out was
// its focus ring. White at a low alpha lightens whatever it happens to sit on
// while contributing no hue of its own, so a single value reads correctly on
// every scheme and a field picks up the palette from the surface below rather
// than fighting it.
func glass(alpha uint8) color.NRGBA {
	return color.NRGBA{R: 255, G: 255, B: 255, A: alpha}
}

// tint mixes the accent into the base, used for focus and pressed states.
func (palette Palette) tint(amount float64, alpha uint8) color.NRGBA {
	blend := func(base, target uint8) uint8 {
		return uint8(float64(base) + (float64(target)-float64(base))*amount)
	}
	return color.NRGBA{
		R: blend(palette.Base.R, palette.Accent.R),
		G: blend(palette.Base.G, palette.Accent.G),
		B: blend(palette.Base.B, palette.Accent.B),
		A: alpha,
	}
}
