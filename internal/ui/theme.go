package ui

import (
	"image/color"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/theme"
)

// AtelierTheme is a restrained dark theme built from a selectable Palette.
//
// Every surface is derived from the palette's base tint and accent rather than
// hard-coded, so adding a scheme cannot accidentally break contrast. Fonts and
// icons delegate to Fyne's packaged resources, so desktop builds carry no
// external font dependency.
//
// Panels are deliberately translucent: they sit above a gradient backdrop and
// let it show through, which is what gives the window depth. Note that this is
// in-window translucency. Fyne's Window API exposes no transparency, vibrancy,
// or backdrop-blur hook, so a true frosted-glass window showing the desktop
// behind the app is not achievable without bypassing the toolkit.
type AtelierTheme struct {
	base    fyne.Theme
	palette Palette
}

var _ fyne.Theme = (*AtelierTheme)(nil)

// NewAtelierTheme returns the desktop theme using the default palette.
func NewAtelierTheme() fyne.Theme {
	return NewAtelierThemeWithPalette(DefaultPalette())
}

// NewAtelierThemeWithPalette returns the desktop theme for a chosen scheme.
func NewAtelierThemeWithPalette(palette Palette) fyne.Theme {
	return &AtelierTheme{base: theme.DefaultTheme(), palette: palette}
}

// Palette reports the scheme this theme was built from.
func (atelier *AtelierTheme) Palette() Palette { return atelier.palette }

// Color implements fyne.Theme, deriving every surface from the palette.
func (atelier *AtelierTheme) Color(
	name fyne.ThemeColorName,
	variant fyne.ThemeVariant,
) color.Color {
	palette := atelier.palette
	switch name {
	case theme.ColorNameBackground:
		// Transparent: the gradient backdrop behind the content is the
		// window's visible base, and panels layer translucently over it.
		return color.NRGBA{}
	case theme.ColorNameHeaderBackground:
		return palette.lift(0.05, 210)
	case theme.ColorNameMenuBackground:
		return palette.lift(0.06, 246)
	case theme.ColorNameOverlayBackground:
		return palette.lift(0.05, 243)
	case theme.ColorNameButton:
		return palette.lift(0.10, 168)
	case theme.ColorNameDisabledButton:
		return palette.lift(0.06, 120)
	case theme.ColorNameInputBackground:
		// Translucent white rather than a palette tint: see glass. Every
		// widget that reads as a field routes through this one name — entries,
		// selects, checkboxes, radio marks, slider tracks — so they all lift
		// off their panel together and stay consistent across palettes.
		//
		// The alpha is deliberately low. It has to clear the panel underneath
		// by enough to be seen (the old tint cleared it by one 8-bit level,
		// which is why fields vanished) without out-ranking a button, which
		// sits at roughly the same distance above the same panel.
		return glass(22)
	case theme.ColorNameInputBorder:
		// Kept a step above the fill so the edge of a field is still visible
		// now that the fill itself is lighter.
		return glass(52)
	case theme.ColorNameSeparator,
		theme.ColorNameInnerWindowBorder:
		return palette.lift(0.22, 128)
	case theme.ColorNameForeground:
		return palette.Text
	case theme.ColorNameDisabled,
		theme.ColorNamePlaceHolder:
		return palette.lift(0.55, 255)
	case theme.ColorNamePrimary,
		theme.ColorNameHyperlink:
		return palette.Accent
	case theme.ColorNameForegroundOnPrimary:
		return palette.OnAccent
	case theme.ColorNameFocus:
		return palette.tint(0.62, 190)
	case theme.ColorNameSelection:
		// Selection is deliberately quieter than focus. It is what paints the
		// whole of a selected list row, and the design marks that row with a
		// barely-lifted neutral surface, not a block of accent — the accent is
		// already carrying the primary button, the active category, and the
		// brand mark on the same screen.
		return palette.tint(0.30, 130)
	case theme.ColorNameHover:
		return palette.tint(0.28, 150)
	case theme.ColorNamePressed:
		return palette.tint(0.78, 200)
	case theme.ColorNameShadow:
		return color.NRGBA{R: 0, G: 0, B: 0, A: 140}
	// The three semantic hues come from the design rather than from the
	// palette: they say what a thing is, not what the app looks like, so a
	// scheme change must not turn "destructive" a different colour.
	case theme.ColorNameWarning:
		return warningColor
	case theme.ColorNameError:
		return dangerColor
	case theme.ColorNameSuccess:
		return successColor
	// Design tiers Fyne has no name for. A re-flowing text takes its colour
	// from a theme name rather than from a value, so the tiers that used to be
	// passed straight to canvas.Text are registered here instead. See
	// text_flow.go.
	case colorNameMuted:
		return palette.textMuted()
	case colorNameSecondary:
		return palette.textSecondary()
	default:
		return atelier.base.Color(name, variant)
	}
}

// Font implements fyne.Theme by delegating to the base theme, so the app
// ships no font resources of its own.
func (atelier *AtelierTheme) Font(style fyne.TextStyle) fyne.Resource {
	return atelier.base.Font(style)
}

// Icon implements fyne.Theme by delegating to the base theme's packaged
// icon set.
func (atelier *AtelierTheme) Icon(name fyne.ThemeIconName) fyne.Resource {
	return atelier.base.Icon(name)
}

// Size implements fyne.Theme.
//
// InnerPadding is what controls button height: Fyne adds it above and below
// the label. The previous value of 12 produced noticeably chunky toolbar
// buttons, so it is tightened here and vertical breathing room now comes from
// layout spacing, where it can be applied selectively instead of to every
// control.
func (atelier *AtelierTheme) Size(name fyne.ThemeSizeName) float32 {
	switch name {
	case theme.SizeNamePadding:
		return 7
	case theme.SizeNameInnerPadding:
		return 7
	case theme.SizeNameText:
		return textSizeBody
	case theme.SizeNameHeadingText:
		return textSizeTitle
	case theme.SizeNameSubHeadingText:
		return 17
	case theme.SizeNameCaptionText:
		return textSizeCaption
	// The type sizes a re-flowing text needs by name; see text_flow.go.
	case sizeNameSmallText:
		return textSizeSmall
	case sizeNameNoticeText:
		return textSizeSmall + 1
	case sizeNameSecretText:
		return textSizeSecret
	case sizeNameLeadText:
		return textSizeLead
	case theme.SizeNameInputRadius,
		theme.SizeNameButtonRadius:
		return radiusInput
	case theme.SizeNameCardRadius,
		theme.SizeNameDialogRadius:
		return radiusCard
	case theme.SizeNameSeparatorThickness:
		return 1
	default:
		return atelier.base.Size(name)
	}
}
