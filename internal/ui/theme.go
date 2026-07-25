package ui

import (
	"image/color"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/theme"
)

// AtelierTheme is a restrained dark theme: ink surfaces, parchment text, and
// a single warm copper accent. Fonts and icons delegate to Fyne's packaged
// resources so desktop builds have no external font dependency.
type AtelierTheme struct {
	base fyne.Theme
}

var _ fyne.Theme = (*AtelierTheme)(nil)

// NewAtelierTheme returns the password manager desktop theme.
func NewAtelierTheme() fyne.Theme {
	return &AtelierTheme{base: theme.DefaultTheme()}
}

func (atelier *AtelierTheme) Color(
	name fyne.ThemeColorName,
	variant fyne.ThemeVariant,
) color.Color {
	switch name {
	case theme.ColorNameBackground:
		return color.NRGBA{R: 20, G: 19, B: 18, A: 255}
	case theme.ColorNameHeaderBackground:
		return color.NRGBA{R: 25, G: 23, B: 21, A: 255}
	case theme.ColorNameMenuBackground,
		theme.ColorNameOverlayBackground:
		return color.NRGBA{R: 31, G: 29, B: 26, A: 252}
	case theme.ColorNameButton:
		return color.NRGBA{R: 45, G: 41, B: 36, A: 255}
	case theme.ColorNameDisabledButton:
		return color.NRGBA{R: 37, G: 35, B: 32, A: 255}
	case theme.ColorNameInputBackground:
		return color.NRGBA{R: 27, G: 26, B: 24, A: 255}
	case theme.ColorNameInputBorder,
		theme.ColorNameSeparator,
		theme.ColorNameInnerWindowBorder:
		return color.NRGBA{R: 81, G: 73, B: 63, A: 255}
	case theme.ColorNameForeground:
		return color.NRGBA{R: 238, G: 229, B: 209, A: 255}
	case theme.ColorNameDisabled,
		theme.ColorNamePlaceHolder:
		return color.NRGBA{R: 154, G: 145, B: 129, A: 255}
	case theme.ColorNamePrimary,
		theme.ColorNameHyperlink:
		return color.NRGBA{R: 190, G: 126, B: 66, A: 255}
	case theme.ColorNameForegroundOnPrimary:
		return color.NRGBA{R: 25, G: 20, B: 15, A: 255}
	case theme.ColorNameFocus,
		theme.ColorNameSelection:
		return color.NRGBA{R: 138, G: 89, B: 47, A: 210}
	case theme.ColorNameHover:
		return color.NRGBA{R: 70, G: 60, B: 49, A: 180}
	case theme.ColorNamePressed:
		return color.NRGBA{R: 102, G: 68, B: 39, A: 220}
	case theme.ColorNameShadow:
		return color.NRGBA{R: 0, G: 0, B: 0, A: 150}
	case theme.ColorNameWarning:
		return color.NRGBA{R: 222, G: 164, B: 83, A: 255}
	case theme.ColorNameError:
		return color.NRGBA{R: 201, G: 92, B: 78, A: 255}
	case theme.ColorNameSuccess:
		return color.NRGBA{R: 118, G: 165, B: 117, A: 255}
	default:
		return atelier.base.Color(name, variant)
	}
}

func (atelier *AtelierTheme) Font(style fyne.TextStyle) fyne.Resource {
	return atelier.base.Font(style)
}

func (atelier *AtelierTheme) Icon(name fyne.ThemeIconName) fyne.Resource {
	return atelier.base.Icon(name)
}

func (atelier *AtelierTheme) Size(name fyne.ThemeSizeName) float32 {
	switch name {
	case theme.SizeNamePadding:
		return 8
	case theme.SizeNameInnerPadding:
		return 12
	case theme.SizeNameText:
		return 16
	case theme.SizeNameHeadingText:
		return 25
	case theme.SizeNameSubHeadingText:
		return 18
	case theme.SizeNameCaptionText:
		return 13
	case theme.SizeNameInputRadius,
		theme.SizeNameButtonRadius:
		return 5
	case theme.SizeNameCardRadius,
		theme.SizeNameDialogRadius:
		return 8
	case theme.SizeNameSeparatorThickness:
		return 1
	default:
		return atelier.base.Size(name)
	}
}
