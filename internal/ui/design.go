package ui

import "image/color"

// Design tokens transcribed from the Claude Design project "Password Manager
// Redesign" (file: Password Manager Redesign.dc.html).
//
// The design file states every surface as a literal hex value on one dark
// scheme. This app renders six palettes from the same code, so each literal is
// expressed here as a position on the palette's base→text ramp rather than as a
// constant: on the Vaultic palette the derivation reproduces the design's own
// hex values, and on the other five it reproduces the same relationships. Each
// accessor records the hex it stands for, so a later revision of the design
// file can be diffed against this one file instead of against every screen.
//
// The exceptions are the three semantic hues at the bottom. Those carry
// meaning rather than mood — green means safe, red means destructive — so they
// are fixed across palettes exactly as the design states them.

// Corner radii. Design: list rows and fields 12, inputs inside modals 10,
// cards 16–18, the window and modal shell 20, avatars 10, pills fully round.
const (
	radiusRow    = 12
	radiusInput  = 10
	radiusCard   = 18
	radiusShell  = 20
	radiusAvatar = 10
	radiusChip   = 9
	radiusPill   = 999
)

// Control heights, taken from the design's fixed pixel heights.
const (
	heightPrimaryCTA   = 52 // "Unlock Vault"
	heightCompactCTA   = 40 // "New Item", "Save Changes"
	heightGeneratorCTA = 48 // "Use This Password"
	heightField        = 50 // detail field cards
	heightListRow      = 60 // vault list rows
	heightSidebarRow   = 32 // category rows
)

// Type sizes. Fyne has no letter-spacing control, so the design's tracked
// monospace eyebrows are reproduced with weight and case instead of tracking.
const (
	textSizeCaption = 11 // mono field labels, "01 — Unlock" eyebrows
	textSizeSmall   = 12 // row subtitles, helper text
	textSizeBody    = 14 // field values, row titles
	textSizeSecret  = 16 // the revealed password in the detail pane
	textSizeLead    = 19 // list-pane header, generator display
	textSizeTitle   = 24 // screen and record titles
)

// surfaceRail is the sidebar backdrop, the darkest panel. Design: #0D0D12.
func (palette Palette) surfaceRail() color.NRGBA { return palette.lift(0.026, 255) }

// surfacePanel is the window body the list sits on. Design: #121218.
func (palette Palette) surfacePanel() color.NRGBA { return palette.lift(0.047, 255) }

// surfaceCard is a field, a card, or a modal body. Design: #17171F.
func (palette Palette) surfaceCard() color.NRGBA { return palette.lift(0.072, 255) }

// surfaceChip is a tag pill or an inset icon button. Design: #1D1D26.
func (palette Palette) surfaceChip() color.NRGBA { return palette.lift(0.105, 255) }

// surfaceRaised is the highest neutral surface, used for the account avatar.
// Design: #23232C.
func (palette Palette) surfaceRaised() color.NRGBA { return palette.lift(0.135, 255) }

// textSecondary labels a control or a secondary row. Design: #B7B5BD.
func (palette Palette) textSecondary() color.NRGBA { return palette.lift(0.74, 255) }

// textMuted is supporting prose and row subtitles. Design: #6B6975.
func (palette Palette) textMuted() color.NRGBA { return palette.lift(0.42, 255) }

// textFaint is the quietest tier, used for section eyebrows. Design: #4C4A53.
func (palette Palette) textFaint() color.NRGBA { return palette.lift(0.29, 255) }

// hairline is a divider or a card edge. Design: rgba(255,255,255,.06–.08).
func hairline() color.NRGBA { return glass(18) }

// hairlineStrong is the edge of a floating modal. Design:
// rgba(255,255,255,.10–.12).
func hairlineStrong() color.NRGBA { return glass(28) }

// accentGradient returns the two stops of the design's signature fill.
// Design: linear-gradient(135deg, #FF9A4D, #FF5722).
//
// A palette that does not name a second stop derives one by deepening its
// accent, so every scheme gets the same top-left-to-bottom-right warmth
// falloff rather than a flat block of colour.
func (palette Palette) accentGradient() (color.NRGBA, color.NRGBA) {
	if palette.AccentTo.A != 0 {
		return palette.Accent, palette.AccentTo
	}
	deepen := func(component uint8) uint8 {
		return uint8(float64(component) * 0.78)
	}
	return palette.Accent, color.NRGBA{
		R: deepen(palette.Accent.R),
		G: deepen(palette.Accent.G),
		B: deepen(palette.Accent.B),
		A: palette.Accent.A,
	}
}

// accentWash is the accent at low opacity, behind an active sidebar row or a
// category badge. Design: rgba(255,122,51,.12–.16).
func (palette Palette) accentWash(alpha uint8) color.NRGBA {
	wash := palette.Accent
	wash.A = alpha
	return wash
}

// accentGlow is the coloured shadow cast by a primary button.
// Design: 0 10px 24px rgba(255,90,30,.3).
func (palette Palette) accentGlow(alpha uint8) color.NRGBA {
	_, deep := palette.accentGradient()
	deep.A = alpha
	return deep
}

// Semantic hues, stated by the design and held constant across palettes
// because they encode meaning rather than mood.
var (
	// successColor marks a healthy password or an enabled protection.
	// Design: #3DDC97.
	successColor = color.NRGBA{R: 61, G: 220, B: 151, A: 255}
	// warningColor marks a weakness worth reviewing. Design: #F5B942.
	warningColor = color.NRGBA{R: 245, G: 185, B: 66, A: 255}
	// dangerColor marks a failure or a destructive action. Design: #FF6B6B.
	dangerColor = color.NRGBA{R: 255, G: 107, B: 107, A: 255}
)

// softly returns a hue at low opacity, for the fill behind a status pill.
func softly(hue color.NRGBA, alpha uint8) color.NRGBA {
	hue.A = alpha
	return hue
}
