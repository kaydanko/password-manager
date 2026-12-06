package ui

import (
	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

// Text that respects the width it is given.
//
// canvas.Text draws one unbreakable line at whatever width its string needs,
// and reports that width as its minimum size. That is right for furniture whose
// wording the app chooses, and wrong for everything the vault actually holds: a
// 128-character generated password, a long URL, a record title someone pasted
// in. Handed one of those, canvas.Text stops being a text object and becomes a
// lever — it widens its own column until the content is pushed past the edge of
// the modal or the window, where the user cannot see it at all.
//
// widget.RichText re-flows against the width it is allocated, so these helpers
// build on it. The reason canvas.Text was reached for originally still holds —
// the design states a size, weight and colour tier per element — so the tiers
// RichText cannot take as values are registered as theme names instead, and
// AtelierTheme resolves them from the same palette every other surface uses.

// Theme names for the design tiers Fyne's built-in vocabulary does not cover.
// Every one of these is answered in AtelierTheme; see theme.go.
const (
	// colorNameMuted is design.go's textMuted tier.
	colorNameMuted fyne.ThemeColorName = "vaulticMuted"
	// colorNameSecondary is design.go's textSecondary tier, used by the
	// collapsed rail's resting icons.
	colorNameSecondary fyne.ThemeColorName = "vaulticSecondary"

	// sizeNameSmallText is textSizeSmall: row subtitles and helper text.
	sizeNameSmallText fyne.ThemeSizeName = "vaulticSmallText"
	// sizeNameNoticeText is the heading of a tinted callout, one step above
	// small.
	sizeNameNoticeText fyne.ThemeSizeName = "vaulticNoticeText"
	// sizeNameSecretText is the detail pane's revealed password.
	sizeNameSecretText fyne.ThemeSizeName = "vaulticSecretText"
	// sizeNameLeadText is textSizeLead: the generator's display.
	sizeNameLeadText fyne.ThemeSizeName = "vaulticLeadText"
)

// flowText is the shared constructor: one styled segment that re-flows.
func flowText(
	value string,
	size fyne.ThemeSizeName,
	colour fyne.ThemeColorName,
	style fyne.TextStyle,
) *widget.RichText {
	return widget.NewRichText(&widget.TextSegment{
		Text: value,
		Style: widget.RichTextStyle{
			ColorName: colour,
			Inline:    true,
			SizeName:  size,
			TextStyle: style,
		},
	})
}

// wrapText breaks a value onto as many lines as the width it is given needs,
// mid-word where it has to: the values this carries — passwords, URLs, tokens —
// have no spaces to break at, so word wrapping would leave them one unbreakable
// line and change nothing.
func wrapText(
	value string,
	size fyne.ThemeSizeName,
	colour fyne.ThemeColorName,
	style fyne.TextStyle,
) *widget.RichText {
	text := flowText(value, size, colour, style)
	text.Wrapping = fyne.TextWrapBreak
	return text
}

// wrapWords breaks a value between words, for prose-like content — a record
// title — where breaking mid-word would read as damage rather than as layout.
func wrapWords(
	value string,
	size fyne.ThemeSizeName,
	colour fyne.ThemeColorName,
	style fyne.TextStyle,
) *widget.RichText {
	text := flowText(value, size, colour, style)
	text.Wrapping = fyne.TextWrapWord
	return text
}

// wrapProse is subtleText's re-flowing counterpart: supporting copy at the
// muted tier that gives up width rather than taking it.
//
// The distinction matters more than it looks. canvas.Text reports its whole
// string as a minimum width, and Fyne pushes a window's content minimum into the
// OS window's size limits — so one sentence of explanation drawn as canvas.Text
// becomes a width the user can never resize below. Anything longer than a label
// goes through here.
func wrapProse(value string) *widget.RichText {
	return wrapWords(
		value, sizeNameSmallText, colorNameMuted, fyne.TextStyle{},
	)
}

// clipText keeps a value on one line, ending it in an ellipsis when the width
// it is given cannot hold it.
//
// This is the alternative to wrapping, for the places where the design fixes
// the row height — list rows, rail categories. Wrapping there would push the
// row out of the shape the rest of the column is drawn to, so the value is cut
// instead, visibly, with the ellipsis saying that it was.
func clipText(
	value string,
	size fyne.ThemeSizeName,
	colour fyne.ThemeColorName,
	style fyne.TextStyle,
) *widget.RichText {
	text := flowText(value, size, colour, style)
	text.Truncation = fyne.TextTruncateEllipsis
	return text
}

// setFlowText replaces the value of a text built above.
func setFlowText(text *widget.RichText, value string) {
	if text == nil || len(text.Segments) == 0 {
		return
	}
	segment, ok := text.Segments[0].(*widget.TextSegment)
	if !ok {
		return
	}
	segment.Text = value
	text.Refresh()
}

// refreshFlow writes a value and re-lays out the container holding it.
//
// It is refreshText's counterpart, and exists for the same reason: re-flowing
// the text tells the text object its new shape, but nothing tells the container
// above it to measure again, so a value that grew from one line to four would
// be drawn into the space the single line was given.
func refreshFlow(
	host *fyne.Container,
	text *widget.RichText,
	value string,
) {
	setFlowText(text, value)
	if host != nil {
		host.Refresh()
	}
}

// unpadFlow strips the inner padding RichText adds around itself.
//
// RichText is built to be a paragraph, so it insets its text by the theme's
// inner padding on every side. Inside a card that already carries the design's
// own padding, that reads as a misaligned value; inside a fixed-height row it
// is the difference between two lines fitting and not. Cancelling it here keeps
// the design's measurements the ones that apply.
func unpadFlow(text fyne.CanvasObject) fyne.CanvasObject {
	inset := -theme.InnerPadding()
	return container.New(
		layout.NewCustomPaddedLayout(inset, inset, inset, inset),
		text,
	)
}
