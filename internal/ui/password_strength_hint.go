package ui

import (
	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/widget"

	"passwordmanager/internal/passwordstrength"
)

// Copy for the strength hint under a new master or duress password. A refused
// password submitted anyway gets a short status line; this hint explains it.
const (
	strengthHintRefused = "Too easy to guess: it matches common passwords, " +
		"words or keyboard patterns. Use four or more unrelated words, or a " +
		"longer mix of characters."
	strengthHintWeak = "Could be stronger. Another unrelated word would make " +
		"offline guessing much slower."
	// The bundled dictionaries are English, and the keyboard graphs are Latin
	// layouts, so the hint must not claim more than was checked.
	strengthHintStrong = "No common passwords, English words or Latin " +
		"keyboard patterns found. Ukrainian words are not checked."
)

// dialogStrengthHintWidth is the first-layout width of a hint inside a dialog.
// It is deliberately narrower than any dialog column: a hint sized too narrow
// only reserves an extra line, while one sized too wide would draw its last
// line over the next row on a phone. Later writes re-lay out the dialog.
const dialogStrengthHintWidth = 300

// strengthHint is a status line under a new-password entry that says, while
// the person types, whether the password would be refused, accepted with a
// warning, or accepted. It reuses statusLine so a longer sentence re-lays out
// the form instead of drawing over the next row.
type strengthHint struct {
	*statusLine
}

func newStrengthHint(width float32) *strengthHint {
	hint := &strengthHint{statusLine: newStatusLine("", width)}
	hint.label.Wrapping = fyne.TextWrapWord
	return hint
}

// watch re-assesses the entry on every change.
func (hint *strengthHint) watch(entry *widget.Entry) {
	previous := entry.OnChanged
	entry.OnChanged = func(text string) {
		if previous != nil {
			previous(text)
		}
		hint.show(passwordstrength.Assess(text))
	}
}

// reset clears the hint, for example after the password was changed.
func (hint *strengthHint) reset() {
	hint.show(passwordstrength.Assessment{})
}

func (hint *strengthHint) show(assessment passwordstrength.Assessment) {
	switch assessment.Verdict {
	case passwordstrength.Refused:
		hint.label.Importance = widget.DangerImportance
		hint.SetText(strengthHintRefused)
	case passwordstrength.Weak:
		hint.label.Importance = widget.WarningImportance
		hint.SetText(strengthHintWeak)
	case passwordstrength.Strong:
		hint.label.Importance = widget.SuccessImportance
		hint.SetText(strengthHintStrong)
	default:
		hint.label.Importance = widget.MediumImportance
		hint.SetText("")
	}
}
