package ui

import (
	"errors"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/widget"

	appservice "passwordmanager/internal/application"
	"passwordmanager/internal/generator"
)

// Modal framing.
//
// Fyne pins a dialog's title label at (0, 0) of the frame and never moves or
// resizes it, so the heading sits one inner padding from the top edge and no
// theme value can change that. Every dialog here is therefore given an empty
// Fyne title — which leaves that reserved band as the top margin the design
// asks for — and draws its own heading inside the content, where it can be
// spaced deliberately.

// modalHeadingGap is the space between a dialog's heading and its body.
const modalHeadingGap = 16

// modalBody frames dialog content beneath its own heading.
func (application *Application) modalBody(
	title string,
	content fyne.CanvasObject,
) fyne.CanvasObject {
	heading := titleText(application.palette, title)
	heading.TextSize = 18
	return container.NewBorder(
		container.New(
			layout.NewCustomPaddedLayout(0, modalHeadingGap, 0, 0),
			heading,
		),
		nil, nil, nil,
		content,
	)
}

// modalNotice is a heading over a paragraph, for the confirm and notice
// dialogs whose entire content is prose.
//
// The width is the space the message will actually occupy. A wrapped label
// reports a single line as its minimum until it has been given a width, so
// sizing it here is what stops the dialog from opening too short and clipping
// its own explanation.
func (application *Application) modalNotice(
	title, message string,
	width float32,
) fyne.CanvasObject {
	body := paragraph(message)
	body.Resize(fyne.NewSize(width, body.MinSize().Height))
	return application.modalBody(title, body)
}

func (application *Application) manualLock() {
	application.invalidateJobs()
	application.dismissAllOverlays()
	application.clearScreenSecrets()
	if application.controller.IsDirty() {
		application.confirmDiscardAndLock()
		return
	}

	alert := application.prepareDuressAlert()
	err := application.controller.Lock()
	if errors.Is(err, appservice.ErrUnsavedChanges) {
		// IsDirty normally routes around preparation above. If state changes
		// between that check and Lock, discard the now-unneeded encrypted
		// records before asking the user what to do.
		wipeDuressAlertRecords(alert)
		application.confirmDiscardAndLock()
		return
	}
	if err != nil {
		wipeDuressAlertRecords(alert)
		application.showError(err)
		return
	}
	application.finishLock("Vault locked.")
	application.emitDuressAlert(alert)
}

func (application *Application) confirmDiscardAndLock() {
	confirmation := dialog.NewCustomConfirm(
		"",
		"Discard and lock",
		"Cancel",
		application.modalNotice(
			"Discard unsaved changes?",
			"An unsaved in-memory change exists outside the immediate-save UI flow. Locking now will discard it. Continue?",
			470,
		),
		func(confirmed bool) {
			if !confirmed {
				return
			}
			// Prepare only after confirmation and immediately before ForceLock.
			// Cancel and overlay dismissal therefore never retain an encrypted
			// COMPROMISE/SOS pair in a dialog callback.
			alert := application.prepareDuressAlert()
			application.controller.ForceLock()
			application.finishLock(
				"Vault locked; unsaved changes were discarded.",
			)
			application.emitDuressAlert(alert)
		},
		application.window,
	)
	application.showOwnedOverlay(
		confirmation,
		fyne.NewSize(540, 280),
		nil,
		nil,
		nil,
	)
}

func (application *Application) finishLock(message string) {
	application.dismissAllOverlays()
	application.clearScreenSecrets()
	application.clipboard.Clear()
	application.clearPresentedSecrets()
	application.showUnlock(message)
}

func (application *Application) showOperationResult(
	err error,
	success string,
) {
	if err == nil {
		application.setStatus(success)
		return
	}
	presented := PresentError(err)
	if presented.Warning {
		application.setStatus(presented.Message)
		notice := dialog.NewCustom(
			"",
			"OK",
			application.modalNotice(
				"Saved with a warning", presented.Message, 490,
			),
			application.window,
		)
		application.showOwnedOverlay(
			notice,
			fyne.NewSize(560, 280),
			nil,
			nil,
			nil,
		)
		return
	}
	application.setStatus(presented.Message)
	failure := dialog.NewCustom(
		"",
		"OK",
		application.modalNotice(
			"Something went wrong", presented.Message, 490,
		),
		application.window,
	)
	application.showOwnedOverlay(
		failure,
		fyne.NewSize(560, 280),
		nil,
		nil,
		nil,
	)
}

func (application *Application) showError(err error) {
	if err == nil {
		return
	}
	presented := PresentError(err)
	application.setStatus(presented.Message)
	if presented.Warning {
		notice := dialog.NewCustom(
			"",
			"OK",
			application.modalNotice(
				"Security notice", presented.Message, 490,
			),
			application.window,
		)
		application.showOwnedOverlay(
			notice,
			fyne.NewSize(560, 280),
			nil,
			nil,
			nil,
		)
		return
	}
	failure := dialog.NewCustom(
		"",
		"OK",
		application.modalNotice(
			"Something went wrong", presented.Message, 490,
		),
		application.window,
	)
	application.showOwnedOverlay(
		failure,
		fyne.NewSize(560, 280),
		nil,
		nil,
		nil,
	)
}

func (application *Application) setStatus(message string) {
	if application.status != nil {
		application.status.SetText(message)
	}
}

func mutedLabel(text string) *widget.Label {
	label := widget.NewLabel(text)
	label.Importance = widget.MediumImportance
	return label
}

// paragraph is a muted label for explanatory prose, wrapped to whatever width
// it is given.
//
// An unwrapped label reports its entire string as its minimum width. One
// sentence of explanation is enough to push the column it sits in past a
// thousand pixels, which drags every sibling — buttons included — off to the
// side of a narrower window. Prose therefore always wraps.
func paragraph(text string) *widget.Label {
	label := mutedLabel(text)
	label.Wrapping = fyne.TextWrapWord
	return label
}

// statusLine is a wrapped message whose text changes while the screen is up.
//
// Word wrapping and vertical boxes disagree about the order of operations: the
// box asks the label how tall it is before the label has been given a width, so
// it answers "one line" and the rest of the sentence is drawn over whatever
// comes next. Sizing the label to the column it will occupy fixes the first
// layout, and re-laying out the host on every later write keeps a longer
// message from overflowing the space the shorter one needed.
type statusLine struct {
	label *widget.Label
	host  *fyne.Container
}

func newStatusLine(text string, width float32) *statusLine {
	label := paragraph(text)
	label.Resize(fyne.NewSize(width, label.MinSize().Height))
	return &statusLine{label: label}
}

// bind records the container to re-lay out when the message changes. It is
// called after the form is assembled, because the form is what contains the
// label.
func (status *statusLine) bind(host *fyne.Container) {
	status.host = host
}

func (status *statusLine) SetText(text string) {
	status.label.SetText(text)
	if status.host != nil {
		status.host.Refresh()
	}
}

func inlineErrorLabel(text string) *widget.Label {
	label := widget.NewLabel(text)
	label.Importance = widget.DangerImportance
	label.Wrapping = fyne.TextWrapWord
	return label
}

func isInlineValidationError(err error) bool {
	return errors.Is(err, ErrPasswordConfirmation) ||
		errors.Is(err, ErrPasswordTooShort) ||
		errors.Is(err, ErrPasswordTooGuessable) ||
		errors.Is(err, ErrDuressPasswordTooGuessable) ||
		errors.Is(err, ErrDuressPasswordConfirmation) ||
		errors.Is(err, ErrDuressPasswordTooShort) ||
		errors.Is(err, appservice.ErrDuressAlreadyConfigured) ||
		errors.Is(err, appservice.ErrDuressPasswordConflict) ||
		errors.Is(err, appservice.ErrDuressUnavailable) ||
		errors.Is(err, appservice.ErrInvalidDuressSeed) ||
		errors.Is(err, generator.ErrInvalidLength) ||
		errors.Is(err, generator.ErrNoCharacterClass) ||
		errors.Is(err, generator.ErrInsufficientSpace) ||
		errors.Is(err, appservice.ErrInvalidCredential)
}

func valueOrDash(value string) string {
	if strings.TrimSpace(value) == "" {
		return "—"
	}
	return value
}

func maskPassword(password string) string {
	count := len([]rune(password))
	if count == 0 {
		return "—"
	}
	if count > 28 {
		count = 28
	}
	return strings.Repeat("•", count)
}

func parseTags(value string) []string {
	parts := strings.Split(value, ",")
	seen := make(map[string]struct{}, len(parts))
	tags := make([]string, 0, len(parts))
	for _, part := range parts {
		tag := strings.TrimSpace(part)
		key := strings.ToLower(tag)
		if tag == "" {
			continue
		}
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		tags = append(tags, tag)
	}
	return tags
}

func optionForSeconds(
	options map[string]int,
	seconds int,
	fallback string,
) string {
	for option, value := range options {
		if value == seconds {
			return option
		}
	}
	return fallback
}
