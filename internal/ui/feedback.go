package ui

import (
	"errors"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	appservice "passwordmanager/internal/application"
	"passwordmanager/internal/generator"
)

func (application *Application) manualLock() {
	application.invalidateJobs()
	application.dismissAllOverlays()
	application.clearScreenSecrets()
	err := application.controller.Lock()
	if errors.Is(err, appservice.ErrUnsavedChanges) {
		confirmation := dialog.NewConfirm(
			"Discard unsaved changes?",
			"An unsaved in-memory change exists outside the immediate-save UI flow. Locking now will discard it. Continue?",
			func(confirmed bool) {
				if !confirmed {
					return
				}
				application.controller.ForceLock()
				application.finishLock(
					"Vault locked; unsaved changes were discarded.",
				)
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
		return
	}
	if err != nil {
		application.showError(err)
		return
	}
	application.finishLock("Vault locked.")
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
		notice := dialog.NewInformation(
			"Saved with a warning",
			presented.Message,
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
	failure := dialog.NewError(presented, application.window)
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
		notice := dialog.NewInformation(
			"Security notice",
			presented.Message,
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
	failure := dialog.NewError(presented, application.window)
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

func fieldLabel(text string) *widget.Label {
	label := widget.NewLabelWithStyle(
		text,
		fyne.TextAlignLeading,
		fyne.TextStyle{Bold: true, Monospace: true},
	)
	label.SizeName = theme.SizeNameCaptionText
	label.Importance = widget.MediumImportance
	return label
}

func mutedLabel(text string) *widget.Label {
	label := widget.NewLabel(text)
	label.Importance = widget.MediumImportance
	return label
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
		errors.Is(err, generator.ErrInvalidLength) ||
		errors.Is(err, generator.ErrNoCharacterClass) ||
		errors.Is(err, generator.ErrInsufficientSpace) ||
		errors.Is(err, appservice.ErrInvalidCredential)
}

func selectableValue(value string) *widget.Label {
	label := widget.NewLabel(valueOrDash(value))
	label.Selectable = true
	label.Wrapping = fyne.TextWrapWord
	return label
}

func detailSection(
	label string,
	content fyne.CanvasObject,
) fyne.CanvasObject {
	return container.NewVBox(
		fieldLabel(label),
		content,
		widget.NewSeparator(),
	)
}

func themeIcon(resource fyne.Resource) fyne.CanvasObject {
	icon := widget.NewIcon(resource)
	return container.NewCenter(icon)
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
