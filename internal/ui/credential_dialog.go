package ui

import (
	"fmt"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"passwordmanager/internal/domain"
)

func (application *Application) showCredentialForm(
	existing *domain.Credential,
) {
	title := widget.NewEntry()
	username := widget.NewEntry()
	password := widget.NewPasswordEntry()
	url := widget.NewEntry()
	tags := widget.NewEntry()
	notes := widget.NewMultiLineEntry()
	notes.SetMinRowsVisible(4)
	if existing != nil {
		title.SetText(existing.Title)
		username.SetText(existing.Username)
		password.SetText(existing.Password)
		url.SetText(existing.URL)
		tags.SetText(strings.Join(existing.Tags, ", "))
		notes.SetText(existing.Notes)
	}
	for _, entry := range []*widget.Entry{
		title,
		username,
		password,
		url,
		tags,
		notes,
	} {
		entry.OnChanged = func(string) { application.touch() }
	}

	generate := widget.NewButtonWithIcon(
		"Generate password",
		theme.HistoryIcon(),
		func() {
			application.touch()
			application.showGenerator(func(generated string) {
				password.SetText(generated)
			})
		},
	)
	formError := inlineErrorLabel("")
	form := container.NewVBox(
		fieldLabel("TITLE"),
		title,
		fieldLabel("USERNAME"),
		username,
		fieldLabel("PASSWORD"),
		password,
		generate,
		fieldLabel("WEBSITE"),
		url,
		fieldLabel("TAGS (COMMA-SEPARATED)"),
		tags,
		fieldLabel("NOTES"),
		notes,
		formError,
	)
	content := container.NewScroll(form)
	content.SetMinSize(fyne.NewSize(540, 470))
	dialogTitle := "Add credential"
	if existing != nil {
		dialogTitle = "Edit credential"
	}
	editor := dialog.NewCustomWithoutButtons(
		dialogTitle,
		content,
		application.window,
	)
	cancel := widget.NewButton("Cancel", editor.Hide)
	save := widget.NewButtonWithIcon(
		"Save credential",
		theme.DocumentSaveIcon(),
		nil,
	)
	save.Importance = widget.HighImportance
	save.OnTapped = func() {
		application.touch()
		credential := domain.Credential{
			Title:    strings.TrimSpace(title.Text),
			Username: username.Text,
			Password: password.Text,
			URL:      strings.TrimSpace(url.Text),
			Notes:    notes.Text,
			Tags:     parseTags(tags.Text),
		}
		var (
			saved domain.Credential
			err   error
		)
		if existing == nil {
			saved, err = application.controller.AddCredential(
				credential,
			)
		} else {
			credential.ID = existing.ID
			credential.CreatedAt = existing.CreatedAt
			credential.UpdatedAt = existing.UpdatedAt
			saved, err = application.controller.UpdateCredential(
				credential,
			)
		}
		if saved.ID == "" {
			formError.SetText(PresentError(err).Message)
			if !isInlineValidationError(err) {
				application.showError(err)
			}
			return
		}
		password.SetText("")
		notes.SetText("")
		editor.Hide()
		application.selectedID = saved.ID
		application.refreshCredentials()
		application.showOperationResult(
			err,
			"Credential saved",
		)
	}
	editor.SetButtons([]fyne.CanvasObject{cancel, save})
	application.showOwnedOverlay(
		editor,
		fyne.NewSize(620, 600),
		[]*widget.Entry{
			title,
			username,
			password,
			url,
			tags,
			notes,
		},
		nil,
		nil,
	)
	application.window.Canvas().Focus(title)
}

func (application *Application) confirmDelete(
	credential domain.Credential,
) {
	confirmation := dialog.NewConfirm(
		"Delete credential?",
		fmt.Sprintf(
			"Delete “%s” from the encrypted vault? This cannot be undone after the next save.",
			credential.Title,
		),
		func(confirmed bool) {
			if !confirmed {
				return
			}
			application.touch()
			err := application.controller.DeleteCredential(
				credential.ID,
			)
			if err == nil || PresentError(err).Warning {
				application.selectedID = ""
				application.refreshCredentials()
			}
			application.showOperationResult(
				err,
				"Credential deleted",
			)
		},
		application.window,
	)
	application.showOwnedOverlay(
		confirmation,
		fyne.NewSize(520, 260),
		nil,
		nil,
		nil,
	)
}
