package ui

import (
	"fmt"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"passwordmanager/internal/domain"
)

// Frame 03 of the redesign: the add/edit sheet.
//
// The design pairs Username with a Category selector on one row. This vault has
// tags rather than a single category, and tags are what the rail groups by, so
// the second column is the tag field: same shape, same position, and it drives
// the same navigation the mockup's categories imply.

func (application *Application) showCredentialForm(
	existing *domain.Credential,
) {
	palette := application.palette

	title := widget.NewEntry()
	username := widget.NewEntry()
	password := widget.NewPasswordEntry()
	url := widget.NewEntry()
	tags := widget.NewEntry()
	tags.SetPlaceHolder("Work, Dev Tools")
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
		"Generate",
		theme.NewColoredResource(
			theme.ViewRefreshIcon(), theme.ColorNamePrimary,
		),
		func() {
			application.touch()
			application.showGenerator(func(generated string) {
				password.SetText(generated)
			})
		},
	)

	formError := inlineErrorLabel("")
	// Single-line fields never scroll themselves, so they hand the wheel back
	// to the form. Notes keeps its own scrolling: it is a text area with more
	// content than it shows, and taking the wheel off it would strand the
	// lines below the fold.
	wheel := &wheelRelay{}
	identityFields := fyne.CanvasObject(container.NewGridWithColumns(
		2,
		container.New(
			layout.NewCustomPaddedVBoxLayout(6),
			captionText(palette, "Username"),
			wheel.shield(username),
		),
		container.New(
			layout.NewCustomPaddedVBoxLayout(6),
			captionText(palette, "Tags (comma-separated)"),
			wheel.shield(tags),
		),
	))
	if application.deviceMode.Mobile {
		// A paired desktop row spends half of a narrow phone viewport on each
		// field. Stack the same controls on mobile so both inputs keep a useful
		// tap and editing width without imposing a desktop-sized dialog.
		identityFields = container.New(
			layout.NewCustomPaddedVBoxLayout(10),
			captionText(palette, "Username"),
			wheel.shield(username),
			captionText(palette, "Tags (comma-separated)"),
			wheel.shield(tags),
		)
	}
	form := container.New(
		layout.NewCustomPaddedVBoxLayout(10),
		captionText(palette, "Title"),
		wheel.shield(title),
		identityFields,
		captionText(palette, "Password"),
		container.NewBorder(
			nil, nil, nil, generate, wheel.shield(password),
		),
		captionText(palette, "Website"),
		wheel.shield(url),
		captionText(palette, "Notes"),
		notes,
		formError,
	)
	content := container.NewVScroll(container.New(
		layout.NewCustomPaddedLayout(4, 4, 2, 2),
		form,
	))
	if !application.deviceMode.Mobile {
		content.SetMinSize(fyne.NewSize(420, 300))
	}
	wheel.bind(content)

	dialogTitle := "Add Login"
	saveLabel := "Save Credential"
	if existing != nil {
		dialogTitle = "Edit Login"
		saveLabel = "Save Changes"
	}
	if application.deviceMode.Mobile {
		// Fyne gives every dialog action the width of the longest one. The full
		// desktop labels therefore make the two-button row wider than a 320dp
		// phone before content padding is counted.
		saveLabel = "Save"
	}
	editor := dialog.NewCustomWithoutButtons(
		"",
		application.modalBody(dialogTitle, content),
		application.window,
	)
	cancel := widget.NewButton("Cancel", editor.Hide)
	save := newGradientButton(palette, saveLabel, nil, nil)
	save.onTapped = func() {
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
		fyne.NewSize(620, 540),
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
	confirmation := dialog.NewCustomConfirm(
		"",
		"Delete",
		"Cancel",
		application.modalNotice(
			"Delete credential?",
			fmt.Sprintf(
				"Delete “%s” from the encrypted vault? This cannot be undone after the next save.",
				credential.Title,
			),
			460,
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
