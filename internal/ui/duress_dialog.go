package ui

import (
	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

func (application *Application) duressCard() fyne.CanvasObject {
	palette := application.palette
	setup := widget.NewButtonWithIcon(
		"Set up duress password",
		theme.WarningIcon(),
		func() {
			application.touch()
			application.showDuressSetup()
		},
	)

	return cardSurface(palette, radiusCard, container.New(
		layout.NewCustomPaddedVBoxLayout(9),
		boldText(palette, "Duress access"),
		paragraph(
			"Use a second password if someone forces you to unlock the app. "+
				"It opens a separate, believable vault instead of your real "+
				"credentials.",
		),
		paragraph(
			"The app creates realistic entries automatically. To review or "+
				"edit them, lock the app and unlock with the duress password; "+
				"every edit is saved only in that decoy vault.",
		),
		setup,
	))
}

func (application *Application) showDuressSetup() {
	password := widget.NewPasswordEntry()
	password.SetPlaceHolder("At least 12 characters")
	confirm := widget.NewPasswordEntry()
	confirm.SetPlaceHolder("Repeat duress password")
	status := inlineErrorLabel("")
	strength := newStrengthHint(dialogStrengthHintWidth)
	strength.watch(password)
	create := widget.NewButtonWithIcon(
		"Create decoy vault",
		theme.ConfirmIcon(),
		nil,
	)
	create.Importance = widget.HighImportance

	var setupDialog dialog.Dialog
	create.OnTapped = func() {
		if create.Disabled() {
			return
		}
		secret := password.Text
		confirmation := confirm.Text
		create.Disable()
		status.SetText("Generating and encrypting believable data…")
		started := application.startJob(
			func() error {
				err := application.controller.ConfigureDuressPassword(
					secret,
					confirmation,
				)
				secret = ""
				confirmation = ""
				return err
			},
			func(err error) {
				create.Enable()
				application.touch()
				presented := PresentError(err)
				if err != nil && !presented.Warning {
					status.SetText(presented.Message)
					if !isInlineValidationError(err) {
						application.showError(err)
					}
					return
				}
				password.SetText("")
				confirm.SetText("")
				setupDialog.Hide()
				application.showOperationResult(
					err,
					"Duress password created",
				)
			},
			nil,
		)
		if !started {
			secret = ""
			confirmation = ""
			create.Enable()
			status.SetText(
				"Return the app to the foreground to continue.",
			)
		}
	}
	password.OnSubmitted = func(string) {
		application.window.Canvas().Focus(confirm)
	}
	confirm.OnSubmitted = func(string) {
		create.OnTapped()
	}

	content := container.New(
		layout.NewCustomPaddedVBoxLayout(10),
		paragraph(
			"Choose a password you can enter under pressure. It must be "+
				"different from your primary master password.",
		),
		password,
		strength.label,
		confirm,
		status,
		create,
	)
	strength.bind(content)
	setupDialog = dialog.NewCustom(
		"",
		"Cancel",
		application.modalBody("Create duress access", content),
		application.window,
	)
	application.showOwnedOverlay(
		setupDialog,
		fyne.NewSize(520, 390),
		[]*widget.Entry{password, confirm},
		nil,
		nil,
	)
	application.window.Canvas().Focus(password)
}
