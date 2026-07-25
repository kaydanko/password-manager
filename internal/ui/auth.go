package ui

import (
	"image/color"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

func (application *Application) showCreateVault() {
	application.clearScreenSecrets()
	master := widget.NewPasswordEntry()
	master.SetPlaceHolder("At least 12 characters")
	confirm := widget.NewPasswordEntry()
	confirm.SetPlaceHolder("Repeat the master password")
	application.ownScreenSecrets(
		[]*widget.Entry{master, confirm},
		nil,
	)
	status := mutedLabel(
		"The master password never leaves this device. There is no recovery service.",
	)
	status.Wrapping = fyne.TextWrapWord
	create := widget.NewButtonWithIcon(
		"Create encrypted vault",
		theme.ConfirmIcon(),
		nil,
	)
	create.Importance = widget.HighImportance
	submit := func() {
		if create.Disabled() {
			return
		}
		password := master.Text
		confirmation := confirm.Text
		create.Disable()
		status.SetText("Creating and encrypting your vault…")
		started := application.startJob(
			func() error {
				err := application.controller.CreateVault(
					password,
					confirmation,
				)
				password = ""
				confirmation = ""
				return err
			},
			func(err error) {
				create.Enable()
				presented := PresentError(err)
				if err != nil && !presented.Warning {
					status.SetText(presented.Message)
					if !isInlineValidationError(err) {
						application.showError(err)
					}
					application.window.Canvas().Focus(master)
					return
				}
				master.SetText("")
				confirm.SetText("")
				application.markVaultCreated()
				application.unlocked = true
				application.touch()
				application.showMain()
				application.showOperationResult(
					err,
					"Encrypted vault created",
				)
			},
			func(err error) {
				presented := PresentError(err)
				if err == nil || presented.Warning {
					application.markVaultCreated()
					application.renderAuthenticationAfterStale(
						"Vault created, then locked for security.",
					)
				}
			},
			true,
		)
		if !started {
			password = ""
			confirmation = ""
			create.Enable()
			status.SetText(
				"Return the app to the foreground to create a vault.",
			)
		}
	}
	create.OnTapped = submit
	confirm.OnSubmitted = func(string) { submit() }

	form := container.NewVBox(
		fieldLabel("MASTER PASSWORD"),
		master,
		fieldLabel("CONFIRM PASSWORD"),
		confirm,
		status,
		create,
	)
	application.setWindowContent(
		application.authScreen(
			"Create your vault",
			"One private file. Authenticated encryption. No account required.",
			form,
		),
	)
	application.window.Canvas().Focus(master)
}

func (application *Application) showUnlock(message string) {
	application.clearScreenSecrets()
	application.unlocked = false
	master := widget.NewPasswordEntry()
	master.SetPlaceHolder("Master password")
	application.ownScreenSecrets([]*widget.Entry{master}, nil)
	status := mutedLabel(message)
	status.Wrapping = fyne.TextWrapWord
	unlock := widget.NewButtonWithIcon(
		"Unlock vault",
		theme.LoginIcon(),
		nil,
	)
	unlock.Importance = widget.HighImportance
	submit := func() {
		if unlock.Disabled() {
			return
		}
		password := master.Text
		unlock.Disable()
		status.SetText("Authenticating and decrypting locally…")
		started := application.startJob(
			func() error {
				err := application.controller.Unlock(password)
				password = ""
				return err
			},
			func(err error) {
				unlock.Enable()
				if err != nil {
					status.SetText(PresentError(err).Message)
					application.window.Canvas().Focus(master)
					return
				}
				master.SetText("")
				application.unlocked = true
				application.touch()
				application.showMain()
			},
			nil,
			true,
		)
		if !started {
			password = ""
			unlock.Enable()
			status.SetText(
				"Return the app to the foreground to unlock.",
			)
		}
	}
	unlock.OnTapped = submit
	master.OnSubmitted = func(string) { submit() }

	form := container.NewVBox(
		fieldLabel("MASTER PASSWORD"),
		master,
		status,
		unlock,
	)
	application.stateMu.Lock()
	firstRun := application.firstRun
	application.stateMu.Unlock()
	if firstRun {
		create := widget.NewButton(
			"Create a new vault instead",
			application.showCreateVault,
		)
		form.Add(create)
	}
	application.setWindowContent(
		application.authScreen(
			"Welcome back",
			"Unlock Ember Vault to work with your credentials.",
			form,
		),
	)
	application.window.Canvas().Focus(master)
}

func (application *Application) authScreen(
	title, subtitle string,
	form fyne.CanvasObject,
) fyne.CanvasObject {
	eyebrow := widget.NewLabelWithStyle(
		"EMBER VAULT  /  LOCAL SECURITY",
		fyne.TextAlignLeading,
		fyne.TextStyle{Bold: true, Monospace: true},
	)
	eyebrow.Importance = widget.MediumImportance
	heading := widget.NewLabelWithStyle(
		title,
		fyne.TextAlignLeading,
		fyne.TextStyle{Bold: true},
	)
	heading.SizeName = theme.SizeNameHeadingText
	copy := widget.NewLabel(subtitle)
	copy.Wrapping = fyne.TextWrapWord

	cardContent := container.NewVBox(
		eyebrow,
		heading,
		copy,
		widget.NewSeparator(),
		form,
	)
	width := canvas.NewRectangle(color.Transparent)
	width.SetMinSize(fyne.NewSize(480, 1))
	card := widget.NewCard(
		"",
		"",
		container.NewStack(width, container.NewPadded(cardContent)),
	)
	footer := mutedLabel(
		"Encrypted on disk · Clipboard clears automatically · Locks on background",
	)
	footer.Alignment = fyne.TextAlignCenter
	return container.NewBorder(
		nil,
		container.NewPadded(footer),
		nil,
		nil,
		container.NewCenter(card),
	)
}
