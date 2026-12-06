package ui

import (
	"errors"
	"image/color"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"passwordmanager/internal/platform/biometrics"
)

// Frame 01 of the redesign: the locked vault.
//
// The design centres a brand mark, a greeting, one field, the primary action,
// and a biometric alternative below an "or" rule. The wording differs in one
// place on purpose: the mockup's "Use Recovery Key" is replaced by "Forgot your
// master password?", because there is no recovery key. The vault key is derived
// from the master password and nothing else, so offering a recovery affordance
// would promise something the cryptography cannot deliver.

// Column widths from the design. The unlock column is the mockup's 340px; the
// setup column is wider because it carries two fields and the paragraph
// explaining that nobody can undo what it does.
const (
	authColumnWidth       = 340
	setupColumnWidth      = 460
	mobileAuthColumnWidth = 280
)

// actionButton is the shared surface of the two button kinds an auth screen
// can use: the gradient call to action, and the plain danger button an
// erase-and-start-over flow needs instead.
type actionButton interface {
	fyne.CanvasObject
	Enable()
	Disable()
	Disabled() bool
	SetText(string)
}

// vaultSetupMode distinguishes first-run vault creation from the destructive
// restart a locked-out user reaches from the unlock screen.
type vaultSetupMode int

const (
	vaultSetupCreate vaultSetupMode = iota
	vaultSetupReset
)

func (application *Application) showCreateVault() {
	application.showVaultSetup(vaultSetupCreate)
}

// showResetVault presents vault creation as what it actually is once a vault
// exists: an erasure. Nothing on disk is touched until the new master password
// is submitted, so leaving this screen costs the user nothing.
func (application *Application) showResetVault() {
	application.showVaultSetup(vaultSetupReset)
}

func (application *Application) showVaultSetup(mode vaultSetupMode) {
	reset := mode == vaultSetupReset
	application.clearScreenSecrets()
	palette := application.palette
	columnWidth := application.authContentWidth(setupColumnWidth)

	master := widget.NewPasswordEntry()
	master.SetPlaceHolder("At least 12 characters")
	confirm := widget.NewPasswordEntry()
	confirm.SetPlaceHolder("Repeat the master password")
	application.ownScreenSecrets(
		[]*widget.Entry{master, confirm},
		nil,
	)
	status := newStatusLine(
		"The master password never leaves this device. There is no recovery service.",
		columnWidth,
	)
	strength := newStrengthHint(columnWidth)
	strength.watch(master)

	var create actionButton
	if reset {
		eraseLabel := "Erase vault and create a new one"
		if application.deviceMode.Mobile {
			eraseLabel = "Erase and create new vault"
		}
		erase := widget.NewButtonWithIcon(
			eraseLabel,
			theme.DeleteIcon(),
			nil,
		)
		erase.Importance = widget.DangerImportance
		create = erase
	} else {
		create = newGradientButton(
			palette, "Create encrypted vault", theme.ConfirmIcon(), nil,
		).tall(heightPrimaryCTA, 14)
	}

	submit := func() {
		if create.Disabled() {
			return
		}
		password := master.Text
		confirmation := confirm.Text
		create.Disable()
		if reset {
			status.SetText(
				"Erasing the old vault and encrypting the new one…",
			)
		} else {
			status.SetText("Creating and encrypting your vault…")
		}
		started := application.startJob(
			func() error {
				var err error
				if reset {
					err = application.controller.ResetVault(
						password,
						confirmation,
					)
				} else {
					err = application.controller.CreateVault(
						password,
						confirmation,
					)
				}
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
				created := "Encrypted vault created"
				if reset {
					created = "Previous vault erased; new encrypted vault created"
				}
				application.showOperationResult(err, created)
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
	switch button := create.(type) {
	case *gradientButton:
		button.onTapped = submit
	case *widget.Button:
		button.OnTapped = submit
	}
	confirm.OnSubmitted = func(string) { submit() }

	formItems := make([]fyne.CanvasObject, 0, 8)
	if reset {
		formItems = append(formItems, inlineErrorLabel(
			"Erasing is permanent. The credentials in the current vault "+
				"cannot be exported or recovered afterwards, because reading "+
				"them needs the master password you no longer have.",
		))
	}
	formItems = append(
		formItems,
		captionText(palette, "Master password"),
		master,
		strength.label,
		captionText(palette, "Confirm password"),
		confirm,
		status.label,
		create,
	)
	if reset {
		backLabel := "Back to unlock — keep the existing vault"
		if application.deviceMode.Mobile {
			backLabel = "Back — keep existing vault"
		}
		back := widget.NewButton(
			backLabel,
			func() {
				application.showUnlock(
					"Nothing was erased. Your vault is still here.",
				)
			},
		)
		back.Importance = widget.LowImportance
		formItems = append(formItems, back)
	}

	form := container.New(
		layout.NewCustomPaddedVBoxLayout(8),
		formItems...,
	)
	status.bind(form)
	strength.bind(form)

	title := "Create your vault"
	subtitle := "One encrypted file on this device. No account, no cloud, no " +
		"network. Choose a master password you can remember: nobody " +
		"can reset it for you."
	if reset {
		title = "Start a new vault"
		subtitle = "The existing vault is untouched until you submit this " +
			"form. Creating a new one replaces it, together with every " +
			"credential it holds."
	}
	application.setWindowContent(
		application.authScreen(
			title,
			subtitle,
			columnWidth,
			form,
		),
	)
	application.window.Canvas().Focus(master)
}

func (application *Application) showUnlock(message string) {
	application.clearScreenSecrets()
	application.unlocked = false
	// Android destroys the key behind biometric unlock when fingerprints or
	// faces change. Finding that out needs no prompt, so the screen says so
	// up front instead of offering a button that can only fail.
	if application.controller.CheckBiometricInvalidation() {
		message = application.biometricUnlockPhrases().invalidated
	}
	palette := application.palette
	columnWidth := application.authContentWidth(authColumnWidth)

	master := widget.NewPasswordEntry()
	master.SetPlaceHolder("Master password")
	application.ownScreenSecrets([]*widget.Entry{master}, nil)
	status := newStatusLine(message, columnWidth)
	status.label.Alignment = fyne.TextAlignCenter

	unlock := newGradientButton(
		palette, "Unlock Vault", nil, nil,
	).tall(heightPrimaryCTA, 14)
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
				application.offerBiometricReenrollment()
			},
			nil,
		)
		if !started {
			password = ""
			unlock.Enable()
			status.SetText(
				"Return the app to the foreground to unlock.",
			)
		}
	}
	unlock.onTapped = submit
	master.OnSubmitted = func(string) { submit() }

	formItems := []fyne.CanvasObject{master}
	if application.deviceMode.Mobile {
		paste := widget.NewButtonWithIcon(
			"Paste password",
			theme.ContentPasteIcon(),
			func() {
				// Fyne's mobile long-press menu is not consistently reachable
				// inside the scrollable authentication screen. Reuse Entry's
				// native paste path, but read the system clipboard only after
				// the user explicitly asks for it.
				master.TypedShortcut(&fyne.ShortcutPaste{
					Clipboard: application.app.Clipboard(),
				})
				application.window.Canvas().Focus(master)
			},
		)
		paste.Importance = widget.LowImportance
		formItems = append(formItems, application.mobileButtonTarget(paste))
	}
	formItems = append(formItems, unlock, status.label)
	form := container.New(
		layout.NewCustomPaddedVBoxLayout(10),
		formItems...,
	)
	status.bind(form)

	// Biometric unlock is offered only when a key is actually enrolled.
	// The master password stays the primary path and is always available.
	var attempt func()
	if application.controller.BiometricsEnrolled() {
		var section fyne.CanvasObject
		section, attempt = application.biometricUnlock(master, unlock, status)
		form.Add(section)
	}
	// Published for the launch-time prompt, which runs after the window is on
	// screen and therefore cannot reach into this function's locals. Publishing
	// nil when there is nothing enrolled is deliberate: it retires the previous
	// screen's closure rather than leaving a stale one to be fired.
	application.stateMu.Lock()
	application.biometricAttempt = attempt
	application.stateMu.Unlock()

	application.stateMu.Lock()
	firstRun := application.firstRun
	application.stateMu.Unlock()
	if firstRun {
		create := widget.NewButton(
			"Create a new vault instead",
			application.showCreateVault,
		)
		create.Importance = widget.LowImportance
		form.Add(create)
	} else {
		// Without this, a forgotten master password is a dead end: the unlock
		// screen is the only screen, and no password will ever open the vault
		// again. The way out cannot be recovery — the ciphertext is not
		// readable without the password — so it is starting over, stated
		// plainly and confirmed before anything is erased.
		forgotten := widget.NewButton(
			"Forgot your master password?",
			application.confirmVaultReset,
		)
		forgotten.Importance = widget.LowImportance
		form.Add(forgotten)
	}

	// The way out that does not involve waiting.
	//
	// The vault behind this screen is already locked, but the process is not
	// gone: a password copied a moment ago may still be sitting in the
	// clipboard with time left on its countdown, and the window is still open
	// in front of whoever is standing at the machine. Quitting does now what
	// those timers would eventually do. Nothing is at risk in doing it from
	// here — a locked vault has nothing unsaved — so it asks no question first,
	// which is the entire point of the control.
	quit := widget.NewButtonWithIcon(
		"Quit now",
		theme.LogoutIcon(),
		application.closeWindow,
	)
	quit.Importance = widget.LowImportance
	form.Add(container.New(
		layout.NewCustomPaddedLayout(6, 0, 0, 0),
		quit,
	))

	application.setWindowContent(
		application.authScreen(
			"Welcome back",
			"Offline vault · stored only on this device",
			columnWidth,
			form,
		),
	)
	application.window.Canvas().Focus(master)
}

// biometricUnlock builds the design's "or" rule and round biometric target,
// and its caption.
//
// It returns the check itself alongside the controls, because the same check is
// run without a tap when the app launches; see promptForBiometricsOnLaunch.
func (application *Application) biometricUnlock(
	master *widget.Entry,
	unlock *gradientButton,
	status *statusLine,
) (section fyne.CanvasObject, attempt func()) {
	palette := application.palette
	phrases := application.biometricUnlockPhrases()

	var biometric *widget.Button
	attempt = func() {
		if biometric.Disabled() {
			return
		}
		biometric.Disable()
		unlock.Disable()
		status.SetText(phrases.waiting)
		started := application.startJob(
			func() error {
				return application.controller.UnlockWithBiometrics()
			},
			func(err error) {
				biometric.Enable()
				unlock.Enable()
				if err != nil {
					if errors.Is(err, ErrBiometricKeyStale) {
						// The enrolled key was removed; rebuild the
						// screen so the button disappears.
						application.showUnlock(phrases.stale)
						return
					}
					if errors.Is(err, biometrics.ErrKeyInvalidated) {
						// Android invalidated the key and the adapter
						// removed it. Same rebuild; the next master-password
						// unlock offers to turn biometrics back on.
						application.showUnlock(phrases.invalidated)
						return
					}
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
		)
		if !started {
			biometric.Enable()
			unlock.Enable()
			status.SetText(
				"Return the app to the foreground to unlock.",
			)
		}
	}
	biometric = widget.NewButtonWithIcon(
		"",
		theme.NewColoredResource(
			theme.ConfirmIcon(), theme.ColorNamePrimary,
		),
		attempt,
	)
	biometric.Importance = widget.LowImportance

	circle := canvas.NewCircle(palette.surfaceCard())
	circle.StrokeColor = hairline()
	circle.StrokeWidth = 1
	sizer := canvas.NewRectangle(color.Transparent)
	sizer.SetMinSize(fyne.NewSize(56, 56))
	target := container.New(
		layout.NewStackLayout(), sizer, circle, biometric,
	)

	caption := subtleText(palette, phrases.caption)

	return container.New(
		layout.NewCustomPaddedVBoxLayout(8),
		container.New(
			layout.NewCustomPaddedLayout(10, 2, 0, 0),
			orDivider(palette),
		),
		container.NewCenter(target),
		container.NewCenter(caption),
	), attempt
}

// orDivider is the design's rule-or-rule separator.
func orDivider(palette Palette) fyne.CanvasObject {
	label := subtleText(palette, "or")
	return container.NewBorder(
		nil, nil,
		container.NewCenter(dividerRule()),
		container.NewCenter(dividerRule()),
		container.NewCenter(label),
	)
}

func dividerRule() fyne.CanvasObject {
	rule := canvas.NewRectangle(hairline())
	rule.SetMinSize(fyne.NewSize(52, 1))
	return rule
}

// confirmVaultReset states the consequences before the user reaches a screen
// that can erase the vault. It only navigates; nothing is destroyed here.
func (application *Application) confirmVaultReset() {
	confirmation := dialog.NewCustomConfirm(
		"",
		"Continue",
		"Cancel",
		application.modalNotice(
			"There is no password recovery",
			"Your vault is encrypted with a key derived from the master password "+
				"and nothing else. Without that password the credentials cannot "+
				"be decrypted by anyone, including this app. There is no reset "+
				"link, no recovery key, and no support account.\n\n"+
				"You can start over with an empty vault. That permanently erases "+
				"the encrypted file, its backup, and every credential stored in "+
				"them.\n\n"+
				"Continue to the new-vault screen? Nothing is erased until you "+
				"choose a new master password there.",
			540,
		),
		func(confirmed bool) {
			if confirmed {
				application.showResetVault()
			}
		},
		application.window,
	)
	application.showOwnedOverlay(
		confirmation,
		fyne.NewSize(600, 380),
		nil,
		nil,
		nil,
	)
}

// authScreen is the shared frame: brand mark, greeting, and a fixed-width
// column of form, centred on the backdrop with the product's guarantees along
// the bottom.
func (application *Application) authScreen(
	title, subtitle string,
	width float32,
	form fyne.CanvasObject,
) fyne.CanvasObject {
	if application.deviceMode.Mobile {
		return application.mobileAuthScreen(title, subtitle, width, form)
	}

	palette := application.palette

	heading := titleText(palette, title)
	heading.Alignment = fyne.TextAlignCenter

	lead := paragraph(subtitle)
	lead.Alignment = fyne.TextAlignCenter
	// Sized to the column before its first layout, for the same reason
	// statusLine is: an unsized wrapped label claims to be one line tall.
	lead.Resize(fyne.NewSize(width, lead.MinSize().Height))

	sizer := canvas.NewRectangle(color.Transparent)
	sizer.SetMinSize(fyne.NewSize(width, 1))

	column := container.New(
		layout.NewCustomPaddedVBoxLayout(10),
		container.NewCenter(brandMark(84)),
		container.New(
			layout.NewCustomPaddedLayout(14, 0, 0, 0),
			container.NewCenter(heading),
		),
		lead,
		container.New(
			layout.NewCustomPaddedLayout(16, 0, 0, 0),
			form,
		),
	)

	// The guarantees wrap. Written as one line they are 671px of unbreakable
	// text, and Fyne turns a content minimum into the window's own size limit —
	// so a strip of reassurance at the bottom of the screen was deciding the
	// narrowest the application could ever be.
	footer := paragraph(
		"Stored only on this device · Encrypted on disk · " +
			"Clipboard clears automatically · Locks on background",
	)
	footer.Alignment = fyne.TextAlignCenter
	footer.Resize(fyne.NewSize(width, footer.MinSize().Height))

	return container.NewBorder(
		nil,
		container.New(
			layout.NewCustomPaddedLayout(0, 18, 0, 0),
			footer,
		),
		nil,
		nil,
		container.NewCenter(container.NewStack(sizer, column)),
	)
}

// authContentWidth preserves the established desktop columns while keeping
// every authentication flow inside a phone's usable width. The same width is
// passed to wrapped status text and the shared frame so neither can silently
// widen a mobile screen beyond the column it appears to occupy.
func (application *Application) authContentWidth(desktopWidth float32) float32 {
	if application.deviceMode.Mobile {
		return mobileAuthColumnWidth
	}
	return desktopWidth
}

// mobileAuthScreen keeps the whole authentication journey in one vertical
// scroll surface. That matters both in landscape and when the software
// keyboard reduces the usable height: the focused field and its submit action
// remain reachable instead of being clipped below a centred fixed frame.
func (application *Application) mobileAuthScreen(
	title, subtitle string,
	width float32,
	form fyne.CanvasObject,
) fyne.CanvasObject {
	palette := application.palette

	heading := titleText(palette, title)
	heading.Alignment = fyne.TextAlignCenter

	lead := paragraph(subtitle)
	lead.Alignment = fyne.TextAlignCenter
	lead.Resize(fyne.NewSize(width, lead.MinSize().Height))

	footer := paragraph(
		"Stored only on this device · Encrypted on disk · " +
			"Clipboard clears automatically · Locks on background",
	)
	footer.Alignment = fyne.TextAlignCenter
	footer.Resize(fyne.NewSize(width, footer.MinSize().Height))

	sizer := canvas.NewRectangle(color.Transparent)
	sizer.SetMinSize(fyne.NewSize(width, 1))
	column := container.New(
		layout.NewCustomPaddedVBoxLayout(8),
		container.NewCenter(brandMark(64)),
		container.New(
			layout.NewCustomPaddedLayout(8, 0, 0, 0),
			container.NewCenter(heading),
		),
		lead,
		container.New(
			layout.NewCustomPaddedLayout(10, 0, 0, 0),
			form,
		),
		container.New(
			layout.NewCustomPaddedLayout(12, 0, 0, 0),
			footer,
		),
	)

	scroll := container.NewVScroll(
		container.NewCenter(container.NewStack(sizer, column)),
	)
	return container.New(
		layout.NewCustomPaddedLayout(8, 8, 8, 8),
		scroll,
	)
}
