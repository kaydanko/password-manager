package ui

import (
	"image/color"
	"runtime"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"passwordmanager/internal/platform/biometrics"
)

// Preferences, the first of the redesign's two settings destinations.
//
// The design splits settings in two: "Preferences" and "Security & Backup".
// Everything that protects the vault — inactivity locking, Touch ID, screen
// capture, the backup, erasing — now lives on the security screen, where the
// health numbers give it context. What is left here is what the design's
// Preferences entry implies: how the app looks, what it promises, and the one
// credential the vault itself is built on.

// The inactivity option tables.
//
// They are package-level because the redesign presents these durations on the
// security screen while the dialog still needs the same vocabulary for its
// helpers; two copies of a duration table is how two screens end up
// disagreeing about what "5 minutes" means.
var (
	autoLockOptions = []string{
		"Disabled",
		"1 minute",
		"5 minutes",
		"15 minutes",
		"30 minutes",
		"60 minutes",
	}
	autoLockValues = map[string]int{
		"Disabled":   0,
		"1 minute":   60,
		"5 minutes":  5 * 60,
		"15 minutes": 15 * 60,
		"30 minutes": 30 * 60,
		"60 minutes": 60 * 60,
	}

	focusLockOptions = []string{
		"Never",
		"Immediately",
		"After 30 seconds",
		"After 1 minute",
		"After 5 minutes",
	}
	focusLockValues = map[string]int{
		"Never":            focusLockNever,
		"Immediately":      0,
		"After 30 seconds": 30,
		"After 1 minute":   60,
		"After 5 minutes":  300,
	}

	clipboardOptions = []string{
		"15 seconds",
		"30 seconds",
		"60 seconds",
		"2 minutes",
	}
	clipboardValues = map[string]int{
		"15 seconds": 15,
		"30 seconds": 30,
		"60 seconds": 60,
		"2 minutes":  120,
	}
)

// autoLockTimeout reads the live timeout, falling back to the stored
// preference when no auto-lock service is attached.
func (application *Application) autoLockTimeout() time.Duration {
	if application.autoLock != nil {
		return application.autoLock.Timeout()
	}
	return PreferredAutoLock(application.preferences)
}

// applyAutoLock persists a new inactivity timeout and retunes the running
// service.
func (application *Application) applyAutoLock(seconds int) {
	application.preferences.SetInt(preferenceAutoLockSeconds, seconds)
	if application.autoLock != nil {
		application.autoLock.SetTimeout(
			time.Duration(seconds) * time.Second,
		)
	}
	application.touch()
	application.setStatus("Auto-lock preference updated")
}

func (application *Application) showSettings() {
	newMaster := widget.NewPasswordEntry()
	newMaster.SetPlaceHolder("At least 12 characters")
	confirm := widget.NewPasswordEntry()
	confirm.SetPlaceHolder("Repeat new master password")
	passwordStatus := inlineErrorLabel("")
	strength := newStrengthHint(dialogStrengthHintWidth)
	strength.watch(newMaster)
	change := widget.NewButtonWithIcon(
		"Change master password",
		theme.ConfirmIcon(),
		nil,
	)
	change.OnTapped = func() {
		if change.Disabled() {
			return
		}
		password := newMaster.Text
		confirmation := confirm.Text
		change.Disable()
		passwordStatus.SetText("Re-encrypting the vault…")
		started := application.startJob(
			func() error {
				err := application.controller.ChangeMasterPassword(
					password,
					confirmation,
				)
				password = ""
				confirmation = ""
				return err
			},
			func(err error) {
				change.Enable()
				application.touch()
				if err != nil && !PresentError(err).Warning {
					passwordStatus.SetText(
						PresentError(err).Message,
					)
					if !isInlineValidationError(err) {
						application.showError(err)
					}
					return
				}
				newMaster.SetText("")
				confirm.SetText("")
				strength.reset()
				passwordStatus.SetText("Master password changed.")
				application.showOperationResult(
					err,
					"Master password changed",
				)
			},
			nil,
		)
		if !started {
			password = ""
			confirmation = ""
			change.Enable()
			passwordStatus.SetText(
				"Return the app to the foreground to continue.",
			)
		}
	}

	wheel := &wheelRelay{}
	biometrics := currentBiometricCopy()
	content := container.NewVBox(
		application.appearanceSection(),
		widget.NewLabelWithStyle(
			"Change master password",
			fyne.TextAlignLeading,
			fyne.TextStyle{Bold: true},
		),
		paragraph(
			"The unlocked vault is re-encrypted with a newly derived key before the app adopts it.",
		),
		wheel.shield(newMaster),
		strength.label,
		wheel.shield(confirm),
		passwordStatus,
		change,
		widget.NewSeparator(),
		application.privacySection(),
		paragraph(
			"Locking, "+biometrics.name+
				", screen capture, and the encrypted backup are "+
				"on the Security & Backup screen, beside the vault health "+
				"numbers they affect.",
		),
		preferencesBrandFooter(
			application.palette,
			applicationVersion(application.app),
		),
	)
	strength.bind(content)
	scroll := container.NewVScroll(content)
	// Desktop sheets keep a comfortable reading column. On mobile the dialog
	// already expands to the canvas through modalSize; imposing the desktop
	// 420px floor would make a 360px portrait viewport clip the form and its
	// Done action. A Scroll without that floor accepts the available width and
	// keeps every section reachable vertically in both orientations.
	if !application.deviceMode.Mobile {
		scroll.SetMinSize(fyne.NewSize(420, 300))
	}
	wheel.bind(scroll)
	settingsDialog := dialog.NewCustom(
		"",
		"Done",
		application.modalBody("Preferences", scroll),
		application.window,
	)
	application.showOwnedOverlay(
		settingsDialog,
		fyne.NewSize(680, 600),
		[]*widget.Entry{newMaster, confirm},
		nil,
		nil,
	)
}

// preferencesBrandFooter closes Preferences with a full-width brand surface
// and the version of the binary currently running.
func preferencesBrandFooter(
	palette Palette,
	version string,
) fyne.CanvasObject {
	backdrop := newGradientFill(
		palette.surfacePanel(),
		palette.Base,
		radiusCard,
	)
	sizer := canvas.NewRectangle(color.Transparent)
	sizer.SetMinSize(fyne.NewSize(1, 210))
	brand := container.New(
		layout.NewStackLayout(),
		sizer,
		backdrop,
		container.NewCenter(brandMark(148)),
	)
	versionLabel := widget.NewLabelWithStyle(
		"Version "+version,
		fyne.TextAlignCenter,
		fyne.TextStyle{Monospace: true},
	)

	return container.New(
		layout.NewCustomPaddedVBoxLayout(14),
		brand,
		versionLabel,
	)
}

func applicationVersion(app fyne.App) string {
	version := strings.TrimSpace(app.Metadata().Version)
	if version != "" {
		return version
	}
	return "0.0.0-dev"
}

// biometricStrengthText explains the active protection tier in plain language.
//
// "Touch ID is on" means something quite different depending on whether the OS
// or this process enforces the check, and a password manager should not blur
// that.
func biometricStrengthText(tier biometrics.Tier) string {
	return biometricStrengthTextFor(tier, runtime.GOOS)
}

func biometricStrengthTextFor(tier biometrics.Tier, goos string) string {
	if goos == "windows" {
		switch tier {
		case biometrics.TierApplicationEnforced:
			return "Protection: application-enforced. The vault key is " +
				"encrypted by Windows DPAPI for your Windows account. " +
				"This app requests Windows Hello before decrypting it. " +
				"Windows Hello may use your fingerprint, face, or PIN. " +
				"The check happens in the app, so this is weaker than " +
				"protection cryptographically bound to Windows Hello."
		default:
			return "The vault key is encrypted for your Windows account and " +
				"released by this app only after Windows Hello confirms you."
		}
	}

	switch tier {
	case biometrics.TierSecureEnclave:
		return "Protection: hardware-enforced. The keychain itself refuses " +
			"to release the key without your fingerprint, so not even this " +
			"application can read it unprompted."
	case biometrics.TierApplicationEnforced:
		return "Protection: application-enforced. The key is kept in your " +
			"login keychain and this app requires a Touch ID check before " +
			"reading it. This is weaker than hardware enforcement, because " +
			"the check happens in the app rather than in the keychain. " +
			"Signing the app with an Apple Developer ID upgrades it " +
			"automatically."
	default:
		return "Your vault key is stored in the macOS keychain and released " +
			"only after a Touch ID check."
	}
}

// appearanceSection lets the user pick a colour scheme.
//
// The choice is persisted immediately and applied live, because a theme picker
// that requires a restart is one users assume is broken.
func (application *Application) appearanceSection() fyne.CanvasObject {
	heading := widget.NewLabelWithStyle(
		"Appearance",
		fyne.TextAlignLeading,
		fyne.TextStyle{Bold: true},
	)

	names := make([]string, 0, len(Palettes()))
	for _, palette := range Palettes() {
		names = append(names, palette.Name)
	}
	selector := widget.NewSelect(names, nil)
	selector.SetSelected(application.palette.Name)
	selector.OnChanged = func(name string) {
		application.touch()
		application.ApplyPalette(PaletteByName(name))
	}

	note := paragraph(
		"Vaultic is the scheme the interface was designed in; the others " +
			"re-derive every surface from their own base and accent. Panels " +
			"are translucent over a tinted backdrop. macOS-style background " +
			"blur is not offered because the UI toolkit exposes no window " +
			"vibrancy API, and a painted-on imitation would only look wrong " +
			"over a moving desktop.",
	)

	return container.NewVBox(
		heading,
		selector,
		note,
		widget.NewSeparator(),
	)
}

// privacySection states the offline guarantee in one place the user can go
// back to and read, rather than relying on them having noticed the header.
func (application *Application) privacySection() fyne.CanvasObject {
	heading := widget.NewLabelWithStyle(
		"Privacy",
		fyne.TextAlignLeading,
		fyne.TextStyle{Bold: true},
	)

	statement := widget.NewLabel(
		"This vault is local to this device.\n\n" +
			"• No account, no registration, no cloud sync.\n" +
			"• The application makes no network connections at all: no " +
			"telemetry, no analytics, no update checks.\n" +
			"• Your credentials are encrypted on disk and only decrypted in " +
			"memory while the vault is unlocked.\n" +
			"• Nobody but you can recover the vault. There is no reset link " +
			"and no support account, because there is no server holding a " +
			"copy.\n\n" +
			"The trade is that backups are your responsibility. If you lose " +
			"the vault file and your master password, the data is gone.",
	)
	statement.Wrapping = fyne.TextWrapWord

	return container.NewVBox(
		heading,
		statement,
		widget.NewSeparator(),
	)
}

// focusLockCurrentSeconds converts the stored grace period into the integer
// the option map is keyed by, preserving the negative "never" sentinel.
func focusLockCurrentSeconds(application *Application) int {
	delay := application.FocusLockDelay()
	if delay < 0 {
		return focusLockNever
	}
	return int(delay / time.Second)
}
