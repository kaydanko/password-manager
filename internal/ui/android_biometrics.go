package ui

import (
	"errors"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/widget"

	"passwordmanager/internal/platform/biometrics"
)

// errEnrollmentNotStarted means the enrollment job could not start because
// the app is not in the foreground; the person never saw a prompt.
var errEnrollmentNotStarted = errors.New("biometric enrollment did not start")

// explainedBiometricCard is the biometric card for adapters that can say why
// biometric unlock is unavailable (Android). Unlike the desktop card it always
// offers the switch: turning it on where it cannot work opens a modal that
// explains why and, where Android allows it, opens the phone's settings.
func (application *Application) explainedBiometricCard() fyne.CanvasObject {
	palette := application.palette
	copy := currentAndroidBiometricCopy()

	detail := paragraph("")
	var toggle *toggleSwitch
	describe := func() {
		if application.controller.BiometricsStored() {
			detail.SetText(copy.tierText(application.controller.BiometricsTier()))
			return
		}
		availability := application.controller.BiometricsAvailability()
		if availability == biometrics.AvailabilityReady {
			detail.SetText(copy.offDetail)
			return
		}
		detail.SetText(copy.availabilityReason(availability))
	}
	toggle = newToggleSwitch(
		palette,
		application.controller.BiometricsStored(),
		func(enabled bool) {
			application.touch()
			if !enabled {
				if err := application.controller.DisableBiometrics(); err != nil {
					toggle.SetChecked(application.controller.BiometricsStored())
					detail.SetText(PresentError(err).Message)
					return
				}
				describe()
				return
			}
			availability := application.controller.BiometricsAvailability()
			if availability != biometrics.AvailabilityReady {
				toggle.SetChecked(false)
				describe()
				application.showBiometricUnavailable(availability)
				return
			}
			toggle.Disable()
			detail.SetText(copy.waiting)
			application.enableBiometrics(func(err error) {
				toggle.Enable()
				toggle.SetChecked(application.controller.BiometricsStored())
				if err != nil {
					detail.SetText(PresentError(err).Message)
					return
				}
				describe()
			})
		},
	)
	describe()

	return cardSurface(palette, radiusCard, container.New(
		layout.NewCustomPaddedVBoxLayout(8),
		toggleRow(palette, copy.toggleTitle, copy.toggleDetail, toggle),
		detail,
	))
}

// enableBiometrics seals the unlocked vault's key behind a biometric check.
// Android shows its prompt during enrollment, so the work runs as a job and
// done receives the result on the UI thread. A job that goes stale because the
// vault locked meanwhile never reports back.
func (application *Application) enableBiometrics(done func(error)) {
	started := application.startJob(
		application.controller.EnrollBiometrics,
		func(err error) {
			application.touch()
			done(err)
		},
		nil,
	)
	if !started {
		done(errEnrollmentNotStarted)
	}
}

// showBiometricUnavailable explains why biometric unlock cannot be turned on.
// When adding a fingerprint or face would fix it, the modal offers the
// phone's settings; every variant mentions the phone maker's own app lock,
// which only the person can turn on.
func (application *Application) showBiometricUnavailable(
	availability biometrics.Availability,
) {
	copy := currentAndroidBiometricCopy()
	notice := application.modalNotice(
		copy.unavailableTitle,
		copy.unavailableMessage(availability),
		490,
	)
	// The actions are stacked, each as wide as the sheet, instead of Fyne's
	// dialog button row: that row gives every button the width of the longest
	// label, and "Open phone settings" (longer still in Ukrainian) twice over
	// does not fit a phone.
	var overlay dialog.Dialog
	actions := []fyne.CanvasObject{notice}
	if availability.CanBeFixedInSettings() {
		open := widget.NewButton(copy.openSettings, func() {
			overlay.Hide()
			application.openBiometricSettings()
		})
		open.Importance = widget.HighImportance
		actions = append(actions, open)
	}
	actions = append(actions, widget.NewButton(copy.close, func() {
		overlay.Hide()
	}))
	overlay = dialog.NewCustomWithoutButtons(
		"",
		container.New(layout.NewCustomPaddedVBoxLayout(12), actions...),
		application.window,
	)
	application.showOwnedOverlay(
		overlay,
		fyne.NewSize(560, 420),
		nil,
		nil,
		nil,
	)
}

// openBiometricSettings asks Android for its biometric settings screen off the
// UI thread: starting an activity waits for Android's main thread, which in
// turn can be waiting for this app to finish drawing a frame.
func (application *Application) openBiometricSettings() {
	copy := currentAndroidBiometricCopy()
	go func() {
		err := application.controller.OpenBiometricSettings()
		if err == nil {
			return
		}
		application.dispatch(func() {
			if !application.isForegroundAndRunning() {
				return
			}
			notice := dialog.NewCustom(
				"",
				copy.close,
				application.modalNotice(
					copy.unavailableTitle,
					copy.settingsNotOpened+"\n\n"+copy.appLockHint,
					490,
				),
				application.window,
			)
			application.showOwnedOverlay(
				notice,
				fyne.NewSize(560, 340),
				nil,
				nil,
				nil,
			)
		})
	}()
}

// offerBiometricReenrollment asks, once, whether to turn biometric unlock back
// on after Android turned it off because fingerprints or faces changed. It
// runs right after a successful master-password unlock.
func (application *Application) offerBiometricReenrollment() {
	if !application.controller.BiometricsExplainAvailability() ||
		!application.controller.TakeBiometricReenrollOffer() {
		return
	}
	copy := currentAndroidBiometricCopy()
	confirmation := dialog.NewCustomConfirm(
		"",
		copy.reenrollAccept,
		copy.reenrollDecline,
		application.modalNotice(copy.reenrollTitle, copy.reenrollMessage, 490),
		func(accept bool) {
			if !accept {
				return
			}
			application.enableBiometrics(func(err error) {
				if err != nil {
					application.setStatus(PresentError(err).Message)
					return
				}
				application.setStatus(copy.enabled)
			})
		},
		application.window,
	)
	application.showOwnedOverlay(
		confirmation,
		fyne.NewSize(560, 320),
		nil,
		nil,
		nil,
	)
}

// unlockPhrases is the wording around the unlock screen's biometric button.
type unlockPhrases struct {
	caption     string
	waiting     string
	stale       string
	invalidated string
}

func (application *Application) biometricUnlockPhrases() unlockPhrases {
	if application.controller.BiometricsExplainAvailability() {
		copy := currentAndroidBiometricCopy()
		return unlockPhrases{
			caption:     copy.unlockCaption,
			waiting:     copy.waiting,
			stale:       copy.stale,
			invalidated: copy.invalidated,
		}
	}
	name := currentBiometricCopy().name
	invalidated, _ := currentBiometricErrorMessage(biometrics.ErrKeyInvalidated)
	return unlockPhrases{
		caption: "Unlock with " + name,
		waiting: "Waiting for " + name + "…",
		stale: name + " was reset because the master " +
			"password changed. Unlock with your " +
			"master password, then re-enable it.",
		invalidated: invalidated,
	}
}
