package ui

import (
	"path/filepath"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

func (application *Application) showSettings() {
	autoOptions := []string{
		"Disabled",
		"1 minute",
		"5 minutes",
		"15 minutes",
		"30 minutes",
		"60 minutes",
	}
	autoValues := map[string]int{
		"Disabled":   0,
		"1 minute":   60,
		"5 minutes":  5 * 60,
		"15 minutes": 15 * 60,
		"30 minutes": 30 * 60,
		"60 minutes": 60 * 60,
	}
	autoSelect := widget.NewSelect(autoOptions, nil)
	currentAuto := int(application.autoLock.Timeout() / time.Second)
	autoSelect.SetSelected(
		optionForSeconds(autoValues, currentAuto, "5 minutes"),
	)
	autoSelect.OnChanged = func(selected string) {
		seconds := autoValues[selected]
		application.preferences.SetInt(
			preferenceAutoLockSeconds,
			seconds,
		)
		application.autoLock.SetTimeout(
			time.Duration(seconds) * time.Second,
		)
		application.touch()
		application.setStatus("Auto-lock preference updated")
	}

	clipboardOptions := []string{
		"15 seconds",
		"30 seconds",
		"60 seconds",
		"2 minutes",
	}
	clipboardValues := map[string]int{
		"15 seconds": 15,
		"30 seconds": 30,
		"60 seconds": 60,
		"2 minutes":  120,
	}
	clipboardSelect := widget.NewSelect(clipboardOptions, nil)
	currentClipboard := int(application.clipboardTTL() / time.Second)
	clipboardSelect.SetSelected(
		optionForSeconds(
			clipboardValues,
			currentClipboard,
			"30 seconds",
		),
	)
	clipboardSelect.OnChanged = func(selected string) {
		application.preferences.SetInt(
			preferenceClipboardSeconds,
			clipboardValues[selected],
		)
		application.touch()
		application.setStatus("Clipboard preference updated")
	}

	newMaster := widget.NewPasswordEntry()
	newMaster.SetPlaceHolder("At least 12 characters")
	confirm := widget.NewPasswordEntry()
	confirm.SetPlaceHolder("Repeat new master password")
	passwordStatus := inlineErrorLabel("")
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
				passwordStatus.SetText("Master password changed.")
				application.showOperationResult(
					err,
					"Master password changed",
				)
			},
			nil,
			true,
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

	backupPath := filepath.Join(
		application.vaultDirectory,
		VaultFilename+".backup",
	)
	backup := widget.NewLabel(
		"Each successful save keeps the previous encrypted ciphertext at:\n" +
			backupPath +
			"\n\nThe backup is not a password-recovery file. It uses the master password that protected the previous saved revision.",
	)
	backup.Wrapping = fyne.TextWrapWord
	backup.Selectable = true

	retry := widget.NewButtonWithIcon(
		"Retry pending save",
		theme.DocumentSaveIcon(),
		func() {
			application.touch()
			err := application.controller.Save()
			application.showOperationResult(err, "Pending changes saved")
			if err == nil || PresentError(err).Warning {
				application.refreshCredentials()
			}
		},
	)
	if !application.controller.IsDirty() {
		retry.Disable()
	}

	content := container.NewVBox(
		widget.NewLabelWithStyle(
			"Inactivity",
			fyne.TextAlignLeading,
			fyne.TextStyle{Bold: true},
		),
		fieldLabel("AUTO-LOCK AFTER"),
		autoSelect,
		fieldLabel("CLEAR COPIED SECRETS AFTER"),
		clipboardSelect,
		widget.NewSeparator(),
		widget.NewLabelWithStyle(
			"Change master password",
			fyne.TextAlignLeading,
			fyne.TextStyle{Bold: true},
		),
		mutedLabel(
			"The unlocked vault is re-encrypted with a newly derived key before the app adopts it.",
		),
		newMaster,
		confirm,
		passwordStatus,
		change,
		widget.NewSeparator(),
		widget.NewLabelWithStyle(
			"Encrypted backup",
			fyne.TextAlignLeading,
			fyne.TextStyle{Bold: true},
		),
		backup,
		retry,
	)
	scroll := container.NewScroll(content)
	scroll.SetMinSize(fyne.NewSize(590, 530))
	settingsDialog := dialog.NewCustom(
		"Security & backup",
		"Done",
		scroll,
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
