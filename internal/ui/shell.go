package ui

import (
	"sync"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/driver/desktop"
	"fyne.io/fyne/v2/widget"

	"passwordmanager/internal/domain"
	"passwordmanager/internal/platform/autolock"
	platformclipboard "passwordmanager/internal/platform/clipboard"
)

const (
	preferenceAutoLockSeconds  = "security.auto_lock_seconds"
	preferenceClipboardSeconds = "security.clipboard_seconds"
	defaultAutoLockSeconds     = 5 * 60
	defaultClipboardSeconds    = 30
)

// Application is the Fyne desktop shell.
type Application struct {
	app            fyne.App
	window         fyne.Window
	controller     *Controller
	clipboard      platformclipboard.SecretClipboard
	autoLock       *autolock.Service
	preferences    fyne.Preferences
	vaultDirectory string

	stateMu      sync.Mutex
	foreground   bool
	shuttingDown bool
	generation   uint64
	jobWG        sync.WaitGroup
	shutdownOnce sync.Once
	dispatch     func(func())

	firstRun bool
	unlocked bool

	overlayMu     sync.Mutex
	overlays      map[uint64]*ownedOverlay
	nextOverlayID uint64
	screenEntries []*widget.Entry
	screenLabels  []*widget.Label
	credentials   []domain.Credential
	selectedID    string
	search        *widget.Entry
	list          *widget.List
	detail        *fyne.Container
	status        *widget.Label
}

// NewApplication creates the desktop shell without showing its window.
func NewApplication(
	app fyne.App,
	controller *Controller,
	secretClipboard platformclipboard.SecretClipboard,
	autoLock *autolock.Service,
	firstRun bool,
	vaultDirectory string,
) *Application {
	window := app.NewWindow("Ember Vault")
	window.Resize(fyne.NewSize(1100, 760))
	window.SetFixedSize(false)
	window.SetPadded(false)

	application := &Application{
		app:            app,
		window:         window,
		controller:     controller,
		clipboard:      secretClipboard,
		autoLock:       autoLock,
		preferences:    app.Preferences(),
		firstRun:       firstRun,
		vaultDirectory: vaultDirectory,
		foreground:     true,
		dispatch:       fyne.Do,
		overlays:       make(map[uint64]*ownedOverlay),
	}
	application.installShortcuts()
	application.installCloseBehavior()
	if firstRun {
		application.showCreateVault()
	} else {
		application.showUnlock("Your encrypted vault is ready.")
	}
	return application
}

// Show displays the main desktop window.
func (application *Application) Show() {
	application.window.Show()
}

// PreferredAutoLock returns the persisted auto-lock duration.
func PreferredAutoLock(preferences fyne.Preferences) time.Duration {
	seconds := defaultAutoLockSeconds
	if preferences != nil {
		seconds = preferences.IntWithFallback(
			preferenceAutoLockSeconds,
			defaultAutoLockSeconds,
		)
	}
	return time.Duration(seconds) * time.Second
}

func (application *Application) clipboardTTL() time.Duration {
	seconds := defaultClipboardSeconds
	if application.preferences != nil {
		seconds = application.preferences.IntWithFallback(
			preferenceClipboardSeconds,
			defaultClipboardSeconds,
		)
	}
	return time.Duration(seconds) * time.Second
}

func (application *Application) clearPresentedSecrets() {
	for index := range application.credentials {
		application.credentials[index].Title = ""
		application.credentials[index].Password = ""
		application.credentials[index].Username = ""
		application.credentials[index].URL = ""
		application.credentials[index].Notes = ""
		for tagIndex := range application.credentials[index].Tags {
			application.credentials[index].Tags[tagIndex] = ""
		}
		application.credentials[index].Tags = nil
	}
	application.credentials = nil
	application.selectedID = ""
	application.unlocked = false
	if application.detail != nil {
		application.detail.RemoveAll()
		application.detail.Refresh()
	}
	application.search = nil
	application.list = nil
	application.detail = nil
	application.status = nil
}

func (application *Application) touch() {
	if application.unlocked && application.autoLock != nil {
		application.autoLock.Reset()
	}
}

func (application *Application) installShortcuts() {
	newCredential := &desktop.CustomShortcut{
		KeyName:  fyne.KeyN,
		Modifier: fyne.KeyModifierShortcutDefault,
	}
	application.window.Canvas().AddShortcut(
		newCredential,
		func(fyne.Shortcut) {
			if application.unlocked {
				application.touch()
				application.showCredentialForm(nil)
			}
		},
	)
	findCredential := &desktop.CustomShortcut{
		KeyName:  fyne.KeyF,
		Modifier: fyne.KeyModifierShortcutDefault,
	}
	application.window.Canvas().AddShortcut(
		findCredential,
		func(fyne.Shortcut) {
			if application.unlocked && application.search != nil {
				application.touch()
				application.window.Canvas().Focus(application.search)
			}
		},
	)
	lockVault := &desktop.CustomShortcut{
		KeyName:  fyne.KeyL,
		Modifier: fyne.KeyModifierShortcutDefault,
	}
	application.window.Canvas().AddShortcut(
		lockVault,
		func(fyne.Shortcut) {
			if application.unlocked {
				application.manualLock()
			}
		},
	)
}

func (application *Application) installCloseBehavior() {
	application.window.SetCloseIntercept(func() {
		if !application.unlocked || !application.controller.IsDirty() {
			application.closeWindow()
			return
		}
		confirmation := dialog.NewConfirm(
			"Discard unsaved changes?",
			"An unsaved in-memory change exists outside the immediate-save UI flow. Exit and discard it?",
			func(confirmed bool) {
				if confirmed {
					application.closeWindow()
				}
			},
			application.window,
		)
		application.showOwnedOverlay(
			confirmation,
			fyne.NewSize(560, 280),
			nil,
			nil,
			nil,
		)
	})
}

func (application *Application) closeWindow() {
	application.Shutdown()
	application.window.SetCloseIntercept(nil)
	application.window.Close()
}
