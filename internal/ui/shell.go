package ui

import (
	"fmt"
	"runtime"
	"sync"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/driver"
	"fyne.io/fyne/v2/widget"

	appservice "passwordmanager/internal/application"
	"passwordmanager/internal/domain"
	"passwordmanager/internal/platform/autolock"
	platformclipboard "passwordmanager/internal/platform/clipboard"
	"passwordmanager/internal/platform/screenguard"
)

const (
	preferenceAutoLockSeconds  = "security.auto_lock_seconds"
	preferenceClipboardSeconds = "security.clipboard_seconds"
	preferencePaletteKey       = "appearance.palette"
	preferenceRailCollapsed    = "appearance.sidebar_collapsed"
	preferenceRailManual       = "appearance.sidebar_manual"
	preferenceScreenGuard      = "security.exclude_from_capture"
	preferenceFocusLockSeconds = "security.focus_lock_seconds"
	// defaultFocusLockSeconds is the grace period before an unfocused window
	// locks. It is deliberately not zero: the core workflow of a password
	// manager is to copy a credential and switch to another application, and
	// locking the instant focus is lost makes the product unusable.
	defaultFocusLockSeconds = 60
	// focusLockNever disables locking on focus loss entirely.
	focusLockNever          = -1
	defaultAutoLockSeconds  = 5 * 60
	defaultClipboardSeconds = 30
)

// Application is the Fyne desktop shell.
type Application struct {
	app            fyne.App
	window         fyne.Window
	deviceMode     DeviceMode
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
	duressAlert  DuressAlertEmitter
	// duressAlertTimeout bounds synchronous best-effort playback during lock
	// and shutdown. Tests may shorten it without changing production wiring.
	duressAlertTimeout time.Duration
	// pendingMobileDuressAlert contains only opaque encrypted records prepared
	// before Android backgrounding locks away the duress-session state. It is
	// guarded by stateMu, discarded on foreground return, and consumed only if
	// the process proceeds to the stopped/shutdown lifecycle.
	pendingMobileDuressAlert appservice.DuressAlertRecords

	firstRun bool
	unlocked bool
	palette  Palette
	guard    screenguard.Guard
	// runNative keeps platform window access inside Fyne's native runtime
	// callback. Injected so the capture-exclusion flow can be driven without a
	// native driver.
	runNative func(func(uintptr))

	// The launch-time Touch ID offer. biometricArmed is set once, when the app
	// starts on an existing vault, and spent by Show; biometricAttempt is the
	// current unlock screen's check, republished every time that screen is
	// rebuilt. Both are read under stateMu.
	biometricArmed   bool
	biometricAttempt func()

	focusMu    sync.Mutex
	focusTimer *time.Timer

	overlayMu     sync.Mutex
	overlays      map[uint64]*ownedOverlay
	nextOverlayID uint64
	screenEntries []*widget.Entry
	screenLabels  []*widget.Label
	// screenTexts holds the canvas text the redesign renders secrets into —
	// list rows, record titles, field values. Labels alone are no longer
	// enough: the design needs per-element sizes and colours that widget.Label
	// cannot express, and anything a secret is written into has to be wiped by
	// clearScreenSecrets or a lock would leave it on screen.
	screenTexts []*canvas.Text
	// screenFlows holds the re-flowing text a secret is rendered into — the
	// detail pane's field values, the list rows, the generator's display. They
	// carry vault content exactly as the canvas text above does, so a lock has
	// to wipe them on the same terms. See text_flow.go.
	screenFlows  []*widget.RichText
	credentials  []domain.Credential
	selectedID   string
	search       *shortcutEntry
	list         *widget.List
	detail       *fyne.Container
	detailScroll *smoothScroll
	status       *widget.Label

	// Mobile keeps the same credential widgets and renderers, but presents
	// them as one page at a time. These fields preserve list position and make
	// the explicit detail Back action deterministic across refreshes.
	mobileContent          *fyne.Container
	mobileCategory         *widget.Select
	mobileListView         fyne.CanvasObject
	mobileBack             *widget.Button
	mobileLock             *mobileNavAction
	mobileNavActions       []*mobileNavAction
	mobileDetailButtons    []*widget.Button
	mobileShowingDetail    bool
	mobileSelecting        bool
	mobileCategoryUpdating bool

	// Redesign chrome: the rail's selection state, and the containers whose
	// contents are swapped when the user moves between sections.
	section      string
	activeTag    string
	healthFilter string
	sidebarArea  *fyne.Container
	contentArea  *fyne.Container
	listHeader   *fyne.Container
	listHeading  *canvas.Text
	listCount    *canvas.Text

	// The rail's width mode. railManual records that the user has worked the
	// toggle, which retires the automatic behaviour for good; railApplying
	// guards the deferred mode change against being re-entered from the layout
	// pass that asked for it. See sidebar.go.
	railCollapsed bool
	railManual    bool
	railApplying  bool
	shell         *fyne.Container
	railSizer     *canvas.Rectangle
	railMenu      *widget.PopUpMenu

	// Derived, secret-free summaries of the vault, recomputed on every
	// refresh. They are kept as counts and IDs rather than as credentials so
	// that holding them between refreshes never duplicates secret material
	// outside what clearPresentedSecrets wipes.
	totalCount int
	tagCounts  []tagCount
	health     VaultHealth
	reusedIDs  map[string]bool
}

type iconSetter interface {
	SetIcon(fyne.Resource)
}

func productIconFor(goos string) fyne.Resource {
	if goos == "windows" {
		return windowsAppIcon
	}
	return logoMark
}

func setProductIcon(target iconSetter) {
	target.SetIcon(productIconFor(runtime.GOOS))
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
	return NewApplicationWithDeviceMode(
		app,
		controller,
		secretClipboard,
		autoLock,
		firstRun,
		vaultDirectory,
		CurrentDeviceMode(),
	)
}

// NewApplicationWithDeviceMode composes a shell for a resolved device mode.
// Production callers use NewApplication; the explicit variant keeps mobile
// composition and lifecycle behavior testable with Fyne's desktop test driver.
func NewApplicationWithDeviceMode(
	app fyne.App,
	controller *Controller,
	secretClipboard platformclipboard.SecretClipboard,
	autoLock *autolock.Service,
	firstRun bool,
	vaultDirectory string,
	deviceMode DeviceMode,
) *Application {
	setProductIcon(app)
	window := app.NewWindow("Password manager")
	setProductIcon(window)
	window.Resize(fyne.NewSize(1100, 760))
	window.SetFixedSize(false)
	window.SetPadded(false)

	application := &Application{
		app:                app,
		window:             window,
		deviceMode:         deviceMode,
		controller:         controller,
		clipboard:          secretClipboard,
		autoLock:           autoLock,
		preferences:        app.Preferences(),
		firstRun:           firstRun,
		vaultDirectory:     vaultDirectory,
		foreground:         true,
		dispatch:           fyne.Do,
		overlays:           make(map[uint64]*ownedOverlay),
		duressAlertTimeout: defaultDuressAlertTimeout,
	}
	application.palette = PaletteByKey(
		app.Preferences().String(preferencePaletteKey),
	)
	application.loadRailPreferences()
	application.runNative = application.runWithNativeWindow
	app.Settings().SetTheme(NewAtelierThemeWithPalette(application.palette))
	application.guard = screenguard.New()
	// Capture exclusion defaults to ON. Someone who screen-shares by accident
	// loses their credentials; someone who wants to demo the app can turn it
	// off deliberately, which is the safer default to get wrong.
	// The error is ignored on purpose: the native window does not exist yet,
	// so this attempt is expected to fail. Show repeats it once it does.
	_ = application.applyScreenGuard(
		application.preferences.BoolWithFallback(
			preferenceScreenGuard, true,
		),
	)
	application.installShortcuts()
	application.installCloseBehavior()
	if firstRun {
		application.showCreateVault()
	} else {
		// A launch that lands on the unlock screen is the one moment the user
		// unambiguously wants in, so it is the one moment Touch ID is offered
		// unprompted. Later unlock screens — after the inactivity timer, after
		// a manual lock, after a cancelled check — are not: raising the sheet
		// there would have the app asking for a fingerprint in a loop, at the
		// exact moments the user asked it to stop showing them anything.
		application.biometricArmed = true
		application.showUnlock("Your encrypted vault is ready.")
	}
	return application
}

// Show displays the main desktop window.
//
// Capture exclusion is applied again here, not only at construction. The
// native NSWindow/HWND does not exist until the driver has actually created
// the window, so the attempt made while building the shell finds a zero handle
// and silently does nothing. Re-applying after Show is what makes the
// protection real.
func (application *Application) Show() {
	application.window.Show()
	application.RestoreScreenGuard()
	// On a phone the window does not exist yet. Android reports the activity
	// entering the foreground once it does, at launch and on every return,
	// and EnterMobileForeground raises the prompt from there.
	if !application.deviceMode.Mobile {
		application.promptForBiometricsOnLaunch()
	}
}

// promptForBiometricsOnReturn raises the biometric prompt after the phone app
// returns to the foreground. Leaving the app on a phone always locks the
// vault, so every return lands on the unlock screen, and coming back is the
// same unambiguous wish to get in that a desktop launch is. Nothing is armed
// when the screen has no biometric button.
func (application *Application) promptForBiometricsOnReturn() {
	application.stateMu.Lock()
	ready := application.biometricAttempt != nil
	application.biometricArmed = ready
	application.stateMu.Unlock()
	if ready {
		application.promptForBiometricsOnLaunch()
	}
}

// biometricPromptDelay is how long the unlock screen is left alone before the
// Touch ID sheet is raised over it.
//
// Not zero. The sheet is a native modal, and one that arrives in the same frame
// as the window it belongs to reads as having come from nowhere. The pause is
// also what lets someone who would rather type their master password see the
// field they are about to type into.
const biometricPromptDelay = 400 * time.Millisecond

// promptForBiometricsOnLaunch runs the Touch ID check by itself when the app
// starts on the unlock screen with a key enrolled.
//
// The button stays exactly as it was. It is the way back after a check that was
// cancelled or failed, and it is the only thing on the screen saying Touch ID
// is available at all. What changes is that the ordinary case — open the app,
// touch the sensor — no longer needs a click first to tell the app something it
// already knows.
func (application *Application) promptForBiometricsOnLaunch() {
	application.stateMu.Lock()
	armed := application.biometricArmed
	application.biometricArmed = false
	application.stateMu.Unlock()
	if !armed {
		return
	}

	time.AfterFunc(biometricPromptDelay, func() {
		application.dispatch(func() {
			if !application.isForegroundAndRunning() {
				return
			}
			// Read the check now rather than capturing it: in the pause the
			// screen may have been rebuilt, and the closure that was current
			// when the timer started would be driving discarded widgets.
			application.stateMu.Lock()
			attempt := application.biometricAttempt
			application.stateMu.Unlock()
			if attempt != nil {
				attempt()
			}
		})
	})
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
	if application.detailScroll != nil {
		application.detailScroll.stop()
	}
	if application.listHeading != nil {
		application.listHeading.Text = ""
		application.listHeading.Refresh()
	}
	if application.listCount != nil {
		application.listCount.Text = ""
		application.listCount.Refresh()
	}
	if application.mobileCategory != nil {
		application.mobileCategory.OnChanged = nil
		application.mobileCategory.Hide()
		for index := range application.mobileCategory.Options {
			application.mobileCategory.Options[index] = ""
		}
		application.mobileCategory.Selected = ""
		application.mobileCategory.SetOptions(nil)
		application.mobileCategory.Refresh()
	}
	for _, action := range application.mobileNavActions {
		action.clear()
	}
	application.clearMobileDetailActions()
	if application.mobileBack != nil {
		application.mobileBack.OnTapped = nil
	}
	if application.mobileContent != nil {
		application.mobileContent.RemoveAll()
		application.mobileContent.Refresh()
	}
	application.search = nil
	application.list = nil
	application.detail = nil
	application.detailScroll = nil
	application.status = nil

	// The rail's category labels are vault content too: they are the user's
	// own tags, so they are cleared with everything else rather than left
	// rendered behind the lock screen.
	for index := range application.tagCounts {
		application.tagCounts[index].label = ""
	}
	application.tagCounts = nil
	application.activeTag = ""
	application.healthFilter = filterNone
	application.totalCount = 0
	application.health = VaultHealth{}
	application.reusedIDs = nil
	application.sidebarArea = nil
	application.contentArea = nil
	application.listHeader = nil
	application.listHeading = nil
	application.listCount = nil
	application.shell = nil
	application.railSizer = nil
	application.mobileContent = nil
	application.mobileCategory = nil
	application.mobileListView = nil
	application.mobileBack = nil
	application.mobileLock = nil
	application.mobileNavActions = nil
	application.mobileDetailButtons = nil
	application.mobileShowingDetail = false
	application.mobileSelecting = false
	application.mobileCategoryUpdating = false
}

func (application *Application) touch() {
	// The moment of each user action is a supplementary entropy reading.
	stirInteraction(interactionActivity, 0, 0)
	if application.unlocked && application.autoLock != nil {
		application.autoLock.Reset()
	}
}

func (application *Application) installShortcuts() {
	register := func(shortcut fyne.Shortcut) {
		application.window.Canvas().AddShortcut(
			shortcut,
			func(received fyne.Shortcut) {
				application.handleShortcut(received)
			},
		)
	}
	register(newCredentialShortcut)
	register(findCredentialShortcut)
	register(lockVaultShortcut)
}

func (application *Application) installCloseBehavior() {
	// App.Quit can bypass the close intercept. Fyne invokes OnClosed while the
	// window callback is still usable, so route it through the same exactly-once
	// cleanup boundary as an intercepted close.
	application.window.SetOnClosed(func() {
		application.Shutdown()
	})
	application.window.SetCloseIntercept(func() {
		if !application.unlocked || !application.controller.IsDirty() {
			application.closeWindow()
			return
		}
		confirmation := dialog.NewCustomConfirm(
			"",
			"Discard and quit",
			"Cancel",
			application.modalNotice(
				"Discard unsaved changes?",
				"An unsaved in-memory change exists outside the immediate-save UI flow. Exit and discard it?",
				500,
			),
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

// applyScreenGuard excludes the window from screen capture, or restores normal
// capture when the user turns the protection off.
//
// The native window handle only exists once the driver has created it, and it
// must be touched on the platform's own runtime, so this goes through Fyne's
// RunNative rather than caching a pointer.
// It reports what the platform said. Both launch-time callers ignore that —
// the first runs before the native window exists and is expected to fail — but
// the settings switch does not: a refusal there is the difference between a
// control that explains itself and one that appears not to react at all.
func (application *Application) applyScreenGuard(enabled bool) error {
	if application.guard == nil || !application.guard.Available() {
		return screenguard.ErrUnavailable
	}
	if application.runNative == nil {
		return screenguard.ErrUnavailable
	}

	result := fmt.Errorf(
		"%w: the window has no native handle yet",
		screenguard.ErrUnavailable,
	)
	application.runNative(func(handle uintptr) {
		if handle == 0 {
			return
		}
		if enabled {
			result = application.guard.Protect(handle)
			return
		}
		result = application.guard.Unprotect(handle)
	})
	return result
}

// runWithNativeWindow performs platform work inside Fyne's RunNative callback.
//
// Exporting the pointer from the callback happens to work in the current GLFW
// driver, but it leaves the platform runtime Fyne documents for native access.
// Keeping the operation in the callback also lets a headless test replace this
// runner without inventing a native window.
func (application *Application) runWithNativeWindow(run func(uintptr)) {
	if run == nil {
		return
	}
	native, ok := application.window.(driver.NativeWindow)
	if !ok {
		return
	}
	native.RunNative(func(context any) {
		run(nativeWindowHandle(context))
	})
}

// ScreenGuardActive reports whether the OS is currently excluding this window,
// read back from the platform rather than from the stored preference, so
// settings cannot claim protection that never applied.
func (application *Application) ScreenGuardActive() bool {
	if application.guard == nil || !application.guard.Available() {
		return false
	}
	if application.runNative == nil {
		return false
	}
	active := false
	application.runNative(func(handle uintptr) {
		if handle != 0 {
			active = application.guard.Protected(handle)
		}
	})
	return active
}

// ScreenGuardAvailable reports whether this platform can exclude windows.
func (application *Application) ScreenGuardAvailable() bool {
	return application.guard != nil && application.guard.Available()
}

// ScreenGuardEnabled is the user's durable policy. It is intentionally
// separate from ScreenGuardActive, which is only the current native window's
// live state and can lag while the platform creates or updates that window.
func (application *Application) ScreenGuardEnabled() bool {
	if application.preferences == nil {
		return true
	}
	return application.preferences.BoolWithFallback(
		preferenceScreenGuard, true,
	)
}

// RestoreScreenGuard applies the durable policy to the current native window.
// Bootstrap calls it again from Fyne's Started lifecycle callback, when the
// packaged application's native event loop is guaranteed to be running.
func (application *Application) RestoreScreenGuard() {
	_ = application.applyScreenGuard(application.ScreenGuardEnabled())
}

// SetScreenGuard persists the state the user requested, then applies it to the
// current native window. Native state is reported separately: a transient
// refusal by one window must not erase the next launch's policy.
func (application *Application) SetScreenGuard(enabled bool) error {
	if application.preferences != nil {
		application.preferences.SetBool(preferenceScreenGuard, enabled)
	}
	return application.applyScreenGuard(enabled)
}

// FocusLockDelay reports the grace period before an unfocused window locks.
// A negative value means the window never locks on focus loss alone.
func (application *Application) FocusLockDelay() time.Duration {
	seconds := application.preferences.IntWithFallback(
		preferenceFocusLockSeconds, defaultFocusLockSeconds,
	)
	if seconds < 0 {
		return -1
	}
	return time.Duration(seconds) * time.Second
}

// SetFocusLockDelay persists the grace period and restarts any pending
// countdown so the new value takes effect without needing a refocus.
func (application *Application) SetFocusLockDelay(seconds int) {
	application.preferences.SetInt(preferenceFocusLockSeconds, seconds)
	application.cancelFocusLock()
}

// WindowUnfocused handles the desktop window losing keyboard focus.
//
// This is NOT the same event as the application being backgrounded, even
// though Fyne reports both through OnExitedForeground: on desktop the callback
// fires whenever another window takes focus. Treating that as "backgrounded"
// locked the vault the moment the user clicked their browser to paste a
// password, regardless of the auto-lock setting.
//
// So focus loss starts a grace period instead. Only when it expires does the
// full background lock run, via the same ExitForeground path used by real
// backgrounding and by the tests that cover it.
func (application *Application) WindowUnfocused(reason string) {
	if application == nil {
		return
	}
	delay := application.FocusLockDelay()
	if delay < 0 {
		return
	}
	if delay == 0 {
		application.ExitForeground(reason)
		return
	}

	application.focusMu.Lock()
	defer application.focusMu.Unlock()
	if application.focusTimer != nil {
		application.focusTimer.Stop()
	}
	application.focusTimer = time.AfterFunc(delay, func() {
		application.dispatch(func() {
			// Refocusing cancels the timer, but a fire already in flight can
			// still arrive afterwards; re-check before locking.
			application.focusMu.Lock()
			pending := application.focusTimer != nil
			application.focusMu.Unlock()
			if pending {
				application.ExitForeground(reason)
			}
		})
	})
}

// WindowFocused cancels a pending focus-loss lock and, if the vault was
// already locked while away, presents the authentication screen.
func (application *Application) WindowFocused(reason string) {
	if application == nil {
		return
	}
	application.cancelFocusLock()

	application.stateMu.Lock()
	backgrounded := !application.foreground
	application.stateMu.Unlock()
	if backgrounded {
		application.EnterForeground(reason)
	}
}

func (application *Application) cancelFocusLock() {
	if application == nil {
		return
	}
	application.focusMu.Lock()
	defer application.focusMu.Unlock()
	if application.focusTimer != nil {
		application.focusTimer.Stop()
		application.focusTimer = nil
	}
}
