package ui

import (
	"image/color"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"
)

// desktopMinimumSize is the smallest window the shell is designed to hold.
//
// It is a floor the layouts have to clear, not a wish: Fyne pushes the content's
// minimum size into the OS window's size limits, so whatever the widest element
// on any screen needs becomes a width the user can never go below. 640x560
// leaves the app usable beside another window on a laptop display, which is the
// arrangement a password manager is actually used in.
var (
	desktopMinimumSize = fyne.NewSize(640, 560)
	dialogMaximumSize  = fyne.NewSize(592, 512)
	// dialogWindowMargin is the room left around a modal so it never reaches
	// the window's own edges.
	dialogWindowMargin = fyne.NewSize(48, 48)
)

type ownedOverlay struct {
	dialog    dialog.Dialog
	entries   []*widget.Entry
	labels    []*widget.Label
	clear     func()
	dismissed bool
}

// setWindowContent is the single place every screen is installed, which makes
// it the right place to put the shared backdrop underneath.
func (application *Application) setWindowContent(content fyne.CanvasObject) {
	application.installScreen(backdrop(application.palette), content)
}

// setOpaqueWindowContent installs a screen that paints its own full-bleed
// surfaces.
//
// The unlocked vault covers every pixel of the window with opaque panels — the
// rail, the list and detail surfaces, the status bar are all alpha 255 — so the
// gradient underneath is never seen. Generating it anyway means re-deriving a
// multi-megabyte image on every step of a window drag to produce something
// invisible, which is the single most expensive thing the resize path used to
// do. A flat fill of the palette's base is what actually shows through the one
// translucent seam, the split divider, and it costs nothing.
func (application *Application) setOpaqueWindowContent(
	content fyne.CanvasObject,
) {
	application.installScreen(
		canvas.NewRectangle(application.palette.Base),
		content,
	)
}

func (application *Application) installScreen(
	base, content fyne.CanvasObject,
) {
	if application.deviceMode.Mobile {
		application.window.SetContent(container.NewStack(base, content))
		return
	}
	minimum := canvas.NewRectangle(color.Transparent)
	minimum.SetMinSize(desktopMinimumSize)
	application.window.SetContent(container.NewStack(
		base,
		minimum,
		content,
	))
}

// ApplyPalette switches the colour scheme, persists the choice, and rebuilds
// the current screen so the change is visible immediately.
func (application *Application) ApplyPalette(palette Palette) {
	application.palette = palette
	application.preferences.SetString(preferencePaletteKey, palette.Key)
	application.app.Settings().SetTheme(
		NewAtelierThemeWithPalette(palette),
	)
	// The backdrop is captured by value when a screen is built, so the screen
	// has to be reconstructed rather than merely refreshed.
	application.stateMu.Lock()
	unlocked := application.unlocked
	application.stateMu.Unlock()
	if unlocked {
		application.showMain()
	}
}

func (application *Application) ownScreenSecrets(
	entries []*widget.Entry,
	labels []*widget.Label,
) {
	application.overlayMu.Lock()
	application.screenEntries = append(
		application.screenEntries,
		entries...,
	)
	application.screenLabels = append(
		application.screenLabels,
		labels...,
	)
	application.overlayMu.Unlock()
}

// ownScreenTexts registers canvas text that a secret is rendered into, so a
// lock wipes it along with the entries and labels.
//
// The redesign draws record titles, list rows, and field values as canvas text
// rather than labels, because the design specifies sizes, weights, and colour
// tiers per element that widget.Label cannot express. Those objects hold vault
// content just as a label would, so they need the same guarantee.
func (application *Application) ownScreenTexts(texts ...*canvas.Text) {
	application.overlayMu.Lock()
	application.screenTexts = append(application.screenTexts, texts...)
	application.overlayMu.Unlock()
}

// ownScreenFlows registers re-flowing text a secret is rendered into, so a
// lock wipes it along with the entries, labels, and canvas text.
func (application *Application) ownScreenFlows(flows ...*widget.RichText) {
	application.overlayMu.Lock()
	application.screenFlows = append(application.screenFlows, flows...)
	application.overlayMu.Unlock()
}

func (application *Application) clearScreenSecrets() {
	// The rail's category flyout names the user's own tags and lives in a canvas
	// overlay of its own, outside the dialog bookkeeping below. It has to go
	// first, or a lock would leave a menu on screen still listing the vault.
	application.dismissRailMenu()
	application.overlayMu.Lock()
	entries := application.screenEntries
	labels := application.screenLabels
	texts := application.screenTexts
	flows := application.screenFlows
	application.screenEntries = nil
	application.screenLabels = nil
	application.screenTexts = nil
	application.screenFlows = nil
	application.overlayMu.Unlock()
	clearSecretWidgets(entries, labels)
	clearSecretTexts(texts)
	clearSecretFlows(flows)
}

func clearSecretWidgets(
	entries []*widget.Entry,
	labels []*widget.Label,
) {
	for _, entry := range entries {
		if entry != nil {
			entry.SetText("")
		}
	}
	for _, label := range labels {
		if label != nil {
			label.SetText("")
		}
	}
}

func clearSecretTexts(texts []*canvas.Text) {
	for _, text := range texts {
		if text == nil {
			continue
		}
		text.Text = ""
		text.Refresh()
	}
}

func clearSecretFlows(flows []*widget.RichText) {
	for _, flow := range flows {
		setFlowText(flow, "")
	}
}

func (application *Application) registerOverlay(
	overlay dialog.Dialog,
	entries []*widget.Entry,
	labels []*widget.Label,
	clearSecrets func(),
) *ownedOverlay {
	if overlay == nil {
		return nil
	}
	application.overlayMu.Lock()
	application.nextOverlayID++
	id := application.nextOverlayID
	owned := &ownedOverlay{
		dialog:  overlay,
		entries: entries,
		labels:  labels,
		clear:   clearSecrets,
	}
	application.overlays[id] = owned
	application.overlayMu.Unlock()
	overlay.SetOnClosed(func() {
		application.releaseOverlay(id)
	})
	return owned
}

func (application *Application) releaseOverlay(id uint64) {
	application.overlayMu.Lock()
	owned := application.overlays[id]
	delete(application.overlays, id)
	application.overlayMu.Unlock()
	if owned == nil {
		return
	}
	clearSecretWidgets(owned.entries, owned.labels)
	if owned.clear != nil {
		owned.clear()
	}
	owned.entries = nil
	owned.labels = nil
	owned.clear = nil
	owned.dialog = nil
}

func (application *Application) showOwnedOverlay(
	overlay dialog.Dialog,
	size fyne.Size,
	entries []*widget.Entry,
	// labels and clearSecrets are currently nil at every call site, because
	// every overlay that shows a secret does so in a widget.Entry. They stay
	// in the signature as the registration contract for an overlay that
	// renders a secret into a Label or holds one outside a widget;
	// releaseOverlay already handles both. Dropping them would mean such an
	// overlay could be registered with no way to clear it.
	labels []*widget.Label, //nolint:unparam // documented extension point
	clearSecrets func(), //nolint:unparam // documented extension point
) {
	application.registerOverlay(
		overlay,
		entries,
		labels,
		clearSecrets,
	)
	overlay.Show()
	if size.Width > 0 && size.Height > 0 {
		overlay.Resize(application.modalSize(size))
	}
}

// modalSize narrows a dialog's requested size to what the window can actually
// show.
//
// A dialog is drawn in the window's own overlay, so a sheet asking for more room
// than the window has does not get a scrollbar or a smaller layout — it is
// simply cut off at the window edge, taking its buttons with it. The design's
// sizes are therefore treated as an upper bound rather than a demand.
func (application *Application) modalSize(requested fyne.Size) fyne.Size {
	size := requested.Min(dialogMaximumSize)
	canvasSize := application.window.Canvas().Size()
	if canvasSize.Width > dialogWindowMargin.Width {
		size.Width = fyne.Min(
			size.Width, canvasSize.Width-dialogWindowMargin.Width,
		)
	}
	if canvasSize.Height > dialogWindowMargin.Height {
		size.Height = fyne.Min(
			size.Height, canvasSize.Height-dialogWindowMargin.Height,
		)
	}
	return size
}

func (application *Application) dismissAllOverlays() {
	application.overlayMu.Lock()
	owned := make([]*ownedOverlay, 0, len(application.overlays))
	for _, overlay := range application.overlays {
		owned = append(owned, overlay)
	}
	application.overlays = make(map[uint64]*ownedOverlay)
	application.overlayMu.Unlock()

	// Dismiss every visible overlay before clearing widget contents.
	for _, overlay := range owned {
		overlay.dismissed = true
		if overlay.dialog != nil {
			overlay.dialog.Dismiss()
		}
	}
	for _, overlay := range owned {
		clearSecretWidgets(overlay.entries, overlay.labels)
		if overlay.clear != nil {
			overlay.clear()
		}
		overlay.entries = nil
		overlay.labels = nil
		overlay.clear = nil
		overlay.dialog = nil
	}
}

func (application *Application) beginJob() (uint64, bool) {
	application.stateMu.Lock()
	defer application.stateMu.Unlock()
	if application.shuttingDown || !application.foreground {
		return 0, false
	}
	application.generation++
	token := application.generation
	application.jobWG.Add(1)
	return token, true
}

func (application *Application) jobIsCurrent(token uint64) bool {
	application.stateMu.Lock()
	defer application.stateMu.Unlock()
	return !application.shuttingDown &&
		application.foreground &&
		application.generation == token
}

func (application *Application) startJob(
	work func() error,
	complete func(error),
	stale func(error),
) bool {
	token, ok := application.beginJob()
	if !ok {
		return false
	}
	go func() {
		err := work()
		if !application.jobIsCurrent(token) {
			if stale != nil {
				stale(err)
			}
			// A job that finished after the vault was locked or backgrounded
			// must never re-expose it. This is unconditional on purpose:
			// there is no caller-supplied way to opt out.
			application.controller.ForceLock()
			// Background/quit handlers already cleared the clipboard. If the
			// runtime is still active, marshal this native write back onto
			// Fyne's call thread.
			if application.isForegroundAndRunning() {
				application.dispatch(func() {
					if application.isForegroundAndRunning() {
						application.clipboard.Clear()
					}
				})
			}
			application.jobWG.Done()
			return
		}
		application.jobWG.Done()
		application.dispatch(func() {
			if !application.jobIsCurrent(token) {
				if stale != nil {
					stale(err)
				}
				// Same invariant as the pre-dispatch path above: a stale
				// completion must never re-expose an already-locked vault.
				application.controller.ForceLock()
				application.clipboard.Clear()
				return
			}
			complete(err)
		})
	}()
	return true
}

func (application *Application) invalidateJobs() {
	application.stateMu.Lock()
	application.generation++
	application.stateMu.Unlock()
}

func (application *Application) isForegroundAndRunning() bool {
	application.stateMu.Lock()
	defer application.stateMu.Unlock()
	return application.foreground && !application.shuttingDown
}

// LockForSecurity invalidates in-flight jobs, dismisses overlays, clears
// presented secrets, and locks the service.
func (application *Application) LockForSecurity(reason string) {
	if application == nil {
		return
	}
	application.invalidateJobs()
	application.dismissAllOverlays()
	application.clearScreenSecrets()
	application.controller.ForceLock()
	application.clipboard.Clear()
	application.clearPresentedSecrets()
	if application.isForegroundAndRunning() {
		application.showAuthentication(reason)
	}
}

// ExitForeground handles Fyne's background lifecycle callback.
func (application *Application) ExitForeground(reason string) {
	if application == nil {
		return
	}
	application.stateMu.Lock()
	application.foreground = false
	application.generation++
	application.stateMu.Unlock()
	application.dismissAllOverlays()
	application.clearScreenSecrets()
	application.controller.ForceLock()
	application.clipboard.Clear()
	application.clearPresentedSecrets()
	_ = reason
}

// EnterForeground restores only an authentication screen. It never restores
// previously presented credential content.
func (application *Application) EnterForeground(reason string) {
	if application == nil {
		return
	}
	application.stateMu.Lock()
	if application.shuttingDown {
		application.stateMu.Unlock()
		return
	}
	application.foreground = true
	application.generation++
	application.stateMu.Unlock()
	application.showAuthentication(reason)
}

func (application *Application) showAuthentication(reason string) {
	application.stateMu.Lock()
	firstRun := application.firstRun
	application.stateMu.Unlock()
	if firstRun {
		application.showCreateVault()
		return
	}
	application.showUnlock(reason)
}

func (application *Application) markVaultCreated() {
	application.stateMu.Lock()
	application.firstRun = false
	application.stateMu.Unlock()
}

func (application *Application) renderAuthenticationAfterStale(
	reason string,
) {
	if !application.isForegroundAndRunning() {
		return
	}
	application.dispatch(func() {
		if application.isForegroundAndRunning() {
			application.showAuthentication(reason)
		}
	})
}

// Shutdown invalidates jobs, clears all visible secrets while the native
// driver is available, waits for service jobs, and performs a final lock
// before its caller closes storage.
func (application *Application) Shutdown() {
	application.shutdown(true)
}

// ShutdownAfterDriver performs only driver-independent cleanup. Fyne invokes
// its stopped lifecycle callback after GLFW has terminated, so this path must
// not mutate widgets, dialogs, windows, or the native clipboard.
func (application *Application) ShutdownAfterDriver() {
	application.shutdown(false)
}

func (application *Application) shutdown(driverAvailable bool) {
	if application == nil {
		return
	}
	application.shutdownOnce.Do(func() {
		application.stateMu.Lock()
		application.shuttingDown = true
		application.foreground = false
		application.generation++
		application.stateMu.Unlock()
		alert := application.prepareDuressAlert()
		if len(alert) == 2 {
			application.discardPendingMobileDuressAlert()
		} else {
			alert = application.takePendingMobileDuressAlert()
		}

		if driverAvailable {
			application.dismissAllOverlays()
			application.clearScreenSecrets()
		}
		if application.autoLock != nil {
			application.autoLock.Stop()
		}
		application.controller.ForceLock()
		if driverAvailable {
			application.clipboard.Clear()
			application.clearPresentedSecrets()
		}
		application.jobWG.Wait()
		// A test double may complete an unlock after the first lock. Lock a
		// second time after all jobs have returned before storage is closed.
		application.controller.ForceLock()
		if application.clipboard != nil {
			application.clipboard.Close()
		}
		application.emitDuressAlert(alert)
	})
}
