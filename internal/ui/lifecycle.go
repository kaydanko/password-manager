package ui

import (
	"image/color"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"
)

var (
	desktopMinimumSize = fyne.NewSize(960, 680)
	dialogMaximumSize  = fyne.NewSize(760, 620)
)

type ownedOverlay struct {
	dialog    dialog.Dialog
	entries   []*widget.Entry
	labels    []*widget.Label
	clear     func()
	dismissed bool
}

func (application *Application) setWindowContent(content fyne.CanvasObject) {
	minimum := canvas.NewRectangle(color.Transparent)
	minimum.SetMinSize(desktopMinimumSize)
	application.window.SetContent(container.NewStack(minimum, content))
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

func (application *Application) clearScreenSecrets() {
	application.overlayMu.Lock()
	entries := application.screenEntries
	labels := application.screenLabels
	application.screenEntries = nil
	application.screenLabels = nil
	application.overlayMu.Unlock()
	clearSecretWidgets(entries, labels)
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

func (application *Application) registerOverlay(
	overlay dialog.Dialog,
	entries []*widget.Entry,
	labels []*widget.Label,
	clear func(),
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
		clear:   clear,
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
	labels []*widget.Label,
	clear func(),
) *ownedOverlay {
	owned := application.registerOverlay(
		overlay,
		entries,
		labels,
		clear,
	)
	overlay.Show()
	if size.Width > 0 && size.Height > 0 {
		overlay.Resize(size.Min(dialogMaximumSize))
	}
	return owned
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
	lockOnStale bool,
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
			if lockOnStale {
				application.controller.ForceLock()
				// Background/quit handlers already cleared the clipboard.
				// If the runtime is still active, marshal this native write
				// back onto Fyne's call thread.
				if application.isForegroundAndRunning() {
					application.dispatch(func() {
						if application.isForegroundAndRunning() {
							application.clipboard.Clear()
						}
					})
				}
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
				if lockOnStale {
					application.controller.ForceLock()
					application.clipboard.Clear()
				}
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
	})
}
