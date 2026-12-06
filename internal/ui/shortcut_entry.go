package ui

import (
	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/driver/desktop"
	"fyne.io/fyne/v2/widget"
)

var (
	newCredentialShortcut = &desktop.CustomShortcut{
		KeyName:  fyne.KeyN,
		Modifier: fyne.KeyModifierShortcutDefault,
	}
	findCredentialShortcut = &desktop.CustomShortcut{
		KeyName:  fyne.KeyF,
		Modifier: fyne.KeyModifierShortcutDefault,
	}
	lockVaultShortcut = &desktop.CustomShortcut{
		KeyName:  fyne.KeyL,
		Modifier: fyne.KeyModifierShortcutDefault,
	}
)

// shortcutEntry lets application-wide shortcuts survive Fyne's focused-widget
// routing. Fyne sends a shortcut to a focused Entry and does not then fall
// through to the Canvas shortcuts, so the search field must explicitly forward
// the application actions it can receive while focused.
type shortcutEntry struct {
	widget.Entry
	onShortcut func(fyne.Shortcut) bool
}

func newShortcutEntry(onShortcut func(fyne.Shortcut) bool) *shortcutEntry {
	entry := &shortcutEntry{onShortcut: onShortcut}
	entry.Wrapping = fyne.TextWrap(fyne.TextTruncateClip)
	entry.ExtendBaseWidget(entry)
	return entry
}

func (entry *shortcutEntry) TypedShortcut(shortcut fyne.Shortcut) {
	if entry.onShortcut != nil && entry.onShortcut(shortcut) {
		return
	}
	entry.Entry.TypedShortcut(shortcut)
}

func (application *Application) handleShortcut(shortcut fyne.Shortcut) bool {
	switch shortcut.ShortcutName() {
	case newCredentialShortcut.ShortcutName():
		if application.unlocked {
			application.touch()
			application.showCredentialForm(nil)
		}
	case findCredentialShortcut.ShortcutName():
		if application.unlocked && application.search != nil {
			application.expandRailAndSearch()
		}
	case lockVaultShortcut.ShortcutName():
		if application.unlocked {
			application.manualLock()
		}
	default:
		return false
	}
	return true
}
