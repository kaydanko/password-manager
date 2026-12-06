package ui

import (
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/driver/desktop"
	fynetest "fyne.io/fyne/v2/test"

	"passwordmanager/internal/platform/autolock"
)

func TestLockShortcutWorksWhileSearchIsFocused(t *testing.T) {
	shell := newShortcutShell(t)
	shell.expandRailAndSearch()

	focused, ok := shell.window.Canvas().Focused().(fyne.Shortcutable)
	if !ok {
		t.Fatalf(
			"focused search field %T does not accept shortcuts",
			shell.window.Canvas().Focused(),
		)
	}
	focused.TypedShortcut(&desktop.CustomShortcut{
		KeyName:  fyne.KeyL,
		Modifier: fyne.KeyModifierShortcutDefault,
	})

	if shell.unlocked {
		t.Fatal("lock shortcut did not lock while search was focused")
	}
}

func TestFindShortcutExpandsRailWhileSearchHandlesShortcuts(t *testing.T) {
	shell := newShortcutShell(t)
	shell.setRailCollapsed(true, false)

	shell.search.TypedShortcut(&desktop.CustomShortcut{
		KeyName:  fyne.KeyF,
		Modifier: fyne.KeyModifierShortcutDefault,
	})

	if shell.RailCollapsed() {
		t.Fatal("find shortcut did not expand the rail")
	}
	if focused := shell.window.Canvas().Focused(); focused != shell.search {
		t.Fatalf("find shortcut focused %T rather than the search field", focused)
	}
}

func newShortcutShell(t *testing.T) *Application {
	t.Helper()
	fyneApp := fynetest.NewApp()
	fyneApp.Settings().SetTheme(NewAtelierTheme())
	shell := NewApplication(
		fyneApp,
		NewController(&fakeService{}, &fakeGenerator{}),
		inertClipboard{},
		autolock.New(0, nil),
		false,
		t.TempDir(),
	)
	t.Cleanup(func() {
		shell.Shutdown()
		fyneApp.Quit()
	})

	shell.unlocked = true
	shell.showMain()
	return shell
}
