package ui

import (
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	fynetest "fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/widget"
)

func newMobileAuthShell(t *testing.T) *Application {
	t.Helper()
	fyneApp := fynetest.NewApp()
	fyneApp.Settings().SetTheme(NewAtelierTheme())
	shell := NewApplicationWithDeviceMode(
		fyneApp,
		NewController(&fakeService{}, &fakeGenerator{}),
		inertClipboard{},
		nil,
		false,
		t.TempDir(),
		DeviceMode{Mobile: true},
	)
	t.Cleanup(func() {
		shell.Shutdown()
		fyneApp.Quit()
	})
	return shell
}

func findMobileAuthAction(
	root fyne.CanvasObject,
	label string,
) fyne.CanvasObject {
	var found fyne.CanvasObject
	walkObjects(root, func(object fyne.CanvasObject) {
		if found != nil {
			return
		}
		switch action := object.(type) {
		case *gradientButton:
			if action.text == label {
				found = action
			}
		case *widget.Button:
			if action.Text == label {
				found = action
			}
		}
	})
	return found
}

func mobileAuthScroll(t *testing.T, root fyne.CanvasObject) *container.Scroll {
	t.Helper()
	scroll := findScroll(root)
	if scroll == nil {
		t.Fatal("mobile authentication screen has no vertical scroll surface")
	}
	if scroll.Direction != container.ScrollVerticalOnly {
		t.Fatalf("auth scroll direction = %v, want vertical only", scroll.Direction)
	}
	return scroll
}

func TestMobileAuthScreensFitPortraitAndLandscape(t *testing.T) {
	screens := []struct {
		name        string
		show        func(*Application)
		entries     int
		actionLabel string
	}{
		{
			name:        "unlock",
			show:        func(shell *Application) { shell.showUnlock("Locked.") },
			entries:     1,
			actionLabel: "Unlock Vault",
		},
		{
			name:        "create",
			show:        func(shell *Application) { shell.showCreateVault() },
			entries:     2,
			actionLabel: "Create encrypted vault",
		},
		{
			name:        "reset",
			show:        func(shell *Application) { shell.showResetVault() },
			entries:     2,
			actionLabel: "Erase and create new vault",
		},
	}
	viewports := []struct {
		name string
		size fyne.Size
	}{
		{name: "portrait", size: fyne.NewSize(320, 640)},
		{name: "split-screen", size: fyne.NewSize(300, 480)},
		{name: "narrow-landscape", size: fyne.NewSize(480, 280)},
	}

	for _, screen := range screens {
		for _, viewport := range viewports {
			t.Run(screen.name+"/"+viewport.name, func(t *testing.T) {
				shell := newMobileAuthShell(t)
				screen.show(shell)
				shell.window.Resize(viewport.size)
				root := shell.window.Content()
				root.Resize(viewport.size)

				minimum := root.MinSize()
				if minimum.Width > viewport.size.Width ||
					minimum.Height > viewport.size.Height {
					t.Fatalf(
						"screen minimum %v exceeds %s viewport %v",
						minimum,
						viewport.name,
						viewport.size,
					)
				}

				scroll := mobileAuthScroll(t, root)
				if width := scroll.Content.MinSize().Width; width > mobileAuthColumnWidth {
					t.Fatalf(
						"auth column is %.0fpx wide, mobile budget is %dpx",
						width,
						mobileAuthColumnWidth,
					)
				}

				shell.overlayMu.Lock()
				entries := append([]*widget.Entry(nil), shell.screenEntries...)
				shell.overlayMu.Unlock()
				if len(entries) != screen.entries {
					t.Fatalf("screen owns %d entries, want %d", len(entries), screen.entries)
				}
				for index, entry := range entries {
					if !entry.Visible() || entry.Size().IsZero() {
						t.Fatalf("entry %d is not laid out and visible", index)
					}
					if entry.Size().Width > mobileAuthColumnWidth {
						t.Fatalf(
							"entry %d is %.0fpx wide, mobile budget is %dpx",
							index,
							entry.Size().Width,
							mobileAuthColumnWidth,
						)
					}
				}

				action := findMobileAuthAction(root, screen.actionLabel)
				if action == nil {
					t.Fatalf("missing primary action %q", screen.actionLabel)
				}
				if !action.Visible() || action.Size().IsZero() {
					t.Fatalf("primary action %q is not laid out and visible", screen.actionLabel)
				}
				if action.Size().Width > mobileAuthColumnWidth {
					t.Fatalf(
						"primary action %q is %.0fpx wide, mobile budget is %dpx",
						screen.actionLabel,
						action.Size().Width,
						mobileAuthColumnWidth,
					)
				}

				if viewport.name == "narrow-landscape" {
					if scroll.Content.MinSize().Height <= scroll.Size().Height {
						t.Fatalf(
							"%s content height %.0f does not exercise the %.0fpx viewport",
							screen.name,
							scroll.Content.MinSize().Height,
							scroll.Size().Height,
						)
					}
					scroll.ScrollToTop()
					scroll.ScrollToBottom()
					if scroll.Offset.Y <= 0 {
						t.Fatalf(
							"%s screen cannot reach controls below the landscape/keyboard viewport",
							screen.name,
						)
					}
				}
			})
		}
	}
}

func TestMobileUnlockPastesMasterPasswordFromClipboard(t *testing.T) {
	shell := newMobileAuthShell(t)
	shell.app.Clipboard().SetContent("generated-master-password")
	shell.showUnlock("Locked.")

	shell.overlayMu.Lock()
	entries := append([]*widget.Entry(nil), shell.screenEntries...)
	shell.overlayMu.Unlock()
	if len(entries) != 1 {
		t.Fatalf("unlock owns %d entries, want 1", len(entries))
	}
	if entries[0].Text != "" {
		t.Fatalf("password was read before an explicit paste action: %q", entries[0].Text)
	}

	action, ok := findMobileAuthAction(
		shell.window.Content(),
		"Paste password",
	).(*widget.Button)
	if !ok {
		t.Fatal("mobile unlock is missing the Paste password action")
	}
	action.Tapped(nil)

	if entries[0].Text != "generated-master-password" {
		t.Fatalf("pasted password = %q, want clipboard content", entries[0].Text)
	}
	if size := action.Size(); size.Height < mobileMinimumTouchTarget {
		t.Fatalf(
			"paste action height %.0f is below the %ddp mobile target",
			size.Height,
			mobileMinimumTouchTarget,
		)
	}
}

func TestDesktopAuthenticationKeepsItsEstablishedWidths(t *testing.T) {
	shell, fyneApp := newAuthShell(t, &fakeService{}, false)
	defer fyneApp.Quit()
	defer shell.Shutdown()

	if got := shell.authContentWidth(authColumnWidth); got != authColumnWidth {
		t.Fatalf("desktop unlock width = %.0f, want %d", got, authColumnWidth)
	}
	if got := shell.authContentWidth(setupColumnWidth); got != setupColumnWidth {
		t.Fatalf("desktop setup width = %.0f, want %d", got, setupColumnWidth)
	}
	shell.showUnlock("Locked.")
	if paste := findMobileAuthAction(
		shell.window.Content(),
		"Paste password",
	); paste != nil {
		t.Fatal("desktop unlock unexpectedly contains the mobile paste action")
	}
}
