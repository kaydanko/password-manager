package ui

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	fynetest "fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/widget"

	"passwordmanager/internal/domain"
)

func newMobileVaultShell(
	t *testing.T,
	credentials []domain.Credential,
) (*Application, *fakeService) {
	t.Helper()
	fyneApp := fynetest.NewApp()
	service := &fakeService{credentials: credentials}
	shell := NewApplicationWithDeviceMode(
		fyneApp,
		NewController(service, &fakeGenerator{password: "generated"}),
		inertClipboard{},
		nil,
		true,
		t.TempDir(),
		DeviceMode{Mobile: true},
	)
	onInterfaceThread(shell, shell.showMain)
	t.Cleanup(func() {
		shell.Shutdown()
		fyneApp.Quit()
	})
	return shell, service
}

func mobileCredentialFixture() []domain.Credential {
	now := time.Now()
	return []domain.Credential{
		{
			ID:        "github",
			Title:     "GitHub",
			Username:  "octocat",
			Password:  "correct horse battery staple",
			URL:       "https://github.com",
			Tags:      []string{"Work"},
			CreatedAt: now,
			UpdatedAt: now,
		},
	}
}

func TestMobileVaultFitsPhoneOrientationsWithoutDesktopChrome(t *testing.T) {
	for _, size := range []fyne.Size{
		fyne.NewSize(360, 640),
		fyne.NewSize(640, 360),
	} {
		t.Run(fmt.Sprintf("%.0fx%.0f", size.Width, size.Height), func(t *testing.T) {
			shell, _ := newMobileVaultShell(t, mobileCredentialFixture())
			onInterfaceThread(shell, func() { shell.window.Resize(size) })

			minimum := shell.window.Content().MinSize()
			if minimum.Width > size.Width || minimum.Height > size.Height {
				t.Fatalf(
					"mobile minimum %v exceeds viewport %v",
					minimum,
					size,
				)
			}
			if shell.sidebarArea != nil {
				t.Fatal("mobile vault unexpectedly created a desktop rail")
			}
			assertNoHorizontalSplit(t, shell.window.Content())

			text := renderedObjectText(shell.window.Content())
			for _, label := range []string{
				"VAULT", "SECURITY", "PREFERENCES", "LOCK",
			} {
				if !strings.Contains(text, label) {
					t.Fatalf("mobile navigation missing %q in %q", label, text)
				}
			}
			if shell.search == nil || shell.mobileCategory == nil {
				t.Fatal("mobile vault is missing search or category controls")
			}
			if !containsButtonText(shell.window.Content(), "Add") ||
				!containsButtonText(shell.window.Content(), "Generator") {
				t.Fatal("mobile vault is missing Add or Generator affordance")
			}
		})
	}
}

func TestMobileVaultSelectionOpensDetailAndBackRestoresSameList(t *testing.T) {
	shell, _ := newMobileVaultShell(t, mobileCredentialFixture())
	list := shell.list

	onInterfaceThread(shell, func() { shell.list.Select(0) })
	if !shell.mobileShowingDetail {
		t.Fatal("selecting a mobile credential did not open its detail page")
	}
	if shell.selectedID != "github" {
		t.Fatalf("selected ID = %q, want github", shell.selectedID)
	}
	if shell.mobileBack == nil || !shell.mobileBack.Visible() {
		t.Fatal("mobile detail does not expose a visible Back action")
	}
	assertNoHorizontalSplit(t, shell.window.Content())

	onInterfaceThread(shell, shell.mobileBack.OnTapped)
	if shell.mobileShowingDetail {
		t.Fatal("Back did not return to the mobile vault list")
	}
	if shell.list != list {
		t.Fatal("Back rebuilt the credential list instead of preserving it")
	}
	if shell.selectedID != "github" {
		t.Fatalf("Back lost the selected credential: %q", shell.selectedID)
	}
	assertNoHorizontalSplit(t, shell.window.Content())

	onInterfaceThread(shell, func() { shell.list.Select(0) })
	if !shell.mobileShowingDetail || shell.mobileBack == nil {
		t.Fatal("retapping the same row after Back did not reopen detail")
	}
}

func TestMobileVaultSearchAndCategoryControlsFilterTheList(t *testing.T) {
	shell, _ := newMobileVaultShell(t, mobileCredentialFixture())
	if len(shell.mobileCategory.Options) != 2 ||
		shell.mobileCategory.Options[1] != "Work" {
		t.Fatalf(
			"mobile category options = %v, want All Items and Work",
			shell.mobileCategory.Options,
		)
	}

	onInterfaceThread(shell, func() { shell.mobileCategory.SetSelected("Work") })
	if shell.activeTag != "Work" || len(shell.credentials) != 1 {
		t.Fatalf(
			"category filter = %q with %d items, want Work with 1",
			shell.activeTag,
			len(shell.credentials),
		)
	}

	onInterfaceThread(shell, func() { shell.search.SetText("Missing") })
	if len(shell.credentials) != 0 {
		t.Fatalf("search results = %d, want 0", len(shell.credentials))
	}
	if shell.mobileShowingDetail {
		t.Fatal("an empty mobile search unexpectedly opened detail")
	}
}

func TestMobileBottomLockRemainsReachable(t *testing.T) {
	shell, service := newMobileVaultShell(t, mobileCredentialFixture())
	locks := 0
	service.onLock = func() { locks++ }

	if shell.mobileLock == nil || !shell.mobileLock.Visible() {
		t.Fatal("mobile bottom navigation does not expose Lock")
	}
	onInterfaceThread(shell, func() { shell.mobileLock.Tapped(nil) })
	if locks != 1 {
		t.Fatalf("manual lock calls = %d, want 1", locks)
	}
	if shell.unlocked {
		t.Fatal("manual lock left the mobile vault unlocked")
	}
}

func TestMobileLockClearsRetainedWidgetsAndCanRebuild(t *testing.T) {
	const (
		uniqueTitle = "NEVER-RETAIN-MOBILE-TITLE"
		uniqueTag   = "NEVER-RETAIN-MOBILE-TAG"
	)
	now := time.Now()
	shell, _ := newMobileVaultShell(t, []domain.Credential{{
		ID:        "unique",
		Title:     uniqueTitle,
		Username:  "owner",
		Password:  "secret",
		Tags:      []string{uniqueTag},
		CreatedAt: now,
		UpdatedAt: now,
	}})

	onInterfaceThread(shell, func() {
		shell.mobileCategory.SetSelected(uniqueTag)
		shell.mobileCategory.Tapped(nil)
	})
	if shell.window.Canvas().Overlays().Top() == nil {
		t.Fatal("category Select did not open its popup for the lock regression")
	}
	oldCategory := shell.mobileCategory
	oldListView := shell.mobileListView
	oldActions := append([]*mobileNavAction(nil), shell.mobileNavActions...)
	onInterfaceThread(shell, func() { shell.list.Select(0) })
	onInterfaceThread(shell, func() { shell.mobileLock.Tapped(nil) })

	if oldCategory.Selected != "" || len(oldCategory.Options) != 0 {
		t.Fatalf(
			"retained category = selected %q options %v, want empty",
			oldCategory.Selected,
			oldCategory.Options,
		)
	}
	if oldCategory.OnChanged != nil || oldCategory.Visible() {
		t.Fatal("locked category Select retained its callback or visible popup host")
	}
	if shell.window.Canvas().Overlays().Top() != nil {
		t.Fatal("category popup overlay survived mobile lock cleanup")
	}
	if retained := renderedObjectText(oldListView); strings.Contains(
		retained, uniqueTitle,
	) || strings.Contains(retained, uniqueTag) {
		t.Fatalf("old mobile list retained vault text after lock: %q", retained)
	}
	for index, action := range oldActions {
		if action.onTapped != nil {
			t.Fatalf("old navigation action %d retained its callback", index)
		}
	}
	if shell.mobileContent != nil || shell.mobileCategory != nil ||
		shell.mobileListView != nil || shell.mobileBack != nil ||
		shell.mobileLock != nil || shell.mobileNavActions != nil ||
		shell.mobileShowingDetail || shell.mobileSelecting ||
		shell.mobileCategoryUpdating {
		t.Fatal("mobile widget or navigation fields survived lock cleanup")
	}

	onInterfaceThread(shell, shell.showMain)
	if shell.mobileCategory == nil || shell.mobileCategory == oldCategory {
		t.Fatal("re-unlock did not build a fresh mobile category control")
	}
	if shell.list == nil || len(shell.mobileNavActions) != 4 {
		t.Fatal("re-unlock did not rebuild the mobile list and navigation")
	}
	onInterfaceThread(shell, func() { shell.list.Select(0) })
	if !shell.mobileShowingDetail || shell.selectedID != "unique" {
		t.Fatal("rebuilt mobile vault cannot reopen credential detail")
	}
}

func TestMobileBottomNavigationUsesWholeFortyEightDPTouchTargets(t *testing.T) {
	shell, _ := newMobileVaultShell(t, mobileCredentialFixture())
	onInterfaceThread(shell, func() {
		shell.window.Resize(fyne.NewSize(360, 640))
	})

	if len(shell.mobileNavActions) != 4 {
		t.Fatalf("mobile navigation actions = %d, want 4", len(shell.mobileNavActions))
	}
	for index, action := range shell.mobileNavActions {
		if action.onTapped == nil {
			t.Errorf("mobile navigation action %d is not tappable", index)
		}
		if minimum := action.MinSize(); minimum.Width < mobileMinimumTouchTarget ||
			minimum.Height < mobileMinimumTouchTarget {
			t.Errorf(
				"mobile action %d minimum = %v, want at least 48x48",
				index,
				minimum,
			)
		}
		if actual := action.Size(); actual.Width < mobileMinimumTouchTarget ||
			actual.Height < mobileMinimumTouchTarget {
			t.Errorf(
				"mobile action %d laid out at %v, want at least 48x48",
				index,
				actual,
			)
		}
	}
}

func TestMobileBackAndDetailActionsUseFortyEightDPTouchTargets(t *testing.T) {
	for _, size := range []fyne.Size{
		fyne.NewSize(360, 640),
		fyne.NewSize(640, 360),
	} {
		t.Run(fmt.Sprintf("%.0fx%.0f", size.Width, size.Height), func(t *testing.T) {
			shell, _ := newMobileVaultShell(t, mobileCredentialFixture())
			onInterfaceThread(shell, func() {
				shell.window.Resize(size)
				shell.list.Select(0)
				shell.window.Content().Refresh()
			})

			if shell.mobileBack == nil {
				t.Fatal("mobile detail is missing Back")
			}
			assertMobileButtonTouchTarget(t, "Back", shell.mobileBack)
			if len(shell.mobileDetailButtons) != 6 {
				t.Fatalf(
					"mobile detail actions = %d, want edit/delete and four field actions",
					len(shell.mobileDetailButtons),
				)
			}
			for index, button := range shell.mobileDetailButtons {
				assertMobileButtonTouchTarget(
					t,
					fmt.Sprintf("detail action %d", index),
					button,
				)
			}
		})
	}
}

func TestMobileMissingSelectionDismissesStaleDetail(t *testing.T) {
	now := time.Now()
	credentials := []domain.Credential{
		{
			ID: "alpha", Title: "Alpha", Password: "alpha-secret",
			CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "beta", Title: "Beta", Password: "beta-secret",
			CreatedAt: now, UpdatedAt: now,
		},
	}
	for _, test := range []struct {
		name   string
		remove func(*Application, *fakeService)
	}{
		{
			name: "filter",
			remove: func(shell *Application, _ *fakeService) {
				shell.search.SetText("Beta")
			},
		},
		{
			name: "delete",
			remove: func(shell *Application, service *fakeService) {
				service.credentials = service.credentials[1:]
				shell.refreshCredentials()
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			shell, service := newMobileVaultShell(t, credentials)
			onInterfaceThread(shell, func() { shell.list.Select(0) })
			oldButtons := append(
				[]*widget.Button(nil), shell.mobileDetailButtons...,
			)

			onInterfaceThread(shell, func() { test.remove(shell, service) })
			if shell.mobileShowingDetail || shell.mobileBack != nil {
				t.Fatal("missing selection left stale mobile detail visible")
			}
			if shell.selectedID != "" {
				t.Fatalf("missing selection retained ID %q", shell.selectedID)
			}
			if len(shell.mobileDetailButtons) != 0 {
				t.Fatal("missing selection retained mobile detail actions")
			}
			for index, button := range oldButtons {
				if button.OnTapped != nil {
					t.Fatalf("stale detail action %d retained its callback", index)
				}
			}
		})
	}
}

func assertMobileButtonTouchTarget(
	t *testing.T,
	name string,
	button *widget.Button,
) {
	t.Helper()
	if _, ok := any(button).(fyne.Tappable); !ok {
		t.Fatalf("%s is not tappable", name)
	}
	if actual := button.Size(); actual.Width < mobileMinimumTouchTarget ||
		actual.Height < mobileMinimumTouchTarget {
		t.Fatalf("%s actual = %v, want at least 48x48", name, actual)
	}
}

func assertNoHorizontalSplit(t *testing.T, root fyne.CanvasObject) {
	t.Helper()
	walkObjects(root, func(object fyne.CanvasObject) {
		if split, ok := object.(*container.Split); ok && split.Horizontal {
			t.Error("mobile shell contains a horizontal split")
		}
	})
}

func containsButtonText(root fyne.CanvasObject, text string) bool {
	found := false
	walkObjects(root, func(object fyne.CanvasObject) {
		if button, ok := object.(*widget.Button); ok && button.Text == text {
			found = true
		}
	})
	return found
}
