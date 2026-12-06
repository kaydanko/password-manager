package ui

import (
	"runtime"
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	fynetest "fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/theme"

	"passwordmanager/internal/domain"
	"passwordmanager/internal/platform/autolock"
)

func newRailShell(t *testing.T) (*Application, fyne.App, func()) {
	t.Helper()
	fyneApp := fynetest.NewApp()
	fyneApp.Settings().SetTheme(NewAtelierTheme())
	shell := NewApplication(
		fyneApp,
		NewController(&fakeService{
			credentials: []domain.Credential{
				{
					ID:       "one",
					Title:    "Primary account",
					Username: "owner@example.com",
					Password: "Correct-Horse-Battery-Staple-42!",
					Tags:     []string{"Work"},
				},
			},
		}, &fakeGenerator{}),
		inertClipboard{},
		autolock.New(0, nil),
		false,
		t.TempDir(),
	)
	shell.unlocked = true
	shell.showMain()
	return shell, fyneApp, func() {
		shell.Shutdown()
		fyneApp.Quit()
	}
}

type recordingIconSetter struct {
	icon fyne.Resource
}

func (setter *recordingIconSetter) SetIcon(icon fyne.Resource) {
	setter.icon = icon
}

func TestApplicationUsesProductMarkAsWindowIcon(t *testing.T) {
	target := &recordingIconSetter{}
	setProductIcon(target)

	expected := productIconFor(runtime.GOOS)
	if target.icon == nil || target.icon.Name() != expected.Name() {
		t.Fatalf("window icon is %v rather than %v", target.icon, expected)
	}
}

// TestRailStartsCollapsedUntilTheUserOpensIt protects the default: the vault
// gets the screen width, and resizing the window cannot silently undo that
// choice.
func TestRailStartsCollapsedUntilTheUserOpensIt(t *testing.T) {
	shell, _, cleanup := newRailShell(t)
	defer cleanup()

	if !shell.RailCollapsed() {
		t.Fatal("rail did not start collapsed")
	}
	if shell.RailAutomatic() {
		t.Fatal("default rail still follows the window width")
	}

	shell.window.Resize(fyne.NewSize(railAutoBreakpoint+400, 700))
	if !shell.RailCollapsed() {
		t.Fatal("widening the window opened the default collapsed rail")
	}

	shell.ToggleRail()
	if shell.RailCollapsed() {
		t.Fatal("the toggle did not open the collapsed rail")
	}
	if shell.RailAutomatic() {
		t.Fatal("opening the rail unexpectedly restored automatic mode")
	}

	shell.window.Resize(fyne.NewSize(railAutoBreakpoint-300, 700))
	if shell.RailCollapsed() {
		t.Fatal("narrowing the window closed a rail the user had opened")
	}
}

// TestRailModeSurvivesRestart covers the persistence half of "only the
// user-controlled trigger is kept": a manual choice has to still be the app's
// state the next time it starts, or the automatic behaviour quietly comes back.
func TestRailModeSurvivesRestart(t *testing.T) {
	shell, fyneApp, cleanup := newRailShell(t)
	shell.ToggleRail()
	if shell.railCollapsed || !shell.railManual {
		t.Fatal("toggle did not record a manual expansion")
	}
	cleanup()

	restarted := NewApplication(
		fyneApp,
		NewController(&fakeService{}, &fakeGenerator{}),
		inertClipboard{},
		autolock.New(0, nil),
		false,
		t.TempDir(),
	)
	defer restarted.Shutdown()

	if restarted.RailCollapsed() {
		t.Fatal("a manually expanded rail came back collapsed after a restart")
	}
	if restarted.RailAutomatic() {
		t.Fatal("the automatic behaviour came back after a restart")
	}
}

// TestCollapsedRailNarrowsTheColumn checks the thing the feature is for: the
// width actually goes to the content.
func TestCollapsedRailNarrowsTheColumn(t *testing.T) {
	shell, _, cleanup := newRailShell(t)
	defer cleanup()

	if got := shell.railSizer.MinSize().Width; got != railWidthCollapsed {
		t.Fatalf(
			"collapsed rail is %.0fpx wide, want %d",
			got,
			railWidthCollapsed,
		)
	}
	collapsed := shell.window.Content().MinSize().Width

	shell.ToggleRail()
	if got := shell.railSizer.MinSize().Width; got != railWidthExpanded {
		t.Fatalf("open rail is %.0fpx wide, want %d", got, railWidthExpanded)
	}
	if expanded := shell.window.Content().MinSize().Width; expanded <=
		collapsed {
		t.Fatalf(
			"opening the rail did not raise the window minimum: %.0f then "+
				"%.0f",
			collapsed,
			expanded,
		)
	}
}

// TestSidebarBrandMarkKeepsItsSize prevents the rail toggle from making the
// product mark visibly jump between two sizes.
func TestSidebarBrandMarkKeepsItsSize(t *testing.T) {
	shell, _, cleanup := newRailShell(t)
	defer cleanup()

	collapsed := sidebarBrandMarkSize(t, shell.sidebarArea)
	shell.ToggleRail()
	expanded := sidebarBrandMarkSize(t, shell.sidebarArea)

	if collapsed != expanded {
		t.Fatalf(
			"sidebar logo changed size from %v to %v when the rail expanded",
			collapsed,
			expanded,
		)
	}
}

// TestSidebarBrandMarkKeepsItsPosition prevents the wider header row from
// moving the product mark down when the rail expands.
func TestSidebarBrandMarkKeepsItsPosition(t *testing.T) {
	shell, _, cleanup := newRailShell(t)
	defer cleanup()

	shell.sidebarArea.Resize(fyne.NewSize(railWidthCollapsed, 720))
	collapsed := sidebarBrandMarkPosition(t, shell.sidebarArea)

	shell.ToggleRail()
	shell.sidebarArea.Resize(fyne.NewSize(railWidthExpanded, 720))
	expanded := sidebarBrandMarkPosition(t, shell.sidebarArea)

	if collapsed != expanded {
		t.Fatalf(
			"sidebar logo moved from %v to %v when the rail expanded",
			collapsed,
			expanded,
		)
	}
}

func sidebarBrandMarkSize(
	t *testing.T,
	root fyne.CanvasObject,
) fyne.Size {
	t.Helper()
	var size fyne.Size
	walkObjects(root, func(object fyne.CanvasObject) {
		image, ok := object.(*canvas.Image)
		if !ok || image.Resource == nil ||
			image.Resource.Name() != logoMark.Name() {
			return
		}
		size = image.Size()
	})
	if size.IsZero() {
		t.Fatal("sidebar has no product mark")
	}
	return size
}

func sidebarBrandMarkPosition(
	t *testing.T,
	root fyne.CanvasObject,
) fyne.Position {
	t.Helper()
	var position fyne.Position
	found := false
	walkObjectPositions(
		root,
		fyne.NewPos(0, 0),
		func(object fyne.CanvasObject, absolute fyne.Position) {
			image, ok := object.(*canvas.Image)
			if !ok || image.Resource == nil ||
				image.Resource.Name() != logoMark.Name() {
				return
			}
			position = absolute
			found = true
		},
	)
	if !found {
		t.Fatal("sidebar has no product mark")
	}
	return position
}

func walkObjectPositions(
	object fyne.CanvasObject,
	parent fyne.Position,
	visit func(fyne.CanvasObject, fyne.Position),
) {
	position := object.Position()
	absolute := fyne.NewPos(
		parent.X+position.X,
		parent.Y+position.Y,
	)
	visit(object, absolute)

	container, ok := object.(*fyne.Container)
	if !ok {
		return
	}
	for _, child := range container.Objects {
		walkObjectPositions(child, absolute, visit)
	}
}

// TestCollapsedRailKeepsEveryDestination guards against the icon column quietly
// losing a way in. Everything the open rail can reach has to still be reachable.
func TestCollapsedRailKeepsEveryDestination(t *testing.T) {
	shell, _, cleanup := newRailShell(t)
	defer cleanup()

	icons := 0
	walkObjects(shell.sidebarArea, func(object fyne.CanvasObject) {
		if _, ok := object.(*sidebarIcon); ok {
			icons++
		}
	})
	// Expand, search, categories, security, preferences.
	if icons < 5 {
		t.Fatalf(
			"collapsed rail offers %d icon destinations, want at least 5",
			icons,
		)
	}

	found := false
	walkObjects(shell.sidebarArea, func(object fyne.CanvasObject) {
		if button, ok := object.(*gradientButton); ok && button.iconOnly {
			found = true
		}
	})
	if !found {
		t.Fatal("collapsed rail has no New Item action")
	}
}

// TestCollapsedAllItemsReturnsToTheVault covers the icon's actual promise:
// from another section, tapping All Items must show the password list directly.
func TestCollapsedAllItemsReturnsToTheVault(t *testing.T) {
	shell, _, cleanup := newRailShell(t)
	defer cleanup()

	shell.showSecuritySection()
	if shell.section != sectionSecurity {
		t.Fatal("the setup did not leave the vault section")
	}

	var allItems *sidebarIcon
	walkObjects(shell.sidebarArea, func(object fyne.CanvasObject) {
		icon, ok := object.(*sidebarIcon)
		if ok && icon.resource.Name() == theme.ListIcon().Name() {
			allItems = icon
		}
	})
	if allItems == nil {
		t.Fatal("collapsed rail has no All Items icon")
	}

	allItems.Tapped(&fyne.PointEvent{})

	if shell.section != sectionVault {
		t.Fatal("All Items did not return to the password list")
	}
	if shell.activeTag != "" || shell.healthFilter != filterNone {
		t.Fatal("All Items left a category or health filter active")
	}
}

// TestSearchIconOpensTheRail covers the trap in hiding a text field behind an
// icon: the field the icon stands for has to be back on screen before it can
// take focus.
func TestSearchIconOpensTheRail(t *testing.T) {
	shell, _, cleanup := newRailShell(t)
	defer cleanup()

	if !shell.RailCollapsed() {
		t.Fatal("the rail did not start collapsed, so the search icon is hidden")
	}

	shell.expandRailAndSearch()
	if shell.RailCollapsed() {
		t.Fatal("the search icon did not open the rail it lives in")
	}
	if focused := shell.window.Canvas().Focused(); focused != shell.search {
		t.Fatalf("focus went to %T rather than the search field", focused)
	}
	if shell.RailAutomatic() {
		t.Fatal("opening search unexpectedly restored automatic width mode")
	}
}

// TestSearchingFromSecurityReturnsToTheVault keeps the global search field
// honest: as soon as it has a query, the results list must be the screen the
// user sees rather than being refreshed invisibly behind the security page.
func TestSearchingFromSecurityReturnsToTheVault(t *testing.T) {
	shell, _, cleanup := newRailShell(t)
	defer cleanup()

	shell.showSecuritySection()
	shell.activeTag = "Work"
	shell.healthFilter = filterWeak

	shell.search.SetText("Primary account")

	if shell.section != sectionVault {
		t.Fatalf("search left the visible section at %q", shell.section)
	}
	if shell.activeTag != "" || shell.healthFilter != filterNone {
		t.Fatalf(
			"search kept hidden filters: category=%q health=%q",
			shell.activeTag,
			shell.healthFilter,
		)
	}
	if len(shell.credentials) != 1 ||
		shell.credentials[0].Title != "Primary account" {
		t.Fatalf("search results were not shown immediately: %#v", shell.credentials)
	}
}

// TestLockClosesTheCategoryFlyout covers a hole the collapsed rail opens: its
// category menu lists the user's own tags, and it lives in a canvas overlay that
// the dialog bookkeeping knows nothing about.
func TestLockClosesTheCategoryFlyout(t *testing.T) {
	shell, _, cleanup := newRailShell(t)
	defer cleanup()

	shell.showCategoryMenu(shell.sidebarArea)
	if shell.railMenu == nil {
		t.Fatal("the category flyout did not open, so nothing is under test")
	}
	menu := shell.railMenu

	shell.LockForSecurity("Security lock")

	if shell.railMenu != nil {
		t.Fatal("the category flyout survived the lock")
	}
	if menu.Visible() {
		t.Fatal("the category flyout is still on screen after the lock")
	}
}

func TestExpandedRailMovesVaultIdentityIntoTheHeader(t *testing.T) {
	shell, _, cleanup := newRailShell(t)
	defer cleanup()

	shell.ToggleRail()
	counts := make(map[string]int)
	walkObjects(shell.sidebarArea, func(object fyne.CanvasObject) {
		if text, ok := object.(*canvas.Text); ok {
			counts[text.Text]++
		}
	})

	if counts["Vaultic"] != 0 {
		t.Fatal("expanded rail still shows the Vaultic wordmark")
	}
	if counts["Categories"] != 0 {
		t.Fatal("expanded rail still shows the redundant Categories heading")
	}
	if counts["Local vault"] != 1 {
		t.Fatalf(
			"expanded rail shows Local vault %d times, want it once in the header",
			counts["Local vault"],
		)
	}
	if counts["Offline · this device only"] != 1 {
		t.Fatalf(
			"expanded rail shows the offline note %d times, want it once in the header",
			counts["Offline · this device only"],
		)
	}
}
