package ui

import (
	"testing"

	"fyne.io/fyne/v2/canvas"
	fynetest "fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/widget"

	"passwordmanager/internal/domain"
	"passwordmanager/internal/platform/autolock"
)

// The redesign renders vault content into objects the original lock path did
// not know about: canvas text for the avatar glyphs, and re-flowing rich text
// for everything that has to survive being narrower than its content — record
// titles, list rows, field values. These tests cover both surfaces directly:
// anything a credential is written into has to be emptied when the vault locks,
// or the screen keeps showing it.

func newSecretsShell(t *testing.T) (*Application, func()) {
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
					Password: "secret-password",
					URL:      "https://example.com",
					Notes:    "private note",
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
	return shell, func() {
		shell.Shutdown()
		fyneApp.Quit()
	}
}

// TestLockClearsCanvasTextSecrets is the guarantee that the new rendering path
// did not open a hole in the old one.
func TestLockClearsCanvasTextSecrets(t *testing.T) {
	shell, cleanup := newSecretsShell(t)
	defer cleanup()

	shell.overlayMu.Lock()
	texts := append([]*canvas.Text(nil), shell.screenTexts...)
	shell.overlayMu.Unlock()

	if len(texts) == 0 {
		t.Fatal(
			"the unlocked vault registered no canvas text as secret-bearing, " +
				"so this test would pass without proving anything",
		)
	}
	populated := 0
	for _, text := range texts {
		if text != nil && text.Text != "" {
			populated++
		}
	}
	if populated == 0 {
		t.Fatal("no registered canvas text was populated before the lock")
	}

	shell.LockForSecurity("Security lock")

	for _, text := range texts {
		if text != nil && text.Text != "" {
			t.Fatalf(
				"canvas text still reads %q after the vault locked",
				text.Text,
			)
		}
	}
}

// TestLockClearsFlowingTextSecrets is the same guarantee for the text that
// re-flows. Those objects took over the record title, the list rows, and every
// field value in the detail pane, which is most of what a vault holds.
func TestLockClearsFlowingTextSecrets(t *testing.T) {
	shell, cleanup := newSecretsShell(t)
	defer cleanup()

	shell.overlayMu.Lock()
	flows := append([]*widget.RichText(nil), shell.screenFlows...)
	shell.overlayMu.Unlock()

	if len(flows) == 0 {
		t.Fatal(
			"the unlocked vault registered no flowing text as secret-bearing, " +
				"so this test would pass without proving anything",
		)
	}
	populated := 0
	for _, flow := range flows {
		if flowValue(flow) != "" {
			populated++
		}
	}
	if populated == 0 {
		t.Fatal("no registered flowing text was populated before the lock")
	}

	shell.LockForSecurity("Security lock")

	for _, flow := range flows {
		if value := flowValue(flow); value != "" {
			t.Fatalf(
				"flowing text still reads %q after the vault locked",
				value,
			)
		}
	}
}

func flowValue(flow *widget.RichText) string {
	if flow == nil || len(flow.Segments) == 0 {
		return ""
	}
	segment, ok := flow.Segments[0].(*widget.TextSegment)
	if !ok {
		return ""
	}
	return segment.Text
}

// TestLockClearsRailCategories covers the other content the redesign put on
// screen: the rail's category names are the user's own tags, so they are vault
// data and must not survive a lock either.
func TestLockClearsRailCategories(t *testing.T) {
	shell, cleanup := newSecretsShell(t)
	defer cleanup()

	if len(shell.tagCounts) == 0 {
		t.Fatal("the rail listed no categories, so nothing is under test")
	}

	shell.LockForSecurity("Security lock")

	if shell.tagCounts != nil {
		t.Fatalf(
			"rail still holds %d categories after the lock",
			len(shell.tagCounts),
		)
	}
	if shell.reusedIDs != nil {
		t.Error("derived reuse map survived the lock")
	}
	if shell.health != (VaultHealth{}) {
		t.Errorf("vault health %+v survived the lock", shell.health)
	}
}

// TestSecuritySectionRendersFromRealVaultData checks that the dashboard is
// wired to the vault rather than to constants, which is the whole reason the
// design's sample numbers were not copied across.
func TestSecuritySectionRendersFromRealVaultData(t *testing.T) {
	shell, cleanup := newSecretsShell(t)
	defer cleanup()

	if shell.health.Total != 1 {
		t.Fatalf("health total = %d, want 1", shell.health.Total)
	}

	shell.showSecuritySection()
	if shell.section != sectionSecurity {
		t.Fatalf("section = %q, want %q", shell.section, sectionSecurity)
	}
	if got := len(shell.contentArea.Objects); got != 1 {
		t.Fatalf("content area holds %d objects, want 1", got)
	}

	// The "Review" links have to lead back to a list narrowed to what they
	// counted, otherwise they are decoration.
	shell.reviewHealthFilter(filterWeak)
	if shell.section != sectionVault {
		t.Fatalf("review did not return to the vault list")
	}
	if shell.healthFilter != filterWeak {
		t.Fatalf("health filter = %q, want %q", shell.healthFilter, filterWeak)
	}
	if len(shell.credentials) != 0 {
		t.Fatalf(
			"weak filter matched %d records, but the fixture's password is "+
				"not weak",
			len(shell.credentials),
		)
	}

	// Choosing a category is how the user leaves a review.
	shell.selectCategory("")
	if shell.healthFilter != filterNone {
		t.Fatalf("health filter survived a category change")
	}
	if len(shell.credentials) != 1 {
		t.Fatalf("list shows %d records, want 1", len(shell.credentials))
	}
}
