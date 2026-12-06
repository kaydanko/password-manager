package ui

import (
	"strings"
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/widget"
)

func createScreenMasterEntry(t *testing.T, shell *Application) *widget.Entry {
	t.Helper()
	shell.overlayMu.Lock()
	entries := append([]*widget.Entry(nil), shell.screenEntries...)
	shell.overlayMu.Unlock()
	if len(entries) != 2 {
		t.Fatalf("create screen owns %d secret entries, want 2", len(entries))
	}
	return entries[0]
}

func TestCreateScreenGradesTheMasterPasswordWhileTyping(t *testing.T) {
	shell, fyneApp := newAuthShell(t, &fakeService{}, true)
	defer fyneApp.Quit()
	defer shell.Shutdown()

	shell.showCreateVault()
	master := createScreenMasterEntry(t, shell)
	hints := []string{strengthHintRefused, strengthHintWeak, strengthHintStrong}
	for _, test := range []struct {
		password string
		want     string
	}{
		{password: "password1234", want: strengthHintRefused},
		{password: "calm alternate password", want: strengthHintWeak},
		{password: "lantern-quarry-velvet", want: strengthHintStrong},
		{password: "", want: ""},
	} {
		master.SetText(test.password)
		text := renderedObjectText(shell.window.Content())
		for _, hint := range hints {
			if shown := strings.Contains(text, hint); shown != (hint == test.want) {
				t.Fatalf("%q: hint %q shown = %v", test.password, hint, shown)
			}
		}
	}
}

func TestCreateScreenRefusesAGuessablePasswordBeforeTheService(t *testing.T) {
	service := &fakeService{}
	shell, fyneApp := newAuthShell(t, service, true)
	defer fyneApp.Quit()
	defer shell.Shutdown()
	completed := make(chan struct{}, 1)
	shell.dispatch = func(callback func()) {
		callback()
		select {
		case completed <- struct{}{}:
		default:
		}
	}

	shell.showCreateVault()
	shell.overlayMu.Lock()
	entries := append([]*widget.Entry(nil), shell.screenEntries...)
	shell.overlayMu.Unlock()
	if len(entries) != 2 {
		t.Fatalf("create screen owns %d secret entries, want 2", len(entries))
	}
	for _, entry := range entries {
		entry.SetText("password1234")
	}
	create, ok := findMobileAuthAction(
		shell.window.Content(),
		"Create encrypted vault",
	).(fyne.Tappable)
	if !ok {
		t.Fatal("create screen has no create action")
	}
	create.Tapped(&fyne.PointEvent{})
	<-completed

	if service.createdPassword != nil {
		t.Fatal("a guessable master password reached the service")
	}
	text := renderedObjectText(shell.window.Content())
	if !strings.Contains(text, "Choose a harder master password.") {
		t.Fatalf("the refusal is not shown on the create screen:\n%s", text)
	}
	if !strings.Contains(text, strengthHintRefused) {
		t.Fatalf("the hint no longer explains the refusal:\n%s", text)
	}
}
