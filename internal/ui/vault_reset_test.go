package ui

import (
	"errors"
	"testing"
	"time"

	"fyne.io/fyne/v2"
	fynetest "fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/widget"

	"passwordmanager/internal/platform/autolock"
	"passwordmanager/internal/platform/biometrics"
)

// forgottenPasswordLabel is the entry point out of a locked-out vault. The
// tests below assert on the exact label because it is the only affordance a
// user who cannot unlock has left on screen.
const forgottenPasswordLabel = "Forgot your master password?"

type recordingKeyStore struct {
	enrolled       bool
	unenrollCalled bool
}

func (store *recordingKeyStore) Available() bool { return true }

func (store *recordingKeyStore) Enrolled(string) bool { return store.enrolled }

func (store *recordingKeyStore) Enroll(string, []byte) error {
	store.enrolled = true
	return nil
}

func (store *recordingKeyStore) Unlock(string, string) ([]byte, error) {
	return nil, biometrics.ErrAuthenticationFailed
}

func (store *recordingKeyStore) Unenroll(string) error {
	store.unenrollCalled = true
	store.enrolled = false
	return nil
}

func findButton(root fyne.CanvasObject, label string) *widget.Button {
	var found *widget.Button
	walkObjects(root, func(object fyne.CanvasObject) {
		if button, ok := object.(*widget.Button); ok &&
			found == nil && button.Text == label {
			found = button
		}
	})
	return found
}

func newAuthShell(
	t *testing.T,
	service *fakeService,
	firstRun bool,
) (*Application, fyne.App) {
	t.Helper()
	fyneApp := fynetest.NewApp()
	fyneApp.Settings().SetTheme(NewAtelierTheme())
	shell := NewApplication(
		fyneApp,
		NewController(service, &fakeGenerator{}),
		inertClipboard{},
		autolock.New(0, nil),
		firstRun,
		t.TempDir(),
	)
	return shell, fyneApp
}

// TestUnlockScreenOffersAWayOutOfAForgottenPassword covers the defect where a
// user who forgot the master password had no reachable screen at all: the
// unlock screen was the only one, and no password would ever open the vault
// again.
func TestUnlockScreenOffersAWayOutOfAForgottenPassword(t *testing.T) {
	shell, fyneApp := newAuthShell(t, &fakeService{}, false)
	defer fyneApp.Quit()
	defer shell.Shutdown()

	content := shell.window.Content()
	if findButton(content, forgottenPasswordLabel) == nil {
		t.Fatal("unlock screen has no way out of a forgotten password")
	}
	if findButton(content, "Create a new vault instead") != nil {
		t.Fatal("unlock screen offers first-run creation for an existing vault")
	}
}

// TestFirstRunUnlockKeepsDirectCreation guards the pre-existing path: with no
// vault on disk there is nothing to erase, so creation stays a plain choice
// rather than a destructive one.
func TestFirstRunUnlockKeepsDirectCreation(t *testing.T) {
	shell, fyneApp := newAuthShell(t, &fakeService{}, true)
	defer fyneApp.Quit()
	defer shell.Shutdown()

	shell.showUnlock("Locked.")
	content := shell.window.Content()
	if findButton(content, "Create a new vault instead") == nil {
		t.Fatal("first-run unlock screen dropped direct vault creation")
	}
	if findButton(content, forgottenPasswordLabel) != nil {
		t.Fatal("first-run unlock screen offers a reset with nothing to reset")
	}
}

// TestResetScreenErasesNothingWhenAbandoned is the safety property of the
// flow: reaching the reset screen, or leaving it, must never touch the vault.
// Only submitting a new master password does.
func TestResetScreenErasesNothingWhenAbandoned(t *testing.T) {
	service := &fakeService{}
	shell, fyneApp := newAuthShell(t, service, false)
	defer fyneApp.Quit()
	defer shell.Shutdown()

	shell.showResetVault()
	if service.resetCalls != 0 {
		t.Fatalf("opening the reset screen erased the vault (%d calls)",
			service.resetCalls)
	}

	back := findButton(
		shell.window.Content(),
		"Back to unlock — keep the existing vault",
	)
	if back == nil {
		t.Fatal("reset screen has no way back to unlock")
	}
	back.Tapped(&fyne.PointEvent{})

	if service.resetCalls != 0 {
		t.Fatalf("leaving the reset screen erased the vault (%d calls)",
			service.resetCalls)
	}
	if findButton(shell.window.Content(), forgottenPasswordLabel) == nil {
		t.Fatal("back did not return to the unlock screen")
	}
}

// TestResetScreenSubmitCreatesAReplacementVault covers the whole point of the
// flow: after confirming, a new master password produces a usable vault.
func TestResetScreenSubmitCreatesAReplacementVault(t *testing.T) {
	service := &fakeService{}
	shell, fyneApp := newAuthShell(t, service, false)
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

	shell.showResetVault()
	erase := findButton(
		shell.window.Content(),
		"Erase vault and create a new one",
	)
	if erase == nil {
		t.Fatal("reset screen has no erase-and-create action")
	}

	shell.overlayMu.Lock()
	entries := append([]*widget.Entry(nil), shell.screenEntries...)
	shell.overlayMu.Unlock()
	if len(entries) != 2 {
		t.Fatalf("reset screen owns %d secret entries, want 2", len(entries))
	}
	entries[0].SetText("copper-meadow-violin")
	entries[1].SetText("copper-meadow-violin")

	erase.Tapped(&fyne.PointEvent{})
	select {
	case <-completed:
	case <-time.After(5 * time.Second):
		t.Fatal("reset never completed")
	}

	if service.resetCalls != 1 {
		t.Fatalf("service reset calls = %d, want 1", service.resetCalls)
	}
	if string(service.createdPassword) != "copper-meadow-violin" {
		t.Fatalf(
			"reset used password %q",
			string(service.createdPassword),
		)
	}
	if !shell.unlocked {
		t.Fatal("the replacement vault was not left unlocked")
	}
}

// TestResetVaultRejectsInvalidPasswordsBeforeErasing keeps validation ahead of
// destruction: a typo in the confirmation must not cost the user their vault.
func TestResetVaultRejectsInvalidPasswordsBeforeErasing(t *testing.T) {
	tests := []struct {
		name         string
		password     string
		confirmation string
		want         error
	}{
		{
			name:         "confirmation mismatch",
			password:     "long enough password",
			confirmation: "long enough passwore",
			want:         ErrPasswordConfirmation,
		},
		{
			name:         "too short",
			password:     "short",
			confirmation: "short",
			want:         ErrPasswordTooShort,
		},
		{
			name:         "too easy to guess",
			password:     "replacement password",
			confirmation: "replacement password",
			want:         ErrPasswordTooGuessable,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			service := &fakeService{}
			controller := NewController(service, &fakeGenerator{})
			err := controller.ResetVault(test.password, test.confirmation)
			if !errors.Is(err, test.want) {
				t.Fatalf("ResetVault error = %v, want %v", err, test.want)
			}
			if service.resetCalls != 0 {
				t.Fatalf(
					"invalid input still erased the vault (%d calls)",
					service.resetCalls,
				)
			}
		})
	}
}

// TestResetVaultRemovesTheStaleBiometricKey covers the follow-on failure: an
// enrolled Touch ID key opens the erased vault, never the new one, so leaving
// it enrolled would offer an unlock button that always fails.
func TestResetVaultRemovesTheStaleBiometricKey(t *testing.T) {
	service := &fakeService{}
	store := &recordingKeyStore{enrolled: true}
	controller := NewController(service, &fakeGenerator{})
	controller.SetBiometrics(store, "vault-id")

	if err := controller.ResetVault(
		"copper-meadow-violin",
		"copper-meadow-violin",
	); err != nil {
		t.Fatalf("ResetVault: %v", err)
	}
	if !store.unenrollCalled {
		t.Fatal("the stale biometric key survived the reset")
	}
	if controller.BiometricsEnrolled() {
		t.Fatal("biometric unlock is still offered for an erased vault")
	}
}

// TestResetVaultKeepsTheBiometricKeyWhenErasureFails pairs with the test
// above: an enrollment that still matches a vault on disk must not be dropped
// because an unrelated storage failure aborted the reset.
func TestResetVaultKeepsTheBiometricKeyWhenErasureFails(t *testing.T) {
	failure := errors.New("storage unavailable")
	service := &fakeService{resetErr: failure}
	store := &recordingKeyStore{enrolled: true}
	controller := NewController(service, &fakeGenerator{})
	controller.SetBiometrics(store, "vault-id")

	err := controller.ResetVault(
		"copper-meadow-violin",
		"copper-meadow-violin",
	)
	if !errors.Is(err, failure) {
		t.Fatalf("ResetVault error = %v, want %v", err, failure)
	}
	if store.unenrollCalled {
		t.Fatal("a failed reset removed a still-valid biometric key")
	}
}
