package ui

import (
	"sync"
	"testing"
	"time"

	fynetest "fyne.io/fyne/v2/test"

	"passwordmanager/internal/platform/autolock"
	"passwordmanager/internal/platform/biometrics"
)

// countingKeyStore reports an enrolled key and counts the checks made against
// it. Every check fails, which is also the path a cancelled Touch ID prompt
// takes, so the screen has to survive it.
type countingKeyStore struct {
	mu     sync.Mutex
	checks int
}

func (store *countingKeyStore) Available() bool      { return true }
func (store *countingKeyStore) Enrolled(string) bool { return true }

func (store *countingKeyStore) Enroll(string, []byte) error { return nil }

func (store *countingKeyStore) Unlock(string, string) ([]byte, error) {
	store.mu.Lock()
	store.checks++
	store.mu.Unlock()
	return nil, biometrics.ErrAuthenticationFailed
}

func (store *countingKeyStore) Unenroll(string) error { return nil }

func (store *countingKeyStore) count() int {
	store.mu.Lock()
	defer store.mu.Unlock()
	return store.checks
}

func newEnrolledShell(
	t *testing.T,
	store biometrics.KeyStore,
) (*Application, func()) {
	t.Helper()
	fyneApp := fynetest.NewApp()
	fyneApp.Settings().SetTheme(NewAtelierTheme())
	controller := NewController(&fakeService{}, &fakeGenerator{})
	controller.SetBiometrics(store, "vault-id")
	shell := NewApplication(
		fyneApp,
		controller,
		inertClipboard{},
		autolock.New(0, nil),
		false,
		t.TempDir(),
	)
	// The launch prompt, the job it starts, and the teardown all mutate the
	// same widgets, and in the real app all three arrive on Fyne's single UI
	// thread. A dispatch that simply called through would let them run at once
	// and prove nothing about the app, so this stands in for that thread: one
	// goroutine draining one queue.
	queue := make(chan func(), 8)
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		for callback := range queue {
			callback()
		}
	}()
	shell.dispatch = func(callback func()) { queue <- callback }

	return shell, func() {
		onInterfaceThread(shell, shell.Shutdown)
		close(queue)
		<-drained
		fyneApp.Quit()
	}
}

// onInterfaceThread runs work on the shell's stand-in UI thread and waits for
// it, so a test never drives a screen while a dispatched job is driving the
// same one.
func onInterfaceThread(shell *Application, work func()) {
	done := make(chan struct{})
	shell.dispatch(func() {
		work()
		close(done)
	})
	<-done
}

// TestLaunchRunsTheBiometricCheckWithoutBeingAsked covers the point of the
// feature: on a machine with Touch ID enrolled, opening the app should reach
// for the sensor rather than wait to be told to.
func TestLaunchRunsTheBiometricCheckWithoutBeingAsked(t *testing.T) {
	store := &countingKeyStore{}
	shell, cleanup := newEnrolledShell(t, store)
	defer cleanup()

	shell.Show()

	deadline := time.Now().Add(biometricPromptDelay + 2*time.Second)
	for store.count() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if store.count() != 1 {
		t.Fatalf(
			"launch ran %d biometric checks, want exactly 1",
			store.count(),
		)
	}
}

// TestLaterUnlockScreensDoNotPromptAgain is the other half of the contract.
//
// Every lock lands on the same screen, so an offer tied to the screen rather
// than to the launch would raise the Touch ID sheet after the inactivity timer
// fired, after a manual lock, and again after every check the user cancelled —
// the app asking for a fingerprint in a loop at the moments the user least
// wanted to be interrupted.
func TestLaterUnlockScreensDoNotPromptAgain(t *testing.T) {
	store := &countingKeyStore{}
	shell, cleanup := newEnrolledShell(t, store)
	defer cleanup()

	shell.Show()
	deadline := time.Now().Add(biometricPromptDelay + 2*time.Second)
	for store.count() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}

	shell.stateMu.Lock()
	armed := shell.biometricArmed
	shell.stateMu.Unlock()
	if armed {
		t.Fatal("the launch prompt is still armed after it fired")
	}

	// A lock rebuilds the unlock screen, republishing the check. Nothing may
	// run it.
	onInterfaceThread(shell, func() {
		shell.LockForSecurity("locked")
		shell.promptForBiometricsOnLaunch()
	})
	time.Sleep(biometricPromptDelay + 200*time.Millisecond)

	if store.count() != 1 {
		t.Fatalf(
			"a later unlock screen ran %d biometric checks, want the "+
				"launch check only",
			store.count(),
		)
	}
}

// TestUnlockScreenOffersAnImmediateQuit covers the escape hatch: someone who
// wants access shut down now must not have to wait out a clipboard or lock
// countdown to get it.
func TestUnlockScreenOffersAnImmediateQuit(t *testing.T) {
	shell, cleanup := newEnrolledShell(t, &countingKeyStore{})
	defer cleanup()

	quit := findButton(shell.window.Content(), "Quit now")
	if quit == nil {
		t.Fatal("the unlock screen has no way to quit")
	}

	quit.Tapped(nil)

	shell.stateMu.Lock()
	shuttingDown := shell.shuttingDown
	shell.stateMu.Unlock()
	if !shuttingDown {
		t.Fatal("quitting from the unlock screen did not shut the app down")
	}
}
