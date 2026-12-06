package ui

import (
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"fyne.io/fyne/v2"
	fynetest "fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/widget"

	"passwordmanager/internal/application"
	"passwordmanager/internal/domain"
	"passwordmanager/internal/generator"
	"passwordmanager/internal/platform/autolock"
)

var errSave = errors.New("save failed")

type fakeService struct {
	createdPassword    []byte
	changeCalls        int
	openedPassword     []byte
	openErr            error
	credentials        []domain.Credential
	saveErr            error
	saveCalls          int
	dirty              bool
	vaultKey           []byte
	unlockedByKey      bool
	openWithKeyErr     error
	exportKeyErr       error
	resetCalls         int
	resetErr           error
	duressPassword     []byte
	duressSeed         []domain.Credential
	duressErr          error
	duressSession      bool
	duressAlertRecords application.DuressAlertRecords
	duressAlertErr     error
	duressAlertKey     []byte
	duressAlertSecret  []byte
	duressAlertDevice  []byte
	onLock             func()
	lockErr            error
	onDiscardAndLock   func()
	onPrepareAlert     func()
}

func (service *fakeService) Create(_ string, password []byte) error {
	service.createdPassword = append([]byte(nil), password...)
	return nil
}

func (service *fakeService) Reset(_ string, password []byte) error {
	if service.resetErr != nil {
		return service.resetErr
	}
	service.resetCalls++
	service.credentials = nil
	service.createdPassword = append([]byte(nil), password...)
	return nil
}

func (service *fakeService) Open(_ string, password []byte) error {
	service.openedPassword = append([]byte(nil), password...)
	return service.openErr
}

func (service *fakeService) OpenWithVaultKey(_ string, key []byte) error {
	service.openedPassword = append([]byte(nil), key...)
	service.unlockedByKey = true
	return service.openWithKeyErr
}

func (service *fakeService) ExportVaultKey() ([]byte, error) {
	if service.exportKeyErr != nil {
		return nil, service.exportKeyErr
	}
	return append([]byte(nil), service.vaultKey...), nil
}

func (service *fakeService) Lock() error {
	if service.onLock != nil {
		service.onLock()
	}
	if service.lockErr != nil {
		return service.lockErr
	}
	if service.dirty {
		return application.ErrUnsavedChanges
	}
	service.duressSession = false
	return nil
}

func (service *fakeService) DiscardAndLock() {
	if service.onDiscardAndLock != nil {
		service.onDiscardAndLock()
	}
	service.dirty = false
	service.duressSession = false
}

func (service *fakeService) IsDirty() bool {
	return service.dirty
}

func (service *fakeService) State() domain.VaultState {
	return domain.VaultUnlocked
}

func (service *fakeService) IsDuressSession() bool {
	return service.duressSession
}

func (service *fakeService) PrepareDuressAlert(
	recipientPublicKey, pairingSecret, deviceID []byte,
) (application.DuressAlertRecords, error) {
	if service.onPrepareAlert != nil {
		service.onPrepareAlert()
	}
	service.duressAlertKey = append([]byte(nil), recipientPublicKey...)
	service.duressAlertSecret = append([]byte(nil), pairingSecret...)
	service.duressAlertDevice = append([]byte(nil), deviceID...)
	return service.duressAlertRecords, service.duressAlertErr
}

func (service *fakeService) Save() error {
	service.saveCalls++
	if service.saveErr == nil {
		service.dirty = false
	}
	return service.saveErr
}

func (service *fakeService) RestoreSnapshot(snapshot domain.Vault) error {
	service.credentials = append(
		[]domain.Credential(nil),
		snapshot.Credentials...,
	)
	service.dirty = false
	return nil
}

func (service *fakeService) ChangeMasterPassword([]byte) error {
	service.changeCalls++
	return nil
}

func (service *fakeService) ConfigureDuressVault(
	password []byte,
	credentials []domain.Credential,
) error {
	service.duressPassword = append([]byte(nil), password...)
	service.duressSeed = append([]domain.Credential(nil), credentials...)
	return service.duressErr
}

func (service *fakeService) AddCredential(
	credential domain.Credential,
) (domain.Credential, error) {
	credential.ID = "new-id"
	service.credentials = append(service.credentials, credential)
	service.dirty = true
	return credential, nil
}

func (service *fakeService) UpdateCredential(
	credential domain.Credential,
) (domain.Credential, error) {
	for index := range service.credentials {
		if service.credentials[index].ID == credential.ID {
			service.credentials[index] = credential
			service.dirty = true
			return credential, nil
		}
	}
	return domain.Credential{}, application.ErrCredentialNotFound
}

func (service *fakeService) DeleteCredential(id string) error {
	for index := range service.credentials {
		if service.credentials[index].ID == id {
			service.credentials = append(
				service.credentials[:index],
				service.credentials[index+1:]...,
			)
			service.dirty = true
			return nil
		}
	}
	return application.ErrCredentialNotFound
}

func (service *fakeService) Search(
	query string,
) ([]domain.Credential, error) {
	var found []domain.Credential
	for index := range service.credentials {
		if service.credentials[index].Title == query {
			found = append(found, service.credentials[index])
		}
	}
	return found, nil
}

func (service *fakeService) Credentials() ([]domain.Credential, error) {
	return append([]domain.Credential(nil), service.credentials...), nil
}

func (service *fakeService) Snapshot() (domain.Vault, error) {
	return domain.Vault{
		Version: application.CurrentVaultVersion,
		Credentials: append(
			[]domain.Credential(nil),
			service.credentials...,
		),
	}, nil
}

type fakeGenerator struct {
	password string
	err      error
}

func (fake *fakeGenerator) Generate(
	generator.PasswordOptions,
) (string, error) {
	return fake.password, fake.err
}

type inertClipboard struct{}

func (inertClipboard) WriteSecret(string, time.Duration) {}
func (inertClipboard) Clear()                            {}
func (inertClipboard) Close()                            {}

type recordingClipboard struct {
	content atomic.Pointer[string]
	closed  atomic.Bool
}

func (clipboard *recordingClipboard) WriteSecret(
	value string,
	_ time.Duration,
) {
	stored := value
	clipboard.content.Store(&stored)
}

func (clipboard *recordingClipboard) Clear() {
	empty := ""
	clipboard.content.Store(&empty)
}

func (clipboard *recordingClipboard) Close() {
	clipboard.Clear()
	clipboard.closed.Store(true)
}

type delayedService struct {
	*fakeService
	operation string
	started   chan struct{}
	release   chan struct{}
	locks     atomic.Int32
}

func newDelayedService(operation string) *delayedService {
	return &delayedService{
		fakeService: &fakeService{},
		operation:   operation,
		started:     make(chan struct{}),
		release:     make(chan struct{}),
	}
}

func (service *delayedService) wait(operation string) {
	if service.operation != operation {
		return
	}
	close(service.started)
	<-service.release
}

func (service *delayedService) Create(
	name string,
	password []byte,
) error {
	service.wait("create")
	return service.fakeService.Create(name, password)
}

func (service *delayedService) Open(
	name string,
	password []byte,
) error {
	service.wait("unlock")
	return service.fakeService.Open(name, password)
}

func (service *delayedService) ChangeMasterPassword(
	[]byte,
) error {
	service.wait("change")
	return nil
}

func (service *delayedService) DiscardAndLock() {
	service.locks.Add(1)
}

func TestControllerValidatesMasterPasswordBeforeService(t *testing.T) {
	service := &fakeService{}
	controller := NewController(service, &fakeGenerator{})

	err := controller.CreateVault("one password", "different")
	if !errors.Is(err, ErrPasswordConfirmation) {
		t.Fatalf("CreateVault error = %v", err)
	}
	if service.createdPassword != nil {
		t.Fatal("service called after mismatched confirmation")
	}

	err = controller.CreateVault("short", "short")
	if !errors.Is(err, ErrPasswordTooShort) {
		t.Fatalf("short CreateVault error = %v", err)
	}

	// Long enough, but a dictionary phrase guessing tools try early.
	for _, password := range []string{
		"password1234", "qwertyuiopas", "long enough password",
	} {
		err = controller.CreateVault(password, password)
		if !errors.Is(err, ErrPasswordTooGuessable) {
			t.Fatalf("CreateVault(%q) error = %v, want too guessable", password, err)
		}
		if err := controller.ChangeMasterPassword(password, password); !errors.Is(
			err, ErrPasswordTooGuessable,
		) {
			t.Fatalf("ChangeMasterPassword(%q) error = %v, want too guessable", password, err)
		}
	}
	if service.createdPassword != nil || service.changeCalls != 0 {
		t.Fatal("service called with a guessable master password")
	}
}

func TestControllerMeasuresMasterPasswordInCharactersNotBytes(t *testing.T) {
	testCases := []struct {
		name      string
		password  string
		wantShort bool
	}{
		{name: "eleven ASCII", password: "abcdefghijk", wantShort: true},
		{name: "twelve ASCII", password: "q7Lm-x2Vr9Tz"},
		{
			// 11 characters, 22 UTF-8 bytes: a byte count would accept it.
			name:      "eleven Cyrillic",
			password:  "паролькорот",
			wantShort: true,
		},
		{name: "twelve Cyrillic", password: "паролькоротк"},
		{
			// 3 characters, 12 UTF-8 bytes.
			name:      "three emoji",
			password:  "🔐🔑🗝",
			wantShort: true,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			service := &fakeService{}
			controller := NewController(service, &fakeGenerator{})
			err := controller.CreateVault(testCase.password, testCase.password)
			if testCase.wantShort {
				if !errors.Is(err, ErrPasswordTooShort) {
					t.Fatalf("CreateVault(%q) error = %v, want ErrPasswordTooShort",
						testCase.password, err)
				}
				if service.createdPassword != nil {
					t.Fatal("service called with a too-short master password")
				}
				return
			}
			if err != nil {
				t.Fatalf("CreateVault(%q) = %v, want nil", testCase.password, err)
			}
		})
	}
}

func TestControllerMutationsImmediatelySave(t *testing.T) {
	service := &fakeService{}
	controller := NewController(service, &fakeGenerator{})

	added, err := controller.AddCredential(
		domain.Credential{Title: "Account"},
	)
	if err != nil {
		t.Fatalf("AddCredential: %v", err)
	}
	if added.ID != "new-id" || service.saveCalls != 1 {
		t.Fatalf("added = %#v, save calls = %d", added, service.saveCalls)
	}

	added.Title = "Updated"
	if _, err := controller.UpdateCredential(added); err != nil {
		t.Fatalf("UpdateCredential: %v", err)
	}
	if err := controller.DeleteCredential(added.ID); err != nil {
		t.Fatalf("DeleteCredential: %v", err)
	}
	if service.saveCalls != 3 {
		t.Fatalf("save calls = %d, want 3", service.saveCalls)
	}
}

func TestControllerRollsBackFailedImmediateSave(t *testing.T) {
	service := &fakeService{saveErr: errSave}
	controller := NewController(service, &fakeGenerator{})

	added, err := controller.AddCredential(
		domain.Credential{Title: "Account"},
	)
	if added.ID != "" {
		t.Fatalf("rolled-back mutation returned credential: %#v", added)
	}
	if !errors.Is(err, errSave) {
		t.Fatalf("save error = %v", err)
	}
	if !errors.Is(err, ErrMutationNotApplied) {
		t.Fatalf("error does not identify rollback: %v", err)
	}
	if controller.IsDirty() {
		t.Fatal("failed immediate save left a dirty mutation")
	}
	if len(service.credentials) != 0 {
		t.Fatalf("failed add remained in memory: %#v", service.credentials)
	}
	if got := PresentError(err).Message; !strings.Contains(
		got,
		"not applied",
	) {
		t.Fatalf("presentation message = %q", got)
	}
}

func TestControllerSortsCredentialsAndMapsErrors(t *testing.T) {
	service := &fakeService{
		credentials: []domain.Credential{
			{Title: "Zulu"},
			{Title: "alpha"},
		},
	}
	controller := NewController(service, &fakeGenerator{})

	credentials, err := controller.Credentials("")
	if err != nil {
		t.Fatalf("Credentials: %v", err)
	}
	if credentials[0].Title != "alpha" {
		t.Fatalf("credentials not title sorted: %#v", credentials)
	}

	presented := PresentError(application.ErrUnsavedChanges)
	if presented == nil || presented.Message == "" ||
		!errors.Is(presented, application.ErrUnsavedChanges) {
		t.Fatalf("PresentedError = %#v", presented)
	}
}

func TestApplicationBuildsAuthenticationScreensHeadlessly(t *testing.T) {
	for _, firstRun := range []bool{true, false} {
		fyneApp := fynetest.NewApp()
		fyneApp.Settings().SetTheme(NewAtelierTheme())
		controller := NewController(
			&fakeService{},
			&fakeGenerator{password: "generated"},
		)
		shell := NewApplication(
			fyneApp,
			controller,
			inertClipboard{},
			nil,
			firstRun,
			t.TempDir(),
		)
		if shell.window.Content() == nil {
			t.Fatalf("firstRun %t produced no window content", firstRun)
		}
		if got := shell.window.Content().MinSize(); got.Width <= 0 ||
			got.Height <= 0 {
			t.Fatalf("firstRun %t invalid minimum size: %v", firstRun, got)
		} else if got.Width < desktopMinimumSize.Width ||
			got.Height < desktopMinimumSize.Height {
			t.Fatalf(
				"firstRun %t minimum size = %v, want at least %v",
				firstRun,
				got,
				desktopMinimumSize,
			)
		}
		if dialogMaximumSize.Width > desktopMinimumSize.Width ||
			dialogMaximumSize.Height > desktopMinimumSize.Height {
			t.Fatalf(
				"dialog maximum %v exceeds desktop minimum %v",
				dialogMaximumSize,
				desktopMinimumSize,
			)
		}
		shell.Shutdown()
		fyneApp.Quit()
	}
}

func TestApplicationBuildsMainVaultScreenHeadlessly(t *testing.T) {
	fyneApp := fynetest.NewApp()
	fyneApp.Settings().SetTheme(NewAtelierTheme())
	service := &fakeService{
		credentials: []domain.Credential{
			{
				ID:       "one",
				Title:    "Primary account",
				Username: "owner@example.com",
				Password: "secret",
			},
		},
	}
	shell := NewApplication(
		fyneApp,
		NewController(service, &fakeGenerator{}),
		inertClipboard{},
		nil,
		false,
		t.TempDir(),
	)
	shell.unlocked = true
	shell.showMain()
	if shell.list == nil || shell.detail == nil {
		t.Fatal("main screen did not create list and detail regions")
	}
	if got := len(shell.credentials); got != 1 {
		t.Fatalf("main screen credential count = %d", got)
	}
	shell.Shutdown()
	fyneApp.Quit()
}

func TestLockDismissesOverlaysAndClearsOwnedSecrets(t *testing.T) {
	fyneApp := fynetest.NewApp()
	fyneApp.Settings().SetTheme(NewAtelierTheme())
	clipboard := &recordingClipboard{}
	service := &fakeService{
		credentials: []domain.Credential{
			{
				ID:       "one",
				Title:    "Primary account",
				Username: "owner@example.com",
				Password: "secret-password",
				Notes:    "private note",
			},
		},
	}
	shell := NewApplication(
		fyneApp,
		NewController(service, &fakeGenerator{}),
		clipboard,
		autolock.New(0, nil),
		false,
		t.TempDir(),
	)
	shell.unlocked = true
	shell.showMain()

	credential := service.credentials[0]
	shell.showCredentialForm(&credential)
	if len(shell.overlays) != 1 {
		t.Fatalf("owned overlay count = %d", len(shell.overlays))
	}
	if got := len(shell.window.Canvas().Overlays().List()); got == 0 {
		t.Fatal("credential dialog was not visible")
	}
	var owned *ownedOverlay
	for _, candidate := range shell.overlays {
		owned = candidate
	}
	entries := append([]*widget.Entry(nil), owned.entries...)
	labels := append([]*widget.Label(nil), shell.screenLabels...)
	if entries[2].Text != "secret-password" {
		t.Fatalf("credential password was not populated: %q", entries[2].Text)
	}

	shell.LockForSecurity("Security lock")
	if !owned.dismissed {
		t.Fatal("owned overlay was not dismissed")
	}
	if got := len(shell.overlays); got != 0 {
		t.Fatalf("owned overlay count after lock = %d", got)
	}
	if got := len(shell.window.Canvas().Overlays().List()); got != 0 {
		t.Fatalf("visible overlays after lock = %d", got)
	}
	for _, entry := range entries {
		if entry.Text != "" {
			t.Fatalf("owned entry retained secret text: %q", entry.Text)
		}
	}
	for _, label := range labels {
		if label.Text != "" {
			t.Fatalf("screen label retained secret text: %q", label.Text)
		}
	}
	shell.Shutdown()
	fyneApp.Quit()
}

func TestAllSensitiveDialogsRegisterCentralOwnership(t *testing.T) {
	tests := []struct {
		name string
		open func(*Application)
	}{
		{
			name: "credential",
			open: func(shell *Application) {
				shell.showCredentialForm(nil)
			},
		},
		{
			name: "generator",
			open: func(shell *Application) {
				shell.showGenerator(nil)
			},
		},
		{
			name: "settings and master password",
			open: func(shell *Application) {
				shell.showSettings()
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fyneApp := fynetest.NewApp()
			fyneApp.Settings().SetTheme(NewAtelierTheme())
			shell := NewApplication(
				fyneApp,
				NewController(&fakeService{}, &fakeGenerator{}),
				&recordingClipboard{},
				autolock.New(0, nil),
				false,
				t.TempDir(),
			)
			shell.unlocked = true
			shell.showMain()
			test.open(shell)
			if len(shell.overlays) != 1 {
				t.Fatalf(
					"owned overlay count = %d",
					len(shell.overlays),
				)
			}
			shell.dismissAllOverlays()
			if got := len(shell.window.Canvas().Overlays().List()); got != 0 {
				t.Fatalf("visible overlays after dismiss = %d", got)
			}
			shell.Shutdown()
			fyneApp.Quit()
		})
	}
}

func TestBackgroundInvalidatesUnlockCompletion(t *testing.T) {
	service := newDelayedService("unlock")
	shell, fyneApp, clipboard := newDelayedShell(
		t,
		service,
		false,
	)
	var completed atomic.Bool
	started := shell.startJob(
		func() error {
			return shell.controller.Unlock("long enough password")
		},
		func(error) {
			completed.Store(true)
			shell.unlocked = true
			shell.showMain()
		},
		nil,
	)
	if !started {
		t.Fatal("unlock job did not start")
	}
	<-service.started
	shell.ExitForeground("Background")
	close(service.release)
	shell.jobWG.Wait()

	if completed.Load() || shell.unlocked || shell.list != nil {
		t.Fatal("stale unlock rendered the main vault")
	}
	if service.locks.Load() < 2 {
		t.Fatalf("security lock count = %d", service.locks.Load())
	}
	if value := clipboard.content.Load(); value != nil && *value != "" {
		t.Fatalf("clipboard retained %q", *value)
	}
	shell.Shutdown()
	fyneApp.Quit()
}

func TestBackgroundInvalidatesCreateAndRendersUnlockOnReturn(
	t *testing.T,
) {
	service := newDelayedService("create")
	shell, fyneApp, _ := newDelayedShell(t, service, true)
	var completed atomic.Bool
	started := shell.startJob(
		func() error {
			return shell.controller.CreateVault(
				"lantern-quarry-velvet",
				"lantern-quarry-velvet",
			)
		},
		func(error) {
			completed.Store(true)
			shell.unlocked = true
			shell.showMain()
		},
		func(err error) {
			if err == nil || PresentError(err).Warning {
				shell.markVaultCreated()
			}
		},
	)
	if !started {
		t.Fatal("create job did not start")
	}
	<-service.started
	shell.ExitForeground("Background")
	close(service.release)
	shell.jobWG.Wait()
	shell.EnterForeground("Return")

	if completed.Load() || shell.unlocked || shell.list != nil {
		t.Fatal("stale create rendered the main vault")
	}
	shell.stateMu.Lock()
	firstRun := shell.firstRun
	shell.stateMu.Unlock()
	if firstRun {
		t.Fatal("committed stale create still presents first-run state")
	}
	if service.locks.Load() < 2 {
		t.Fatalf("security lock count = %d", service.locks.Load())
	}
	shell.Shutdown()
	fyneApp.Quit()
}

func TestBackgroundInvalidatesChangeMasterCompletion(t *testing.T) {
	service := newDelayedService("change")
	shell, fyneApp, _ := newDelayedShell(t, service, false)
	shell.unlocked = true
	var completed atomic.Bool
	started := shell.startJob(
		func() error {
			return shell.controller.ChangeMasterPassword(
				"harbor-fennel-quartz-kiln",
				"harbor-fennel-quartz-kiln",
			)
		},
		func(error) { completed.Store(true) },
		nil,
	)
	if !started {
		t.Fatal("change-password job did not start")
	}
	<-service.started
	shell.ExitForeground("Background")
	close(service.release)
	shell.jobWG.Wait()

	if completed.Load() {
		t.Fatal("stale change-password completion updated UI")
	}
	if service.locks.Load() < 2 {
		t.Fatalf("security lock count = %d", service.locks.Load())
	}
	shell.Shutdown()
	fyneApp.Quit()
}

func TestShutdownWaitsForJobAndRejectsCompletion(t *testing.T) {
	service := newDelayedService("unlock")
	shell, fyneApp, clipboard := newDelayedShell(
		t,
		service,
		false,
	)
	var completed atomic.Bool
	if !shell.startJob(
		func() error {
			return shell.controller.Unlock("long enough password")
		},
		func(error) { completed.Store(true) },
		nil,
	) {
		t.Fatal("unlock job did not start")
	}
	<-service.started
	shutdownDone := make(chan struct{})
	go func() {
		shell.Shutdown()
		close(shutdownDone)
	}()
	select {
	case <-shutdownDone:
		t.Fatal("Shutdown returned before the service job")
	case <-time.After(20 * time.Millisecond):
	}
	close(service.release)
	select {
	case <-shutdownDone:
	case <-time.After(2 * time.Second):
		t.Fatal("Shutdown did not finish after job completion")
	}
	if completed.Load() {
		t.Fatal("shutdown allowed stale UI completion")
	}
	if !clipboard.closed.Load() {
		t.Fatal("shutdown did not close the clipboard")
	}
	if service.locks.Load() < 3 {
		t.Fatalf("shutdown lock count = %d", service.locks.Load())
	}
	fyneApp.Quit()
}

func TestCloseWindowAndShutdownAreIdempotent(t *testing.T) {
	fyneApp := fynetest.NewApp()
	fyneApp.Settings().SetTheme(NewAtelierTheme())
	clipboard := &recordingClipboard{}
	shell := NewApplication(
		fyneApp,
		NewController(&fakeService{}, &fakeGenerator{}),
		clipboard,
		autolock.New(0, nil),
		false,
		t.TempDir(),
	)
	shell.closeWindow()
	shell.Shutdown()
	shell.Shutdown()
	if !clipboard.closed.Load() {
		t.Fatal("closeWindow did not complete shutdown")
	}
	shell.stateMu.Lock()
	shuttingDown := shell.shuttingDown
	shell.stateMu.Unlock()
	if !shuttingDown {
		t.Fatal("closeWindow did not invalidate lifecycle state")
	}
	fyneApp.Quit()
}

func newDelayedShell(
	t *testing.T,
	service *delayedService,
	firstRun bool,
) (*Application, fyne.App, *recordingClipboard) {
	t.Helper()
	fyneApp := fynetest.NewApp()
	fyneApp.Settings().SetTheme(NewAtelierTheme())
	clipboard := &recordingClipboard{}
	shell := NewApplication(
		fyneApp,
		NewController(service, &fakeGenerator{}),
		clipboard,
		autolock.New(0, nil),
		firstRun,
		t.TempDir(),
	)
	shell.dispatch = func(callback func()) { callback() }
	return shell, fyneApp, clipboard
}

// TestFocusLossDoesNotLockImmediately covers the defect where clicking any
// other application locked the vault at once.
//
// Fyne reports desktop focus loss through OnExitedForeground, the same
// callback mobile uses for real backgrounding. Wiring that straight to a lock
// made the vault unusable: copying a credential and switching to a browser to
// paste it locked the vault before the paste.
func TestFocusLossDoesNotLockImmediately(t *testing.T) {
	fyneApp := fynetest.NewApp()
	service := &fakeService{}
	shell := NewApplication(
		fyneApp,
		NewController(service, &fakeGenerator{}),
		inertClipboard{},
		nil,
		false,
		t.TempDir(),
	)
	shell.unlocked = true
	shell.showMain()

	// A long grace period stands in for the default.
	shell.SetFocusLockDelay(600)
	shell.WindowUnfocused("unfocused")

	if !shell.unlocked {
		t.Fatal("vault locked immediately on focus loss")
	}
	shell.stateMu.Lock()
	foreground := shell.foreground
	shell.stateMu.Unlock()
	if !foreground {
		t.Fatal("focus loss marked the app as backgrounded")
	}

	// Returning to the window cancels the pending lock.
	shell.WindowFocused("refocused")
	shell.focusMu.Lock()
	pending := shell.focusTimer != nil
	shell.focusMu.Unlock()
	if pending {
		t.Fatal("refocusing did not cancel the pending lock")
	}

	shell.Shutdown()
	fyneApp.Quit()
}

// TestFocusLossLocksImmediatelyWhenConfigured keeps the strict behaviour
// available for users who want it.
func TestFocusLossLocksImmediatelyWhenConfigured(t *testing.T) {
	fyneApp := fynetest.NewApp()
	shell := NewApplication(
		fyneApp,
		NewController(&fakeService{}, &fakeGenerator{}),
		inertClipboard{},
		nil,
		false,
		t.TempDir(),
	)
	shell.unlocked = true
	shell.showMain()

	shell.SetFocusLockDelay(0)
	shell.WindowUnfocused("unfocused")

	shell.stateMu.Lock()
	foreground := shell.foreground
	shell.stateMu.Unlock()
	if foreground {
		t.Fatal("immediate mode did not background the app")
	}

	shell.Shutdown()
	fyneApp.Quit()
}

// TestFocusLossNeverLocksWhenDisabled verifies the opt-out.
func TestFocusLossNeverLocksWhenDisabled(t *testing.T) {
	fyneApp := fynetest.NewApp()
	shell := NewApplication(
		fyneApp,
		NewController(&fakeService{}, &fakeGenerator{}),
		inertClipboard{},
		nil,
		false,
		t.TempDir(),
	)
	shell.unlocked = true
	shell.showMain()

	shell.SetFocusLockDelay(focusLockNever)
	shell.WindowUnfocused("unfocused")

	shell.focusMu.Lock()
	pending := shell.focusTimer != nil
	shell.focusMu.Unlock()
	if pending {
		t.Fatal("a lock was scheduled although focus locking is disabled")
	}
	if !shell.unlocked {
		t.Fatal("vault locked although focus locking is disabled")
	}

	shell.Shutdown()
	fyneApp.Quit()
}
