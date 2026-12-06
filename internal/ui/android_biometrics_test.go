package ui

import (
	"bytes"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	fynetest "fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/widget"

	"passwordmanager/internal/platform/autolock"
	"passwordmanager/internal/platform/biometrics"
)

// explainingKeyStore stands in for the Android adapter: it can say why
// biometric unlock is unavailable, be invalidated by the system, and open the
// phone's settings.
type explainingKeyStore struct {
	mu sync.Mutex

	availability biometrics.Availability
	stored       bool
	invalidated  bool
	tier         biometrics.Tier

	unlockKey []byte
	unlockErr error
	unlocks   int

	enrollErr   error
	enrolls     int
	enrolledKey []byte

	unenrolls int

	settingsErr    error
	settingsOpened int

	prompt biometrics.PromptCopy
}

func (store *explainingKeyStore) Availability() biometrics.Availability {
	store.mu.Lock()
	defer store.mu.Unlock()
	return store.availability
}

func (store *explainingKeyStore) Available() bool {
	return store.Availability() == biometrics.AvailabilityReady
}

func (store *explainingKeyStore) Enrolled(string) bool {
	store.mu.Lock()
	defer store.mu.Unlock()
	return store.stored
}

func (store *explainingKeyStore) Invalidated(string) bool {
	store.mu.Lock()
	defer store.mu.Unlock()
	if !store.invalidated {
		return false
	}
	store.invalidated = false
	store.stored = false
	return true
}

func (store *explainingKeyStore) Enroll(_ string, key []byte) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.enrolls++
	store.enrolledKey = append([]byte(nil), key...)
	if store.enrollErr != nil {
		return store.enrollErr
	}
	store.stored = true
	return nil
}

func (store *explainingKeyStore) Unlock(string, string) ([]byte, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.unlocks++
	if errors.Is(store.unlockErr, biometrics.ErrKeyInvalidated) {
		store.stored = false
	}
	if store.unlockErr != nil {
		return nil, store.unlockErr
	}
	return append([]byte(nil), store.unlockKey...), nil
}

func (store *explainingKeyStore) Unenroll(string) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.unenrolls++
	store.stored = false
	return nil
}

func (store *explainingKeyStore) TierFor(string) biometrics.Tier {
	return store.tier
}

func (store *explainingKeyStore) OpenBiometricSettings() error {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.settingsOpened++
	return store.settingsErr
}

func (store *explainingKeyStore) SetPromptCopy(copy biometrics.PromptCopy) {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.prompt = copy
}

func (store *explainingKeyStore) counts() (unlocks, enrolls, settings int) {
	store.mu.Lock()
	defer store.mu.Unlock()
	return store.unlocks, store.enrolls, store.settingsOpened
}

var (
	_ biometrics.KeyStore             = (*explainingKeyStore)(nil)
	_ biometrics.AvailabilityReporter = (*explainingKeyStore)(nil)
	_ biometrics.InvalidationChecker  = (*explainingKeyStore)(nil)
	_ biometrics.SettingsOpener       = (*explainingKeyStore)(nil)
	_ biometrics.VaultTierReporter    = (*explainingKeyStore)(nil)
	_ biometrics.PromptLocalizer      = (*explainingKeyStore)(nil)
)

var allAvailabilities = []biometrics.Availability{
	biometrics.AvailabilityReady,
	biometrics.AvailabilityNoHardware,
	biometrics.AvailabilityNoneEnrolled,
	biometrics.AvailabilityHardwareUnavailable,
	biometrics.AvailabilitySecurityUpdateRequired,
	biometrics.AvailabilityUnsupportedSystem,
	biometrics.AvailabilityUnknown,
}

// --- copy -------------------------------------------------------------------

func TestAndroidBiometricCopyFollowsTheSystemLanguage(t *testing.T) {
	for _, language := range []string{"uk", "uk-UA", "UK_ua", " uk "} {
		if got := androidBiometricCopyFor(language); got.name != androidBiometricCopyUkrainian.name {
			t.Errorf("language %q got %q, want Ukrainian", language, got.name)
		}
	}
	for _, language := range []string{"en", "en-US", "de-DE", "pl-PL", "ru-RU", "", "ukx"} {
		if got := androidBiometricCopyFor(language); got.name != androidBiometricCopyEnglish.name {
			t.Errorf("language %q got %q, want English", language, got.name)
		}
	}
}

func TestAndroidBiometricCopyIsCompleteInBothLanguages(t *testing.T) {
	for name, copy := range map[string]androidBiometricCopy{
		"English":   androidBiometricCopyEnglish,
		"Ukrainian": androidBiometricCopyUkrainian,
	} {
		t.Run(name, func(t *testing.T) {
			var texts []string
			collectStrings(reflect.ValueOf(copy), &texts)
			if len(texts) < 30 {
				t.Fatalf("collected only %d strings", len(texts))
			}
			for index, text := range texts {
				if strings.TrimSpace(text) == "" {
					t.Errorf("string %d is empty", index)
				}
			}
			for _, required := range []string{"Samsung", "Xiaomi", "Password manager"} {
				if !strings.Contains(copy.appLockHint, required) {
					t.Errorf("app-lock hint %q does not mention %q", copy.appLockHint, required)
				}
			}
		})
	}
	var ukrainian []string
	collectStrings(reflect.ValueOf(androidBiometricCopyUkrainian), &ukrainian)
	for _, text := range ukrainian {
		if strings.ContainsAny(text, "ыэъёЫЭЪЁ") {
			t.Errorf("Ukrainian copy contains a letter Ukrainian does not use: %q", text)
		}
	}
}

func collectStrings(value reflect.Value, texts *[]string) {
	switch value.Kind() {
	case reflect.String:
		*texts = append(*texts, value.String())
	case reflect.Struct:
		for index := 0; index < value.NumField(); index++ {
			collectStrings(value.Field(index), texts)
		}
	}
}

func TestAndroidUnavailableModalExplainsEveryDeviceState(t *testing.T) {
	for _, copy := range []androidBiometricCopy{
		androidBiometricCopyEnglish,
		androidBiometricCopyUkrainian,
	} {
		reasons := map[string]biometrics.Availability{}
		for _, availability := range allAvailabilities[1:] {
			reason := copy.availabilityReason(availability)
			if previous, duplicate := reasons[reason]; duplicate {
				t.Errorf("%v and %v share the reason %q", previous, availability, reason)
			}
			reasons[reason] = availability

			message := copy.unavailableMessage(availability)
			if !strings.HasPrefix(message, reason) {
				t.Errorf("%v: modal does not open with its reason: %q", availability, message)
			}
			if !strings.Contains(message, copy.appLockHint) {
				t.Errorf("%v: modal omits the phone-maker app lock", availability)
			}
			mentionsSettingsTrip := strings.Contains(message, copy.settingsLockNote)
			if mentionsSettingsTrip != (availability == biometrics.AvailabilityNoneEnrolled) {
				t.Errorf("%v: settings note shown = %v", availability, mentionsSettingsTrip)
			}
		}
	}
}

func TestAndroidBiometricErrorsBecomeSentences(t *testing.T) {
	for _, copy := range []androidBiometricCopy{
		androidBiometricCopyEnglish,
		androidBiometricCopyUkrainian,
	} {
		for err, want := range map[error]string{
			ErrBiometricKeyStale:               copy.stale,
			biometrics.ErrKeyInvalidated:       copy.invalidated,
			biometrics.ErrLockedOut:            copy.lockedOut,
			biometrics.ErrAuthenticationFailed: copy.authFailed,
			biometrics.ErrUnavailable:          copy.unavailable,
			biometrics.ErrNotEnrolled:          copy.unavailable,
		} {
			got, ok := copy.errorMessage(err)
			if !ok || got != want {
				t.Errorf("%v: message = %q, %v; want %q", err, got, ok, want)
			}
		}
		if _, ok := copy.errorMessage(errors.New("disk full")); ok {
			t.Error("an unrelated error was described as biometric")
		}
	}
}

func TestDesktopCopyNamesTheNewBiometricErrors(t *testing.T) {
	for _, err := range []error{biometrics.ErrKeyInvalidated, biometrics.ErrLockedOut} {
		message, ok := biometricErrorMessageFor(err, "darwin")
		if !ok || !strings.Contains(message, "Touch ID") {
			t.Errorf("%v: desktop message = %q, %v", err, message, ok)
		}
	}
}

// --- controller ---------------------------------------------------------------

func TestSetBiometricsHandsTheLocalizedPromptToTheAdapter(t *testing.T) {
	store := &explainingKeyStore{}
	NewController(&fakeService{}, &fakeGenerator{}).SetBiometrics(store, "vault")
	if store.prompt != currentAndroidBiometricCopy().prompt {
		t.Fatalf("prompt copy = %+v, want the current language's", store.prompt)
	}
}

func TestBiometricsAvailabilityForAdaptersThatCannotExplain(t *testing.T) {
	controller := NewController(&fakeService{}, &fakeGenerator{})
	if got := controller.BiometricsAvailability(); got != biometrics.AvailabilityUnknown {
		t.Fatalf("no adapter: %v", got)
	}
	controller.SetBiometrics(biometrics.Unsupported{}, "vault")
	if got := controller.BiometricsAvailability(); got != biometrics.AvailabilityUnknown {
		t.Fatalf("unsupported adapter: %v", got)
	}
	if controller.BiometricsExplainAvailability() || controller.BiometricEnrollmentPrompts() {
		t.Fatal("the unsupported adapter claimed the Android flow")
	}
	controller.SetBiometrics(&countingKeyStore{}, "vault")
	if got := controller.BiometricsAvailability(); got != biometrics.AvailabilityReady {
		t.Fatalf("available desktop adapter: %v", got)
	}
	if err := controller.OpenBiometricSettings(); !errors.Is(err, biometrics.ErrUnavailable) {
		t.Fatalf("desktop adapter opened settings: %v", err)
	}
}

func TestAnInvalidatedKeyIsRemovedWithoutAPromptAndOffersReenrollmentOnce(t *testing.T) {
	store := &explainingKeyStore{
		availability: biometrics.AvailabilityReady,
		stored:       true,
		invalidated:  true,
	}
	controller := NewController(&fakeService{}, &fakeGenerator{})
	controller.SetBiometrics(store, "vault")

	if !controller.CheckBiometricInvalidation() {
		t.Fatal("an invalidated key was not reported")
	}
	if unlocks, _, _ := store.counts(); unlocks != 0 {
		t.Fatal("checking for invalidation prompted")
	}
	if controller.BiometricsStored() {
		t.Fatal("the invalidated entry is still stored")
	}
	if controller.CheckBiometricInvalidation() {
		t.Fatal("an already removed entry was reported twice")
	}
	if !controller.TakeBiometricReenrollOffer() {
		t.Fatal("no offer to turn biometric unlock back on")
	}
	if controller.TakeBiometricReenrollOffer() {
		t.Fatal("the offer was made twice")
	}
}

func TestABiometricUnlockThatFindsTheKeyInvalidatedFallsBackAndOffersReenrollment(t *testing.T) {
	service := &fakeService{}
	store := &explainingKeyStore{
		availability: biometrics.AvailabilityReady,
		stored:       true,
		unlockErr:    biometrics.ErrKeyInvalidated,
	}
	controller := NewController(service, &fakeGenerator{})
	controller.SetBiometrics(store, "vault")

	err := controller.UnlockWithBiometrics()
	if !errors.Is(err, biometrics.ErrKeyInvalidated) {
		t.Fatalf("UnlockWithBiometrics() = %v, want ErrKeyInvalidated", err)
	}
	if service.unlockedByKey {
		t.Fatal("the vault was opened without a key")
	}
	if message := PresentError(err).Message; message == "" ||
		message == err.Error() {
		t.Fatalf("invalidation is shown as %q", message)
	}

	// The master password is the way back in, after which the offer is due.
	if err := controller.Unlock("correct horse battery staple"); err != nil {
		t.Fatalf("master-password unlock: %v", err)
	}
	if !controller.TakeBiometricReenrollOffer() {
		t.Fatal("no offer after the master password opened the vault")
	}
}

func TestTheReenrollOfferWaitsForAUsableBiometric(t *testing.T) {
	store := &explainingKeyStore{
		availability: biometrics.AvailabilityNoneEnrolled,
		stored:       true,
		invalidated:  true,
	}
	controller := NewController(&fakeService{}, &fakeGenerator{})
	controller.SetBiometrics(store, "vault")
	controller.CheckBiometricInvalidation()
	if controller.TakeBiometricReenrollOffer() {
		t.Fatal("offered to enroll on a phone with nothing to enroll")
	}
}

func TestEnablingOrDisablingClearsThePendingOffer(t *testing.T) {
	for _, action := range []string{"enable", "disable"} {
		t.Run(action, func(t *testing.T) {
			service := &fakeService{vaultKey: bytes.Repeat([]byte{3}, 32)}
			store := &explainingKeyStore{
				availability: biometrics.AvailabilityReady,
				stored:       true,
				invalidated:  true,
			}
			controller := NewController(service, &fakeGenerator{})
			controller.SetBiometrics(store, "vault")
			controller.CheckBiometricInvalidation()
			var err error
			if action == "enable" {
				err = controller.EnrollBiometrics()
			} else {
				err = controller.DisableBiometrics()
			}
			if err != nil {
				t.Fatalf("%s: %v", action, err)
			}
			if controller.TakeBiometricReenrollOffer() {
				t.Fatalf("offer survived %s", action)
			}
		})
	}
}

func TestEnrollmentStoresOnlyTheDerivedVaultKey(t *testing.T) {
	service := &fakeService{vaultKey: bytes.Repeat([]byte{4}, 32)}
	store := &explainingKeyStore{availability: biometrics.AvailabilityReady}
	controller := NewController(service, &fakeGenerator{})
	controller.SetBiometrics(store, "vault")
	if err := controller.Unlock("correct horse battery staple"); err != nil {
		t.Fatal(err)
	}
	if err := controller.EnrollBiometrics(); err != nil {
		t.Fatalf("EnrollBiometrics: %v", err)
	}
	if !bytes.Equal(store.enrolledKey, service.vaultKey) {
		t.Fatal("the adapter did not receive the derived vault key")
	}
	if bytes.Contains(store.enrolledKey, []byte("correct horse")) {
		t.Fatal("the master password reached the adapter")
	}
}

// --- screens --------------------------------------------------------------------

func newAndroidBiometricShell(
	t *testing.T,
	store biometrics.KeyStore,
	service *fakeService,
) (*Application, func()) {
	t.Helper()
	fyneApp := fynetest.NewApp()
	fyneApp.Settings().SetTheme(NewAtelierTheme())
	controller := NewController(service, &fakeGenerator{})
	controller.SetBiometrics(store, "vault-id")
	shell := NewApplicationWithDeviceMode(
		fyneApp,
		controller,
		inertClipboard{},
		autolock.New(0, nil),
		false,
		t.TempDir(),
		DeviceMode{Mobile: true},
	)
	queue := make(chan func(), 16)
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

func findBiometricToggle(root fyne.CanvasObject) *toggleSwitch {
	var found *toggleSwitch
	walkObjects(root, func(object fyne.CanvasObject) {
		if toggle, ok := object.(*toggleSwitch); ok && found == nil {
			found = toggle
		}
	})
	return found
}

func overlayText(shell *Application) string {
	overlay := shell.window.Canvas().Overlays().Top()
	if overlay == nil {
		return ""
	}
	var text strings.Builder
	walkObjects(overlay, func(object fyne.CanvasObject) {
		switch typed := object.(type) {
		case *canvas.Text:
			text.WriteString(typed.Text + "\n")
		case *widget.Label:
			text.WriteString(typed.Text + "\n")
		case *widget.Button:
			text.WriteString("[" + typed.Text + "]\n")
		}
	})
	return text.String()
}

func waitFor(t *testing.T, what string, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestTurningOnBiometricsWithNothingSetUpExplainsAndOpensSettings(t *testing.T) {
	store := &explainingKeyStore{availability: biometrics.AvailabilityNoneEnrolled}
	shell, cleanup := newAndroidBiometricShell(t, store, &fakeService{})
	defer cleanup()
	copy := currentAndroidBiometricCopy()

	var toggle *toggleSwitch
	onInterfaceThread(shell, func() {
		card := shell.biometricCard()
		shell.window.SetContent(card)
		toggle = findBiometricToggle(card)
		if toggle == nil {
			t.Error("the Android card has no switch")
			return
		}
		fynetest.Tap(toggle)
	})
	if toggle == nil {
		return
	}
	var text string
	onInterfaceThread(shell, func() { text = overlayText(shell) })
	for _, want := range []string{
		copy.unavailableTitle,
		copy.noneEnrolled,
		copy.settingsLockNote,
		copy.appLockHint,
		"[" + copy.openSettings + "]",
		"[" + copy.close + "]",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("modal lacks %q:\n%s", want, text)
		}
	}
	if toggle.Checked() {
		t.Error("the switch stayed on although nothing could be enrolled")
	}
	if _, enrolls, _ := store.counts(); enrolls != 0 {
		t.Error("enrollment was attempted on a phone with nothing set up")
	}

	onInterfaceThread(shell, func() {
		tapExitDialogButton(t, shell, copy.openSettings)
	})
	waitFor(t, "the settings screen", func() bool {
		_, _, settings := store.counts()
		return settings == 1
	})
}

func TestTheUnavailableModalKeepsItsButtonsOnANarrowPhone(t *testing.T) {
	for _, language := range []string{"en", "uk"} {
		t.Run(language, func(t *testing.T) {
			store := &explainingKeyStore{availability: biometrics.AvailabilityNoneEnrolled}
			shell, cleanup := newAndroidBiometricShell(t, store, &fakeService{})
			defer cleanup()
			previous := systemLanguage
			systemLanguage = func() string { return language }
			defer func() { systemLanguage = previous }()
			copy := androidBiometricCopyFor(language)

			onInterfaceThread(shell, func() {
				// 360 x 640 dp is the narrowest phone Android still ships
				// for, and the two labels are the longest in either language.
				shell.window.Resize(fyne.NewSize(360, 640))
				shell.window.SetContent(shell.biometricCard())
				shell.showBiometricUnavailable(biometrics.AvailabilityNoneEnrolled)
			})
			onInterfaceThread(shell, func() {
				overlay := shell.window.Canvas().Overlays().Top()
				if overlay == nil {
					t.Fatal("no modal")
				}
				width := shell.window.Canvas().Size().Width
				driver := fyne.CurrentApp().Driver()
				buttons := 0
				walkObjects(overlay, func(object fyne.CanvasObject) {
					button, ok := object.(*widget.Button)
					if !ok {
						return
					}
					buttons++
					position := driver.AbsolutePositionForObject(button)
					if position.X < 0 || position.X+button.Size().Width > width {
						t.Errorf("button %q spans %.0f..%.0f on a %.0f-wide phone",
							button.Text, position.X,
							position.X+button.Size().Width, width)
					}
				})
				if buttons != 2 {
					t.Errorf("modal has %d buttons, want settings and close", buttons)
				}
				if text := overlayText(shell); !strings.Contains(text, "["+copy.openSettings+"]") {
					t.Errorf("modal is not in %s:\n%s", language, text)
				}
			})
		})
	}
}

func TestTurningOnBiometricsWithoutAStrongSensorOnlyExplains(t *testing.T) {
	for _, availability := range []biometrics.Availability{
		biometrics.AvailabilityNoHardware,
		biometrics.AvailabilityUnsupportedSystem,
		biometrics.AvailabilityHardwareUnavailable,
	} {
		t.Run(availability.String(), func(t *testing.T) {
			store := &explainingKeyStore{availability: availability}
			shell, cleanup := newAndroidBiometricShell(t, store, &fakeService{})
			defer cleanup()
			copy := currentAndroidBiometricCopy()

			var text string
			onInterfaceThread(shell, func() {
				card := shell.biometricCard()
				shell.window.SetContent(card)
				fynetest.Tap(findBiometricToggle(card))
				text = overlayText(shell)
			})
			for _, want := range []string{
				copy.availabilityReason(availability),
				copy.appLockHint,
				"[" + copy.close + "]",
			} {
				if !strings.Contains(text, want) {
					t.Errorf("modal lacks %q:\n%s", want, text)
				}
			}
			if strings.Contains(text, copy.openSettings) {
				t.Error("offered the settings where adding a fingerprint cannot help")
			}
		})
	}
}

func TestTurningOnBiometricsRunsThePromptOffTheInterfaceThread(t *testing.T) {
	service := &fakeService{vaultKey: bytes.Repeat([]byte{8}, 32)}
	store := &explainingKeyStore{
		availability: biometrics.AvailabilityReady,
		tier:         biometrics.TierHardwareKeystore,
	}
	shell, cleanup := newAndroidBiometricShell(t, store, service)
	defer cleanup()
	copy := currentAndroidBiometricCopy()

	var toggle *toggleSwitch
	onInterfaceThread(shell, func() {
		shell.unlocked = true
		card := shell.biometricCard()
		shell.window.SetContent(card)
		toggle = findBiometricToggle(card)
		fynetest.Tap(toggle)
	})
	waitFor(t, "enrollment", func() bool {
		_, enrolls, _ := store.counts()
		return enrolls == 1
	})
	var checked, disabled bool
	var text string
	waitFor(t, "the card to settle", func() bool {
		onInterfaceThread(shell, func() {
			checked, disabled = toggle.Checked(), toggle.Disabled()
			var builder strings.Builder
			walkObjects(shell.window.Content(), func(object fyne.CanvasObject) {
				if label, ok := object.(*widget.Label); ok {
					builder.WriteString(label.Text)
				}
			})
			text = builder.String()
		})
		return !disabled
	})
	if !checked {
		t.Error("switch is off after a successful enrollment")
	}
	if !strings.Contains(text, copy.hardwareTier) {
		t.Errorf("card does not describe the hardware-backed key:\n%s", text)
	}
}

func TestTheUnlockScreenReportsAnInvalidatedKeyAndTheNextUnlockOffersToReenroll(t *testing.T) {
	service := &fakeService{vaultKey: bytes.Repeat([]byte{6}, 32)}
	store := &explainingKeyStore{
		availability: biometrics.AvailabilityReady,
		stored:       true,
		invalidated:  true,
	}
	shell, cleanup := newAndroidBiometricShell(t, store, service)
	defer cleanup()
	copy := currentAndroidBiometricCopy()

	// Building the shell already drew the unlock screen, which is where the
	// check runs: no prompt, just a look at whether the key still opens.
	var screen string
	var attempt func()
	var master *widget.Entry
	onInterfaceThread(shell, func() {
		shell.stateMu.Lock()
		attempt = shell.biometricAttempt
		shell.stateMu.Unlock()
		var builder strings.Builder
		walkObjects(shell.window.Content(), func(object fyne.CanvasObject) {
			switch typed := object.(type) {
			case *widget.Label:
				builder.WriteString(typed.Text + "\n")
			case *widget.Entry:
				if typed.Password && master == nil {
					master = typed
				}
			}
		})
		screen = builder.String()
	})
	if !strings.Contains(screen, copy.invalidated) {
		t.Fatalf("unlock screen does not explain the invalidated key:\n%s", screen)
	}
	if attempt != nil {
		t.Fatal("the unlock screen still offers biometric unlock")
	}
	if unlocks, _, _ := store.counts(); unlocks != 0 {
		t.Fatal("the screen prompted for a key it knew was gone")
	}
	if master == nil {
		t.Fatal("no master-password field")
	}

	onInterfaceThread(shell, func() {
		master.SetText("correct horse battery staple")
		master.OnSubmitted(master.Text)
	})
	var offer string
	waitFor(t, "the offer to turn biometrics back on", func() bool {
		onInterfaceThread(shell, func() { offer = overlayText(shell) })
		return strings.Contains(offer, copy.reenrollTitle)
	})
	if !strings.Contains(offer, "["+copy.reenrollAccept+"]") ||
		!strings.Contains(offer, "["+copy.reenrollDecline+"]") {
		t.Fatalf("offer lacks its choices:\n%s", offer)
	}
	onInterfaceThread(shell, func() {
		tapExitDialogButton(t, shell, copy.reenrollAccept)
	})
	waitFor(t, "re-enrollment", func() bool {
		_, enrolls, _ := store.counts()
		return enrolls == 1
	})
}

func TestReturningToThePhoneAppRaisesTheBiometricPrompt(t *testing.T) {
	store := &explainingKeyStore{
		availability: biometrics.AvailabilityReady,
		stored:       true,
		unlockErr:    biometrics.ErrAuthenticationFailed,
	}
	shell, cleanup := newAndroidBiometricShell(t, store, &fakeService{})
	defer cleanup()

	onInterfaceThread(shell, func() {
		shell.Show()
	})
	time.Sleep(biometricPromptDelay + 150*time.Millisecond)
	if unlocks, _, _ := store.counts(); unlocks != 0 {
		t.Fatal("the phone prompted before Android reported the foreground")
	}

	onInterfaceThread(shell, func() {
		shell.ExitMobileForeground("left")
		shell.EnterMobileForeground("back")
	})
	waitFor(t, "the prompt after returning", func() bool {
		unlocks, _, _ := store.counts()
		return unlocks == 1
	})
	time.Sleep(biometricPromptDelay + 150*time.Millisecond)
	if unlocks, _, _ := store.counts(); unlocks != 1 {
		t.Fatalf("one return raised %d prompts", unlocks)
	}
}
