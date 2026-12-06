package biometrics

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// fakeAndroidBridge stands in for Bridge.java. It records what crossed the
// bridge so the tests can prove what the adapter sends and what it never does.
type fakeAndroidBridge struct {
	statusValue bridgeStatus
	statusErr   error

	enrolledValue bool
	enrolledErr   error

	checkValue bridgeResult
	checkErr   error
	checks     int

	enrollResult bridgeResult
	enrollErr    error
	enrollCalls  int
	enrolledKey  []byte // copy taken during the call
	stagedKey    []byte // the slice the adapter handed over
	enrollPrompt promptText

	unlockKey    []byte
	unlockResult bridgeResult
	unlockErr    error
	unlockCalls  int
	unlockPrompt promptText

	unenrolled  []string
	unenrollErr error

	level    bridgeLevel
	levelErr error

	settingsStarted bool
	settingsErr     error

	aliases []string
}

func (bridge *fakeAndroidBridge) status() (bridgeStatus, error) {
	return bridge.statusValue, bridge.statusErr
}

func (bridge *fakeAndroidBridge) enrolled(alias string) (bool, error) {
	bridge.aliases = append(bridge.aliases, alias)
	return bridge.enrolledValue, bridge.enrolledErr
}

func (bridge *fakeAndroidBridge) check(alias string) (bridgeResult, error) {
	bridge.aliases = append(bridge.aliases, alias)
	bridge.checks++
	return bridge.checkValue, bridge.checkErr
}

func (bridge *fakeAndroidBridge) enroll(
	alias string,
	key []byte,
	prompt promptText,
) (bridgeResult, error) {
	bridge.aliases = append(bridge.aliases, alias)
	bridge.enrollCalls++
	bridge.enrolledKey = append([]byte(nil), key...)
	bridge.stagedKey = key
	bridge.enrollPrompt = prompt
	return bridge.enrollResult, bridge.enrollErr
}

func (bridge *fakeAndroidBridge) unlock(
	alias string,
	prompt promptText,
) ([]byte, bridgeResult, error) {
	bridge.aliases = append(bridge.aliases, alias)
	bridge.unlockCalls++
	bridge.unlockPrompt = prompt
	return bridge.unlockKey, bridge.unlockResult, bridge.unlockErr
}

func (bridge *fakeAndroidBridge) unenroll(alias string) error {
	bridge.unenrolled = append(bridge.unenrolled, alias)
	return bridge.unenrollErr
}

func (bridge *fakeAndroidBridge) securityLevel(alias string) (bridgeLevel, error) {
	bridge.aliases = append(bridge.aliases, alias)
	return bridge.level, bridge.levelErr
}

func (bridge *fakeAndroidBridge) openSettings() (bool, error) {
	return bridge.settingsStarted, bridge.settingsErr
}

func TestAndroidAvailabilityExplainsEveryDeviceState(t *testing.T) {
	tests := []struct {
		name      string
		status    bridgeStatus
		err       error
		want      Availability
		available bool
		hardware  bool
		fixable   bool
	}{
		{"ready", bridgeReady, nil, AvailabilityReady, true, true, false},
		{"no strong sensor", bridgeNoHardware, nil, AvailabilityNoHardware, false, false, false},
		{"nothing set up", bridgeNoneEnrolled, nil, AvailabilityNoneEnrolled, false, true, true},
		{"sensor busy", bridgeHardwareUnavailable, nil, AvailabilityHardwareUnavailable, false, true, false},
		{"security update", bridgeSecurityUpdateRequired, nil, AvailabilitySecurityUpdateRequired, false, true, false},
		{"Android 10 or older", bridgeAndroidTooOld, nil, AvailabilityUnsupportedSystem, false, false, false},
		{"unrecognised code", bridgeStatus(42), nil, AvailabilityUnknown, false, false, false},
		{"bridge missing", bridgeReady, errBridge, AvailabilityUnknown, false, false, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			store := newAndroidKeystore(&fakeAndroidBridge{
				statusValue: test.status,
				statusErr:   test.err,
			})
			if got := store.Availability(); got != test.want {
				t.Fatalf("Availability() = %v, want %v", got, test.want)
			}
			if got := store.Available(); got != test.available {
				t.Errorf("Available() = %v, want %v", got, test.available)
			}
			if got := store.HardwarePresent(); got != test.hardware {
				t.Errorf("HardwarePresent() = %v, want %v", got, test.hardware)
			}
			if got := store.Availability().CanBeFixedInSettings(); got != test.fixable {
				t.Errorf("CanBeFixedInSettings() = %v, want %v", got, test.fixable)
			}
		})
	}
}

func TestAndroidAliasNeverRecordsTheVaultIdentity(t *testing.T) {
	const vaultID = "com.syntrope.passwordmanager"
	alias := androidAlias(vaultID)
	if alias != androidAlias(vaultID) {
		t.Fatal("alias is not stable for one vault")
	}
	if alias == androidAlias("com.syntrope.passwordmanager.qa") {
		t.Fatal("two vault identities share one alias")
	}
	if !strings.HasPrefix(alias, "pm-vault-") || len(alias) != len("pm-vault-")+32 {
		t.Fatalf("alias %q has an unexpected shape", alias)
	}
	if strings.Contains(alias, "syntrope") || strings.Contains(alias, "passwordmanager") {
		t.Fatalf("alias %q contains the vault identity", alias)
	}
}

func TestAndroidEnrollSealsOnlyTheVaultKeyAndWipesTheStagedCopy(t *testing.T) {
	bridge := &fakeAndroidBridge{statusValue: bridgeReady, enrollResult: bridgeOK}
	store := newAndroidKeystore(bridge)
	store.SetPromptCopy(PromptCopy{
		EnrollTitle:  "Увімкнути біометричне відмикання",
		EnrollCancel: "Скасувати",
	})
	key := bytes.Repeat([]byte{0x5a}, 32)

	if err := store.Enroll("vault", key); err != nil {
		t.Fatalf("Enroll() error = %v", err)
	}
	if !bytes.Equal(bridge.enrolledKey, key) {
		t.Fatal("bridge did not receive the derived vault key")
	}
	if !bytes.Equal(key, bytes.Repeat([]byte{0x5a}, 32)) {
		t.Fatal("Enroll modified the caller's key, which the caller owns")
	}
	if !bytes.Equal(bridge.stagedKey, make([]byte, 32)) {
		t.Fatal("staged key copy handed to the bridge was not wiped")
	}
	if bridge.enrollPrompt.title != "Увімкнути біометричне відмикання" ||
		bridge.enrollPrompt.cancel != "Скасувати" {
		t.Fatalf("enroll prompt = %+v, want the localized copy", bridge.enrollPrompt)
	}
	if bridge.enrollPrompt.subtitle != defaultPromptCopy.EnrollSubtitle {
		t.Fatalf("empty subtitle was not filled from the default copy: %+v", bridge.enrollPrompt)
	}
	if bridge.aliases[len(bridge.aliases)-1] != androidAlias("vault") {
		t.Fatal("enroll used an alias other than the vault's")
	}
}

func TestAndroidEnrollIsRefusedWithoutAReadyStrongBiometric(t *testing.T) {
	for _, status := range []bridgeStatus{
		bridgeNoHardware,
		bridgeNoneEnrolled,
		bridgeHardwareUnavailable,
		bridgeAndroidTooOld,
	} {
		bridge := &fakeAndroidBridge{statusValue: status}
		err := newAndroidKeystore(bridge).Enroll("vault", make([]byte, 32))
		if !errors.Is(err, ErrUnavailable) {
			t.Fatalf("status %d: Enroll() error = %v, want ErrUnavailable", status, err)
		}
		if bridge.enrollCalls != 0 {
			t.Fatalf("status %d: bridge asked to enroll on an unready device", status)
		}
	}

	bridge := &fakeAndroidBridge{statusValue: bridgeReady}
	if err := newAndroidKeystore(bridge).Enroll("vault", nil); !errors.Is(err, ErrAuthenticationFailed) {
		t.Fatalf("empty key: Enroll() error = %v, want ErrAuthenticationFailed", err)
	}
	if bridge.enrollCalls != 0 {
		t.Fatal("bridge asked to seal an empty key")
	}
}

func TestAndroidEnrollMapsPromptOutcomes(t *testing.T) {
	tests := []struct {
		result bridgeResult
		err    error
		want   error
	}{
		{bridgeOK, nil, nil},
		{bridgeCancelled, nil, ErrAuthenticationFailed},
		{bridgeFailed, nil, ErrAuthenticationFailed},
		{bridgeLockedOut, nil, ErrLockedOut},
		{bridgeUnavailable, nil, ErrUnavailable},
		{bridgeOK, errBridge, ErrUnavailable},
	}
	for _, test := range tests {
		bridge := &fakeAndroidBridge{
			statusValue:  bridgeReady,
			enrollResult: test.result,
			enrollErr:    test.err,
		}
		err := newAndroidKeystore(bridge).Enroll("vault", make([]byte, 32))
		if !errors.Is(err, test.want) || (test.want == nil && err != nil) {
			t.Errorf("result %d, bridge error %v: Enroll() = %v, want %v",
				test.result, test.err, err, test.want)
		}
	}
}

func TestAndroidUnlockReturnsTheKeyOnlyAfterASuccessfulCheck(t *testing.T) {
	stored := bytes.Repeat([]byte{7}, 32)
	bridge := &fakeAndroidBridge{
		unlockKey:    append([]byte(nil), stored...),
		unlockResult: bridgeOK,
	}
	store := newAndroidKeystore(bridge)
	store.SetPromptCopy(PromptCopy{
		UnlockTitle:  "Відімкнути Password manager",
		UnlockCancel: "Ввести майстер-пароль",
	})

	key, err := store.Unlock("vault", "ignored on Android")
	if err != nil {
		t.Fatalf("Unlock() error = %v", err)
	}
	if !bytes.Equal(key, stored) {
		t.Fatal("Unlock returned a different key")
	}
	if bridge.unlockPrompt.title != "Відімкнути Password manager" ||
		bridge.unlockPrompt.cancel != "Ввести майстер-пароль" {
		t.Fatalf("unlock prompt = %+v, want the localized copy", bridge.unlockPrompt)
	}
	if bridge.unlockPrompt.subtitle != defaultPromptCopy.UnlockSubtitle {
		t.Fatalf("unlock prompt = %+v, want the default subtitle", bridge.unlockPrompt)
	}
}

func TestAndroidUnlockMapsEveryFailureAndNeverLeaksBytes(t *testing.T) {
	tests := []struct {
		name         string
		result       bridgeResult
		err          error
		want         error
		removesEntry bool
	}{
		{"cancelled", bridgeCancelled, nil, ErrAuthenticationFailed, false},
		{"unexpected failure", bridgeFailed, nil, ErrAuthenticationFailed, false},
		{"locked out", bridgeLockedOut, nil, ErrLockedOut, false},
		{"biometrics changed", bridgeInvalidated, nil, ErrKeyInvalidated, true},
		{"nothing stored", bridgeNotEnrolled, nil, ErrNotEnrolled, false},
		{"sensor unavailable", bridgeUnavailable, nil, ErrUnavailable, false},
		{"bridge missing", bridgeOK, errBridge, ErrUnavailable, false},
		{"success without bytes", bridgeOK, nil, ErrAuthenticationFailed, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var leaked []byte
			if test.name != "success without bytes" {
				leaked = bytes.Repeat([]byte{9}, 32)
			}
			bridge := &fakeAndroidBridge{
				unlockKey:    leaked,
				unlockResult: test.result,
				unlockErr:    test.err,
			}
			key, err := newAndroidKeystore(bridge).Unlock("vault", "")
			if !errors.Is(err, test.want) {
				t.Fatalf("Unlock() error = %v, want %v", err, test.want)
			}
			if key != nil {
				t.Fatalf("Unlock returned %d key bytes with an error", len(key))
			}
			if leaked != nil && !bytes.Equal(leaked, make([]byte, 32)) {
				t.Fatal("bytes returned alongside a failure were not wiped")
			}
			removed := len(bridge.unenrolled) > 0
			if removed != test.removesEntry {
				t.Fatalf("entry removed = %v, want %v", removed, test.removesEntry)
			}
			if removed && bridge.unenrolled[0] != androidAlias("vault") {
				t.Fatal("removed an entry other than the vault's")
			}
		})
	}
}

func TestAndroidInvalidatedNeverPromptsAndRemovesTheDeadEntry(t *testing.T) {
	tests := []struct {
		name    string
		result  bridgeResult
		err     error
		want    bool
		removed bool
	}{
		{"still valid", bridgeOK, nil, false, false},
		{"biometrics changed", bridgeInvalidated, nil, true, true},
		{"nothing stored", bridgeNotEnrolled, nil, false, false},
		{"key store failure", bridgeFailed, nil, false, false},
		{"bridge missing", bridgeInvalidated, errBridge, false, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			bridge := &fakeAndroidBridge{checkValue: test.result, checkErr: test.err}
			got := newAndroidKeystore(bridge).Invalidated("vault")
			if got != test.want {
				t.Fatalf("Invalidated() = %v, want %v", got, test.want)
			}
			if bridge.unlockCalls != 0 || bridge.enrollCalls != 0 {
				t.Fatal("Invalidated prompted for a biometric check")
			}
			if (len(bridge.unenrolled) > 0) != test.removed {
				t.Fatalf("entry removed = %v, want %v", len(bridge.unenrolled) > 0, test.removed)
			}
		})
	}
}

func TestAndroidEnrolledNeverPrompts(t *testing.T) {
	bridge := &fakeAndroidBridge{enrolledValue: true}
	store := newAndroidKeystore(bridge)
	if !store.Enrolled("vault") {
		t.Fatal("Enrolled() = false with a stored entry")
	}
	bridge.enrolledErr = errBridge
	if store.Enrolled("vault") {
		t.Fatal("Enrolled() = true when the bridge failed")
	}
	if bridge.unlockCalls != 0 || bridge.checks != 0 {
		t.Fatal("Enrolled touched the key or the prompt")
	}
}

func TestAndroidTierReportsWhereTheKeyLives(t *testing.T) {
	tests := []struct {
		level bridgeLevel
		err   error
		want  Tier
	}{
		{bridgeLevelSecureHardware, nil, TierHardwareKeystore},
		{bridgeLevelSoftware, nil, TierSystemKeystore},
		{bridgeLevelUnknown, nil, TierNone},
		{bridgeLevelSecureHardware, errBridge, TierNone},
	}
	for _, test := range tests {
		store := newAndroidKeystore(&fakeAndroidBridge{level: test.level, levelErr: test.err})
		if got := store.TierFor("vault"); got != test.want {
			t.Errorf("level %d err %v: TierFor() = %v, want %v", test.level, test.err, got, test.want)
		}
	}
	if tier := newAndroidKeystore(&fakeAndroidBridge{statusValue: bridgeNoneEnrolled}).Tier(); tier != TierNone {
		t.Fatalf("Tier() without a usable biometric = %v, want unavailable", tier)
	}
	if TierHardwareKeystore.String() != "hardware-keystore" ||
		TierSystemKeystore.String() != "system-keystore" {
		t.Fatal("Android tiers render unexpected names")
	}
}

func TestAndroidOpenSettingsReportsWhetherAScreenOpened(t *testing.T) {
	if err := newAndroidKeystore(&fakeAndroidBridge{settingsStarted: true}).OpenBiometricSettings(); err != nil {
		t.Fatalf("OpenBiometricSettings() error = %v", err)
	}
	if err := newAndroidKeystore(&fakeAndroidBridge{}).OpenBiometricSettings(); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("no settings screen: error = %v, want ErrUnavailable", err)
	}
	if err := newAndroidKeystore(&fakeAndroidBridge{settingsStarted: true, settingsErr: errBridge}).OpenBiometricSettings(); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("bridge missing: error = %v, want ErrUnavailable", err)
	}
}

func TestAndroidUnenrollRemovesTheVaultEntry(t *testing.T) {
	bridge := &fakeAndroidBridge{}
	store := newAndroidKeystore(bridge)
	if err := store.Unenroll("vault"); err != nil {
		t.Fatalf("Unenroll() error = %v", err)
	}
	if len(bridge.unenrolled) != 1 || bridge.unenrolled[0] != androidAlias("vault") {
		t.Fatalf("unenrolled %v, want the vault's alias", bridge.unenrolled)
	}
	bridge.unenrollErr = errBridge
	if err := store.Unenroll("vault"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("bridge failure: Unenroll() error = %v, want ErrUnavailable", err)
	}
}
