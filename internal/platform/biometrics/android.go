package biometrics

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sync"
)

// This file holds the Android adapter's decisions: which device states allow
// biometric unlock, how a key-store result becomes an error, and what happens
// to an entry the system has invalidated. It has no build tag so that every
// decision runs under `go test` on any host. The JNI half, which only moves
// values across to com.syntrope.passwordmanager.biometric.Bridge, lives in
// bridge_android.go and is selected by keystore_android.go.

var (
	// ErrKeyInvalidated means the operating system destroyed the key that
	// sealed the stored vault key, which Android does when fingerprints or
	// faces are added or all are removed. The stored entry has already been
	// removed; the master password is required, after which biometric unlock
	// can be enabled again.
	ErrKeyInvalidated = errors.New(
		"the biometric unlock key was invalidated by a change to the device's biometrics",
	)
	// ErrLockedOut means the operating system stopped accepting biometric
	// attempts after too many failures. It clears on its own or after the
	// device credential is used; the master password works meanwhile.
	ErrLockedOut = errors.New("too many failed biometric attempts")
)

// Availability says whether biometric unlock can be offered right now and, if
// not, why. Adapters that can tell the reasons apart implement
// AvailabilityReporter; the others are described by Available alone.
type Availability int

const (
	// AvailabilityReady means a strong biometric check can be requested.
	AvailabilityReady Availability = iota
	// AvailabilityNoHardware means the device has no biometric sensor the
	// system rates as strong (Class 3). A face unlock that Android rates as
	// weak does not count.
	AvailabilityNoHardware
	// AvailabilityNoneEnrolled means the sensor exists but no fingerprint or
	// face is set up yet.
	AvailabilityNoneEnrolled
	// AvailabilityHardwareUnavailable means the sensor is busy or temporarily
	// unavailable.
	AvailabilityHardwareUnavailable
	// AvailabilitySecurityUpdateRequired means the system disabled the sensor
	// until a security update is installed.
	AvailabilitySecurityUpdateRequired
	// AvailabilityUnsupportedSystem means the operating system version is
	// older than the integration supports (Android 11).
	AvailabilityUnsupportedSystem
	// AvailabilityUnknown means the platform gave no usable answer.
	AvailabilityUnknown
)

// String renders the availability for logs and tests.
func (availability Availability) String() string {
	switch availability {
	case AvailabilityReady:
		return "ready"
	case AvailabilityNoHardware:
		return "no-hardware"
	case AvailabilityNoneEnrolled:
		return "none-enrolled"
	case AvailabilityHardwareUnavailable:
		return "hardware-unavailable"
	case AvailabilitySecurityUpdateRequired:
		return "security-update-required"
	case AvailabilityUnsupportedSystem:
		return "unsupported-system"
	default:
		return "unknown"
	}
}

// CanBeFixedInSettings reports whether the person can make biometric unlock
// usable by adding a fingerprint or face in the system settings.
func (availability Availability) CanBeFixedInSettings() bool {
	return availability == AvailabilityNoneEnrolled
}

// AvailabilityReporter is implemented by adapters that can explain why
// biometric unlock is unavailable.
type AvailabilityReporter interface {
	Availability() Availability
}

// SettingsOpener is implemented by adapters that can open the system screen
// where fingerprints or faces are set up.
type SettingsOpener interface {
	OpenBiometricSettings() error
}

// InvalidationChecker is implemented by adapters whose stored key can be
// invalidated by the operating system. Invalidated must not prompt; when it
// reports true the unusable entry has already been removed.
type InvalidationChecker interface {
	Invalidated(vaultID string) bool
}

// VaultTierReporter is implemented by adapters whose protection depends on
// where the stored key for one vault ended up.
type VaultTierReporter interface {
	TierFor(vaultID string) Tier
}

// PromptCopy is the text of the operating system's biometric prompt. The
// presentation layer owns the wording and the language; the adapter only
// forwards it.
type PromptCopy struct {
	UnlockTitle    string
	UnlockSubtitle string
	UnlockCancel   string
	EnrollTitle    string
	EnrollSubtitle string
	EnrollCancel   string
}

// PromptLocalizer is implemented by adapters whose prompt text is supplied by
// the application rather than by the operating system.
type PromptLocalizer interface {
	SetPromptCopy(PromptCopy)
}

// errBridge reports that the JNI call itself failed: no JVM, the bridge class
// missing from the APK, or an unexpected Java exception. It never leaves this
// package; callers see ErrUnavailable.
var errBridge = errors.New("android biometric bridge call failed")

// bridgeStatus mirrors Bridge.READY … Bridge.UNKNOWN in Bridge.java.
type bridgeStatus int

const (
	bridgeReady bridgeStatus = iota
	bridgeNoHardware
	bridgeNoneEnrolled
	bridgeHardwareUnavailable
	bridgeSecurityUpdateRequired
	bridgeAndroidTooOld
	bridgeUnknown
)

// bridgeResult mirrors Bridge.OK … Bridge.FAILED in Bridge.java.
type bridgeResult int

const (
	bridgeOK bridgeResult = iota
	bridgeCancelled
	bridgeLockedOut
	bridgeInvalidated
	bridgeNotEnrolled
	bridgeUnavailable
	bridgeFailed
)

// bridgeLevel mirrors Bridge.LEVEL_* in Bridge.java.
type bridgeLevel int

const (
	bridgeLevelUnknown bridgeLevel = iota
	bridgeLevelSoftware
	bridgeLevelSecureHardware
)

// promptText is one prompt's wording as the bridge receives it.
type promptText struct {
	title    string
	subtitle string
	cancel   string
}

// androidBridge is the JNI surface. Each method is one call into Bridge.java;
// a non-nil error means the call could not be made at all.
type androidBridge interface {
	status() (bridgeStatus, error)
	enrolled(alias string) (bool, error)
	check(alias string) (bridgeResult, error)
	enroll(alias string, key []byte, prompt promptText) (bridgeResult, error)
	unlock(alias string, prompt promptText) ([]byte, bridgeResult, error)
	unenroll(alias string) error
	securityLevel(alias string) (bridgeLevel, error)
	openSettings() (bool, error)
}

// defaultPromptCopy is used until the presentation layer supplies its own.
var defaultPromptCopy = PromptCopy{
	UnlockTitle:    "Unlock Password manager",
	UnlockSubtitle: "Confirm with your fingerprint or face",
	UnlockCancel:   "Use master password",
	EnrollTitle:    "Turn on biometric unlock",
	EnrollSubtitle: "Confirm with your fingerprint or face",
	EnrollCancel:   "Cancel",
}

// AndroidKeystore stores a vault key behind Android BiometricPrompt and
// AndroidKeyStore.
//
// The vault key is encrypted with AES-256-GCM by a key that AndroidKeyStore
// generates, keeps, and never exports. That key requires a Class 3
// (BIOMETRIC_STRONG) check bound to each individual operation and is
// invalidated by the system when the enrolled biometrics change. Only the
// sealed vault key, its nonce, and its tag are stored, in the app's private
// SharedPreferences; Android backup is disabled for the app.
type AndroidKeystore struct {
	bridge androidBridge

	mu     sync.Mutex
	prompt PromptCopy
}

func newAndroidKeystore(bridge androidBridge) *AndroidKeystore {
	return &AndroidKeystore{bridge: bridge, prompt: defaultPromptCopy}
}

// androidAlias names the AndroidKeyStore entry and the stored blob for a vault.
// The vault identity is hashed so that neither store records it verbatim.
func androidAlias(vaultID string) string {
	digest := sha256.Sum256([]byte("passwordmanager/biometric/v1\x00" + vaultID))
	return "pm-vault-" + hex.EncodeToString(digest[:16])
}

// SetPromptCopy replaces the prompt wording. Empty fields keep the default.
func (store *AndroidKeystore) SetPromptCopy(copy PromptCopy) {
	merged := defaultPromptCopy
	for _, field := range []struct {
		target *string
		value  string
	}{
		{&merged.UnlockTitle, copy.UnlockTitle},
		{&merged.UnlockSubtitle, copy.UnlockSubtitle},
		{&merged.UnlockCancel, copy.UnlockCancel},
		{&merged.EnrollTitle, copy.EnrollTitle},
		{&merged.EnrollSubtitle, copy.EnrollSubtitle},
		{&merged.EnrollCancel, copy.EnrollCancel},
	} {
		if field.value != "" {
			*field.target = field.value
		}
	}
	store.mu.Lock()
	store.prompt = merged
	store.mu.Unlock()
}

func (store *AndroidKeystore) promptCopy() PromptCopy {
	store.mu.Lock()
	defer store.mu.Unlock()
	return store.prompt
}

// Availability asks Android whether a BIOMETRIC_STRONG prompt can be shown.
func (store *AndroidKeystore) Availability() Availability {
	status, err := store.bridge.status()
	if err != nil {
		return AvailabilityUnknown
	}
	switch status {
	case bridgeReady:
		return AvailabilityReady
	case bridgeNoHardware:
		return AvailabilityNoHardware
	case bridgeNoneEnrolled:
		return AvailabilityNoneEnrolled
	case bridgeHardwareUnavailable:
		return AvailabilityHardwareUnavailable
	case bridgeSecurityUpdateRequired:
		return AvailabilitySecurityUpdateRequired
	case bridgeAndroidTooOld:
		return AvailabilityUnsupportedSystem
	default:
		return AvailabilityUnknown
	}
}

// Available reports whether a new key can be enrolled right now.
func (store *AndroidKeystore) Available() bool {
	return store.Availability() == AvailabilityReady
}

// HardwarePresent reports whether Android knows of a strong sensor at all,
// even if nothing is enrolled on it or it is busy.
func (store *AndroidKeystore) HardwarePresent() bool {
	switch store.Availability() {
	case AvailabilityReady,
		AvailabilityNoneEnrolled,
		AvailabilityHardwareUnavailable,
		AvailabilitySecurityUpdateRequired:
		return true
	default:
		return false
	}
}

// Enrolled reports whether a sealed vault key is stored. It never prompts and
// does not ask whether the key still opens; Invalidated does that.
func (store *AndroidKeystore) Enrolled(vaultID string) bool {
	enrolled, err := store.bridge.enrolled(androidAlias(vaultID))
	return err == nil && enrolled
}

// Invalidated reports whether a stored entry can no longer be opened because
// Android invalidated its key. The entry is removed before it returns true.
// It does not prompt.
func (store *AndroidKeystore) Invalidated(vaultID string) bool {
	alias := androidAlias(vaultID)
	result, err := store.bridge.check(alias)
	if err != nil || result != bridgeInvalidated {
		return false
	}
	// Bridge.check already removed it; removing again keeps this true even
	// if a future bridge forgets to.
	_ = store.bridge.unenroll(alias)
	return true
}

// Enroll seals key under a new AndroidKeyStore key. Android requires a strong
// biometric check for the encryption itself, so this shows the prompt and
// blocks until the person answers it. The caller keeps ownership of key.
func (store *AndroidKeystore) Enroll(vaultID string, key []byte) error {
	if len(key) == 0 {
		return ErrAuthenticationFailed
	}
	if store.Availability() != AvailabilityReady {
		return ErrUnavailable
	}
	copy := store.promptCopy()
	staged := append([]byte(nil), key...)
	defer wipeBytes(staged)
	result, err := store.bridge.enroll(androidAlias(vaultID), staged, promptText{
		title:    copy.EnrollTitle,
		subtitle: copy.EnrollSubtitle,
		cancel:   copy.EnrollCancel,
	})
	if err != nil {
		return ErrUnavailable
	}
	return resultError(result)
}

// Unlock shows the biometric prompt and returns the stored vault key. The
// caller must wipe the returned slice. reason is not used: Android shows the
// prompt copy set with SetPromptCopy, which the presentation layer localizes.
func (store *AndroidKeystore) Unlock(vaultID, _ string) ([]byte, error) {
	alias := androidAlias(vaultID)
	copy := store.promptCopy()
	key, result, err := store.bridge.unlock(alias, promptText{
		title:    copy.UnlockTitle,
		subtitle: copy.UnlockSubtitle,
		cancel:   copy.UnlockCancel,
	})
	if err != nil {
		wipeBytes(key)
		return nil, ErrUnavailable
	}
	if result != bridgeOK {
		wipeBytes(key)
		if result == bridgeInvalidated {
			_ = store.bridge.unenroll(alias)
		}
		return nil, resultError(result)
	}
	if len(key) == 0 {
		return nil, ErrAuthenticationFailed
	}
	return key, nil
}

// Unenroll removes the stored entry and its AndroidKeyStore key.
func (store *AndroidKeystore) Unenroll(vaultID string) error {
	if err := store.bridge.unenroll(androidAlias(vaultID)); err != nil {
		return ErrUnavailable
	}
	return nil
}

// Tier reports the protection mechanism without reference to a stored key.
// Android's answer depends on where the key landed, so TierFor is the precise
// call; this reports TierNone when no strong biometric is available.
func (store *AndroidKeystore) Tier() Tier {
	if !store.Available() {
		return TierNone
	}
	return TierSystemKeystore
}

// TierFor reports where Android keeps the key that seals this vault's key.
func (store *AndroidKeystore) TierFor(vaultID string) Tier {
	level, err := store.bridge.securityLevel(androidAlias(vaultID))
	if err != nil {
		return TierNone
	}
	switch level {
	case bridgeLevelSecureHardware:
		return TierHardwareKeystore
	case bridgeLevelSoftware:
		return TierSystemKeystore
	default:
		return TierNone
	}
}

// OpenBiometricSettings opens the screen where fingerprints or faces are
// added. Android sends the app to the background, which locks the vault.
func (store *AndroidKeystore) OpenBiometricSettings() error {
	started, err := store.bridge.openSettings()
	if err != nil || !started {
		return ErrUnavailable
	}
	return nil
}

// resultError maps one bridge result onto this package's errors. A cancelled
// prompt and an unexpected key-store failure collapse to the same error, as
// on the other platforms: the difference is not actionable for the person.
func resultError(result bridgeResult) error {
	switch result {
	case bridgeOK:
		return nil
	case bridgeLockedOut:
		return ErrLockedOut
	case bridgeInvalidated:
		return ErrKeyInvalidated
	case bridgeNotEnrolled:
		return ErrNotEnrolled
	case bridgeUnavailable:
		return ErrUnavailable
	default:
		return ErrAuthenticationFailed
	}
}

func wipeBytes(data []byte) {
	for index := range data {
		data[index] = 0
	}
}

var (
	_ KeyStore             = (*AndroidKeystore)(nil)
	_ AvailabilityReporter = (*AndroidKeystore)(nil)
	_ SettingsOpener       = (*AndroidKeystore)(nil)
	_ InvalidationChecker  = (*AndroidKeystore)(nil)
	_ VaultTierReporter    = (*AndroidKeystore)(nil)
	_ PromptLocalizer      = (*AndroidKeystore)(nil)
)
