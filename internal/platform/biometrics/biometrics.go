// Package biometrics stores a vault key behind the operating system's local
// user verification, so an unlocked vault can be reopened with Touch ID,
// Windows Hello, or an Android fingerprint or face check instead of retyping
// the master password.
//
// What is stored is the vault key derived from the master password for the
// vault's current salt — never the master password itself. That distinction is
// the whole security argument:
//
//   - a disclosure is scoped to one vault, not to a password the user may have
//     reused elsewhere;
//   - changing the master password generates a fresh salt, which makes any
//     stored key useless automatically;
//
// Platform adapters report their enforcement tier separately. A secure macOS
// tier binds release to biometry in the keychain; application-enforced tiers
// authenticate first and then read an OS-protected key; Android seals the key
// with an AndroidKeyStore key that needs a strong biometric check per use.
//
// The master password remains required on first run, after unenrolling, after
// a master-password change, and on any new device. Biometric unlock is a
// convenience layer over an already-encrypted vault, not a replacement for it.
//
// This package is a platform leaf: it imports no other internal package, and
// every implementation is selected by build tag.
package biometrics

import "errors"

var (
	// ErrUnavailable means this build or device offers no biometric
	// authentication. It is the expected result on unsupported platforms and
	// on systems where local verification is not configured.
	ErrUnavailable = errors.New("biometric authentication is unavailable")
	// ErrNotEnrolled means no vault key has been stored for this vault.
	ErrNotEnrolled = errors.New("no biometric unlock key is enrolled")
	// ErrAuthenticationFailed means the user cancelled the prompt or the
	// biometric check did not succeed. It is deliberately indistinguishable
	// from a cancelled prompt: the difference is not actionable and reporting
	// it would leak how the attempt failed.
	ErrAuthenticationFailed = errors.New("biometric authentication failed")
)

// KeyStore stores and retrieves one vault key behind OS user verification.
//
// Implementations must never return a stored key without a successful
// user-verification check, and must never persist the master password.
type KeyStore interface {
	// Available reports whether OS user verification can be used right now.
	// Depending on the platform this may be Touch ID or Windows Hello, whose
	// system dialog can allow a fingerprint, face, or PIN.
	Available() bool

	// Enrolled reports whether a key has been stored for the given vault.
	// It must not prompt the user.
	Enrolled(vaultID string) bool

	// Enroll stores the vault key behind OS protection, replacing any
	// previously stored key for the same vault. The caller retains ownership
	// of key and should wipe it afterwards.
	Enroll(vaultID string, key []byte) error

	// Unlock prompts for OS user verification and returns the stored
	// vault key. The caller must wipe the returned slice. The reason string
	// is shown to the user by the OS prompt.
	Unlock(vaultID string, reason string) ([]byte, error)

	// Unenroll removes any stored key for the vault. Removing a key that does
	// not exist is not an error.
	Unenroll(vaultID string) error
}

// Unsupported is the KeyStore used when this build has no secure biometric
// integration. It reports unavailability rather than claiming that the
// operating system or device itself lacks biometric capabilities.
type Unsupported struct{}

// Available always reports false.
func (Unsupported) Available() bool { return false }

// Enrolled always reports false.
func (Unsupported) Enrolled(string) bool { return false }

// Enroll always fails with ErrUnavailable.
func (Unsupported) Enroll(string, []byte) error { return ErrUnavailable }

// Unlock always fails with ErrUnavailable.
func (Unsupported) Unlock(string, string) ([]byte, error) {
	return nil, ErrUnavailable
}

// Unenroll succeeds trivially: there is never anything stored.
func (Unsupported) Unenroll(string) error { return nil }

var _ KeyStore = Unsupported{}

// Tier describes how strongly a stored key is bound to a biometric check.
// The concrete values are documented on the platform implementations; the
// type lives here so presentation code can name it without a build tag.
type Tier int

const (
	// TierNone means biometric unlock cannot be offered.
	TierNone Tier = iota
	// TierSecureEnclave means the OS keychain itself refuses to release the
	// key without biometry.
	TierSecureEnclave
	// TierApplicationEnforced means the key sits in ordinary OS-protected user
	// storage and the application performs the biometric check before reading
	// it.
	TierApplicationEnforced
	// TierHardwareKeystore means the stored vault key is sealed by a key held
	// in the device's secure hardware (Android TEE or StrongBox), which the
	// hardware uses only after a strong biometric check bound to that one
	// operation.
	TierHardwareKeystore
	// TierSystemKeystore means the sealing key is enforced by the operating
	// system's key store in the same way, but the device keeps it in software
	// rather than secure hardware.
	TierSystemKeystore
)

// String renders the tier for logs and settings copy.
func (tier Tier) String() string {
	switch tier {
	case TierSecureEnclave:
		return "secure-enclave"
	case TierApplicationEnforced:
		return "application-enforced"
	case TierHardwareKeystore:
		return "hardware-keystore"
	case TierSystemKeystore:
		return "system-keystore"
	default:
		return "unavailable"
	}
}

// Tier reports that no mechanism is available.
func (Unsupported) Tier() Tier { return TierNone }

// HardwarePresent reports that no biometric hardware is usable.
func (Unsupported) HardwarePresent() bool { return false }
