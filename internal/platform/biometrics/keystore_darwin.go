//go:build darwin && cgo

package biometrics

/*
#cgo CFLAGS: -x objective-c -fobjc-arc
#cgo LDFLAGS: -framework Foundation -framework LocalAuthentication -framework Security
#include <stdlib.h>
#include "keystore_darwin.h"
*/
import "C"

import (
	"fmt"
	"os"
	"runtime"
	"sync"
	"unsafe"
)

// debugStatus makes statusError include the raw OSStatus. Keychain failures
// here are usually configuration problems (an unsigned build gets -34018,
// errSecMissingEntitlement), and the collapsed error deliberately hides that.
// Set PM_BIOMETRICS_DEBUG=1 when diagnosing.
var debugStatus = os.Getenv("PM_BIOMETRICS_DEBUG") != ""

// keyBufferSize bounds a single vault key read. The stored value is a 32-byte
// XChaCha20-Poly1305 key; the extra room only exists so a future longer key
// does not silently truncate.
const keyBufferSize = 64

// errSecUserCanceled and errSecAuthFailed are the OSStatus values macOS
// returns for a dismissed or failed Touch ID prompt.
const (
	errSecUserCanceled     = -128
	errSecAuthFailed       = -25293
	errSecItemNotFound     = -25300
	errSecInteractionNotOK = -25308
)

// TouchID stores the vault key in the macOS keychain behind Touch ID.
//
// The zero value is ready to use. It holds no state: every operation goes
// straight to the keychain, so there is no in-process copy of the key to
// leak between calls.
type TouchID struct{}

var (
	capabilityOnce sync.Once
	activeTier     Tier
)

// detectTier picks the strongest mechanism this build can actually use.
//
// The probes are ordered strongest first and are cheap: each writes and
// immediately deletes a throwaway keychain item. The result is cached because
// it cannot change while the process runs.
func detectTier() Tier {
	capabilityOnce.Do(func() {
		if C.pm_biometrics_available() != 1 {
			activeTier = TierNone
			return
		}
		if C.pm_biometrics_keychain_usable() == 1 {
			activeTier = TierSecureEnclave
			return
		}
		if C.pm_keychain_usable() == 1 {
			activeTier = TierApplicationEnforced
			return
		}
		activeTier = TierNone
	})
	return activeTier
}

// Available reports whether Touch ID unlock can be offered at all.
func (TouchID) Available() bool { return detectTier() != TierNone }

// Tier reports which mechanism is in use, so settings can describe the actual
// strength rather than implying hardware enforcement it may not have.
func (TouchID) Tier() Tier { return detectTier() }

// HardwarePresent reports whether Touch ID hardware is usable at all.
func (TouchID) HardwarePresent() bool {
	return C.pm_biometrics_available() == 1
}

// Enrolled reports whether a key is stored for this vault. It does not prompt.
func (TouchID) Enrolled(vaultID string) bool {
	account := C.CString(vaultID)
	defer C.free(unsafe.Pointer(account))
	switch detectTier() {
	case TierSecureEnclave:
		return C.pm_biometrics_enrolled(account) == 1
	case TierApplicationEnforced:
		return C.pm_keychain_plain_exists(account) == 1
	default:
		return false
	}
}

// Enroll stores the vault key behind Touch ID, replacing any previous key.
func (TouchID) Enroll(vaultID string, key []byte) error {
	if len(key) == 0 {
		return ErrAuthenticationFailed
	}
	account := C.CString(vaultID)
	defer C.free(unsafe.Pointer(account))

	var status C.int
	switch detectTier() {
	case TierSecureEnclave:
		status = C.pm_biometrics_store(
			account, unsafe.Pointer(&key[0]), C.int(len(key)),
		)
	case TierApplicationEnforced:
		status = C.pm_keychain_plain_store(
			account, unsafe.Pointer(&key[0]), C.int(len(key)),
		)
	default:
		runtime.KeepAlive(key)
		return ErrUnavailable
	}
	runtime.KeepAlive(key)
	if status != 0 {
		return statusError(int(status))
	}
	return nil
}

// Unlock prompts for Touch ID and returns the stored vault key. The caller
// must wipe the returned slice.
func (TouchID) Unlock(vaultID, reason string) ([]byte, error) {
	account := C.CString(vaultID)
	defer C.free(unsafe.Pointer(account))
	prompt := C.CString(reason)
	defer C.free(unsafe.Pointer(prompt))

	buffer := make([]byte, keyBufferSize)
	var written C.int
	var status C.int

	switch detectTier() {
	case TierSecureEnclave:
		// The keychain itself prompts and refuses without biometry.
		status = C.pm_biometrics_load(
			account, prompt,
			unsafe.Pointer(&buffer[0]), C.int(len(buffer)), &written,
		)
	case TierApplicationEnforced:
		// Authenticate FIRST and abort on failure. The keychain would hand
		// the item over without this check, so it is the only thing standing
		// between a stored key and an unauthenticated read.
		if C.pm_biometrics_authenticate(prompt) != 1 {
			wipe(buffer)
			return nil, ErrAuthenticationFailed
		}
		status = C.pm_keychain_plain_load(
			account, unsafe.Pointer(&buffer[0]), C.int(len(buffer)), &written,
		)
	default:
		wipe(buffer)
		return nil, ErrUnavailable
	}

	if status != 0 {
		wipe(buffer)
		return nil, statusError(int(status))
	}

	key := make([]byte, int(written))
	copy(key, buffer[:int(written)])
	// The staging buffer held the key; clear it rather than leaving a second
	// copy for the garbage collector to release at its convenience.
	wipe(buffer)
	return key, nil
}

// Unenroll removes any stored key for this vault from both tiers, so a build
// that changes signing status cannot leave an orphaned item behind.
func (TouchID) Unenroll(vaultID string) error {
	account := C.CString(vaultID)
	defer C.free(unsafe.Pointer(account))
	first := C.pm_biometrics_delete(account)
	second := C.pm_keychain_plain_delete(account)
	if first != 0 {
		return statusError(int(first))
	}
	if second != 0 {
		return statusError(int(second))
	}
	return nil
}

// statusError maps an OSStatus onto this package's errors. A cancelled prompt
// and a rejected fingerprint deliberately collapse to the same error.
func statusError(status int) error {
	switch status {
	case errSecItemNotFound:
		return ErrNotEnrolled
	case errSecUserCanceled, errSecAuthFailed, errSecInteractionNotOK:
		return ErrAuthenticationFailed
	default:
		if debugStatus {
			return fmt.Errorf("%w: OSStatus %d", ErrAuthenticationFailed, status)
		}
		return ErrAuthenticationFailed
	}
}

func wipe(data []byte) {
	for index := range data {
		data[index] = 0
	}
	runtime.KeepAlive(data)
}

// New returns the Touch ID backed key store on macOS.
func New() KeyStore { return TouchID{} }

var _ KeyStore = TouchID{}
