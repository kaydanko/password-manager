package ui

import (
	"errors"
	"runtime"

	"passwordmanager/internal/platform/biometrics"
)

type biometricCopy struct {
	name                      string
	unavailableReason         string
	hardwareUnavailableReason string
}

func currentBiometricCopy() biometricCopy {
	return biometricCopyFor(runtime.GOOS)
}

func unsupportedMobileBiometricCopy() biometricCopy {
	const reason = "Biometric unlock is unavailable in this mobile build " +
		"because secure device authentication is not integrated yet. Unlock " +
		"with your master password."
	return biometricCopy{
		name:                      "Biometric unlock",
		unavailableReason:         reason,
		hardwareUnavailableReason: reason,
	}
}

func biometricCopyFor(goos string) biometricCopy {
	switch goos {
	case "darwin":
		return biometricCopy{
			name: "Touch ID",
			unavailableReason: "This Mac has no usable Touch ID sensor, so " +
				"biometric unlock is not offered.",
			hardwareUnavailableReason: "Touch ID hardware was found, but " +
				"this build cannot store a key for it. Unlock with your " +
				"master password.",
		}
	case "windows":
		return biometricCopy{
			name: "Windows Hello",
			unavailableReason: "Windows Hello is not configured or available " +
				"for this Windows account. Set up Windows Hello in Windows " +
				"Settings, then reopen Security & Backup.",
			hardwareUnavailableReason: "Windows Hello is present, but cannot " +
				"verify this Windows account right now. Unlock with your " +
				"master password.",
		}
	default:
		return biometricCopy{
			name: "Biometric unlock",
			unavailableReason: "Biometric unlock is unavailable in this " +
				"build because secure device authentication is not integrated " +
				"for this platform yet. Unlock with your master password.",
			hardwareUnavailableReason: "Biometric hardware was found, but " +
				"this build cannot store a key for it. Unlock with your " +
				"master password.",
		}
	}
}

func currentBiometricErrorMessage(err error) (string, bool) {
	if runtime.GOOS == "android" {
		return currentAndroidBiometricCopy().errorMessage(err)
	}
	return biometricErrorMessageFor(err, runtime.GOOS)
}

func biometricErrorMessageFor(err error, goos string) (string, bool) {
	name := biometricCopyFor(goos).name
	switch {
	case errors.Is(err, ErrBiometricKeyStale):
		return name + " was turned off because the master password changed. " +
			"Unlock with your master password, then enable it again.", true
	case errors.Is(err, biometrics.ErrKeyInvalidated):
		return name + " was turned off because the enrolled biometrics " +
			"changed. Unlock with your master password, then enable it " +
			"again.", true
	case errors.Is(err, biometrics.ErrLockedOut):
		return name + " is paused after too many attempts. Use your " +
			"master password.", true
	case errors.Is(err, biometrics.ErrAuthenticationFailed):
		return name + " did not confirm your identity. Try again or use " +
			"your master password.", true
	case errors.Is(err, biometrics.ErrUnavailable),
		errors.Is(err, biometrics.ErrNotEnrolled):
		return name + " is not available for this vault. Use your master " +
			"password.", true
	default:
		return "", false
	}
}
