//go:build !android || !cgo

package bootstrap

import "passwordmanager/internal/platform/biometrics"

// newPlatformBiometrics returns this platform's key store: Touch ID on macOS,
// Windows Hello on Windows, and Unsupported elsewhere.
func newPlatformBiometrics() biometrics.KeyStore {
	return biometrics.New()
}
