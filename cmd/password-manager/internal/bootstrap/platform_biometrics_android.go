//go:build android && cgo

package bootstrap

import (
	"errors"

	"fyne.io/fyne/v2/driver"

	"passwordmanager/internal/platform/biometrics"
)

var errNoAndroidContext = errors.New("the Android JVM context is unavailable")

// newPlatformBiometrics builds the BiometricPrompt and AndroidKeyStore adapter.
// The JVM belongs to Fyne's driver, so the adapter receives a runner built on
// Fyne's public driver.RunNative instead of importing the UI framework.
func newPlatformBiometrics() biometrics.KeyStore {
	return biometrics.NewAndroid(func(fn func(vm, env, ctx uintptr) error) error {
		return driver.RunNative(func(context any) error {
			android, ok := context.(*driver.AndroidContext)
			if !ok || android == nil {
				return errNoAndroidContext
			}
			return fn(android.VM, android.Env, android.Ctx)
		})
	})
}
