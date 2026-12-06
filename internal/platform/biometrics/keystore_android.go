//go:build android && cgo

package biometrics

// JVMRunner runs fn on a thread attached to the Android JVM and returns its
// error. vm is the JavaVM*, env the JNIEnv* of that thread, and ctx a global
// reference to the current Activity. The UI driver owns the JVM, so the
// composition root supplies the runner; this package never imports it.
type JVMRunner func(fn func(vm, env, ctx uintptr) error) error

// NewAndroid returns the BiometricPrompt and AndroidKeyStore backed key store.
// run must not be nil.
func NewAndroid(run JVMRunner) KeyStore {
	if run == nil {
		return Unsupported{}
	}
	return newAndroidKeystore(&jniBridge{run: run})
}

// New returns Unsupported on Android: the real adapter needs the JVM that the
// UI driver owns, so the composition root builds it with NewAndroid.
func New() KeyStore { return Unsupported{} }
