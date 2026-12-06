//go:build (!darwin && !windows && !android) || !cgo

package biometrics

// New returns a key store for builds without a biometric integration, such as
// Linux and any build without cgo. Reporting Unsupported is an
// application-build boundary rather than a claim about the device.
//
// Returning Unsupported rather than failing to build keeps every caller and
// every test path identical across platforms: the UI simply does not offer the
// option when Available reports false.
func New() KeyStore { return Unsupported{} }
