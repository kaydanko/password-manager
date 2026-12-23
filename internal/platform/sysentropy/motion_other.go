//go:build linux && (!android || !cgo)

package sysentropy

// motionSources reports no motion sensors: desktop Linux has no portable,
// unprivileged API for them, and an Android build without cgo cannot reach
// the NDK.
func motionSources() []Source { return nil }
