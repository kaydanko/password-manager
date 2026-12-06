//go:build (!darwin && !windows) || (darwin && !cgo)

package screenguard

// New returns a guard for builds without a capture-exclusion integration.
//
// Android provides FLAG_SECURE, but this Fyne window integration does not set
// it yet; returning Unsupported accurately describes this build without
// claiming that Android lacks the capability. Linux is different: X11 has no
// concept of excluding a window from capture — any client that can connect to
// the display can read any window —
// and Wayland's screencast portal negotiates at the surface or output level
// without an application-controlled exclusion flag. Reporting unavailable is
// therefore accurate rather than a missing feature, and the UI says so instead
// of implying protection that the display server cannot provide.
func New() Guard { return Unsupported{} }
