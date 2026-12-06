// Package screenguard excludes the application window from screen capture,
// screen recording, and screen sharing.
//
// The problem it solves is mundane and common: a user shares their screen in a
// call, or starts a stream or a recording, and the password manager is open
// behind or beside the shared window. Nothing about the vault's encryption
// helps there — the secrets are legitimately on screen for the person using
// them, and the capture pipeline copies whatever the compositor draws.
//
// Both desktop platforms provide a compositor-level opt-out:
//
//   - macOS: NSWindow.sharingType = NSWindowSharingNone
//   - Windows: SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE)
//
// In both cases the window is excluded by the OS itself, so the protection
// does not depend on the capturing application cooperating.
//
// # What this does not protect against
//
// This is a meaningful mitigation, not a guarantee, and the difference matters
// for a password manager:
//
//   - A camera pointed at the display captures everything.
//   - Screen-reader and accessibility APIs read the UI tree, not the
//     framebuffer, and are unaffected.
//   - A keylogger sees the master password as it is typed.
//   - Malware running as the same user can read this process's memory, where
//     decrypted credentials necessarily live while the vault is unlocked.
//   - On macOS, a process with Screen Recording permission that captures via
//     the display stream may still see excluded windows in some macOS
//     versions; exclusion is reliable for window capture and for the ordinary
//     sharing paths (screenshots, QuickTime, conferencing apps).
//
// The honest summary is that this stops accidental exposure, which is the
// realistic everyday risk, and does not stop a local attacker who is already
// running code as you.
//
// This package is a platform leaf. It deliberately does not import the UI
// toolkit and works on a raw native window handle, which the presentation
// layer obtains through Fyne's driver.NativeWindow and passes in.
package screenguard

import "errors"

// ErrUnavailable means this build or platform cannot exclude a window from
// capture. It is the expected result on Linux, where neither X11 nor Wayland
// offers a portable per-window capture opt-out.
var ErrUnavailable = errors.New("screen capture protection is unavailable")

// Guard toggles a native window's exclusion from screen capture.
//
// Handles are the platform's own window pointers: an NSWindow on macOS and an
// HWND on Windows. Passing a handle from the wrong platform, or a zero handle,
// must return an error rather than crash.
type Guard interface {
	// Available reports whether this build can exclude windows from capture.
	Available() bool

	// Protect excludes the window from capture, recording, and sharing.
	Protect(handle uintptr) error

	// Unprotect restores normal capture behaviour, so a user can deliberately
	// demonstrate or screen-share the application.
	Unprotect(handle uintptr) error

	// Protected reports the window's current state, read back from the OS
	// rather than from a cached value, so the UI cannot claim protection that
	// was never actually applied.
	Protected(handle uintptr) bool
}

// Unsupported is the Guard used when this build has no capture-exclusion
// integration. It does not imply that the operating system lacks such an API.
type Unsupported struct{}

// Available always reports false.
func (Unsupported) Available() bool { return false }

// Protect always fails with ErrUnavailable.
func (Unsupported) Protect(uintptr) error { return ErrUnavailable }

// Unprotect succeeds trivially: nothing was ever applied.
func (Unsupported) Unprotect(uintptr) error { return nil }

// Protected always reports false.
func (Unsupported) Protected(uintptr) bool { return false }

var _ Guard = Unsupported{}
