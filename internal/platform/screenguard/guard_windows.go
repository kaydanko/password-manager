//go:build windows

package screenguard

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Display affinity values from winuser.h.
const (
	// wdaNone is the default: the window is captured normally.
	wdaNone uint32 = 0x00000000
	// wdaExcludeFromCapture hides the window from capture entirely. Unlike
	// the older WDA_MONITOR (which renders the window black in captures),
	// this removes it, and it does not disable Aero or transparency.
	// Requires Windows 10 version 2004 or newer.
	wdaExcludeFromCapture uint32 = 0x00000011
)

var (
	user32                       = windows.NewLazySystemDLL("user32.dll")
	procSetWindowDisplayAffinity = user32.NewProc("SetWindowDisplayAffinity")
	procGetWindowDisplayAffinity = user32.NewProc("GetWindowDisplayAffinity")
)

// DisplayAffinityGuard excludes an HWND from capture using
// SetWindowDisplayAffinity.
type DisplayAffinityGuard struct{}

// Available reports whether the running Windows build supports the call.
//
// SetWindowDisplayAffinity has existed since Windows 7, but
// WDA_EXCLUDEFROMCAPTURE — the value that actually hides the window rather
// than blacking it out — arrived in Windows 10 2004. On older builds the call
// fails, so probing the export is not enough on its own; the real check is
// whether Protect succeeds.
func (DisplayAffinityGuard) Available() bool {
	return procSetWindowDisplayAffinity.Find() == nil
}

// Protect excludes the window from capture.
func (DisplayAffinityGuard) Protect(handle uintptr) error {
	return setAffinity(handle, wdaExcludeFromCapture)
}

// Unprotect restores normal capture behaviour.
func (DisplayAffinityGuard) Unprotect(handle uintptr) error {
	return setAffinity(handle, wdaNone)
}

// Protected reads the affinity back from the OS.
func (DisplayAffinityGuard) Protected(handle uintptr) bool {
	if handle == 0 || procGetWindowDisplayAffinity.Find() != nil {
		return false
	}
	var affinity uint32
	// Taking the address of a local and handing it straight to a syscall is
	// the supported uintptr(unsafe.Pointer(...)) pattern: the conversion
	// happens in the Call argument list, so the pointer cannot be moved
	// between the conversion and the call.
	result, _, _ := procGetWindowDisplayAffinity.Call(
		handle,
		uintptr(unsafe.Pointer(&affinity)),
	)
	return result != 0 && affinity == wdaExcludeFromCapture
}

func setAffinity(handle uintptr, affinity uint32) error {
	if handle == 0 {
		return fmt.Errorf("%w: no native window handle", ErrUnavailable)
	}
	if err := procSetWindowDisplayAffinity.Find(); err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	result, _, callErr := procSetWindowDisplayAffinity.Call(
		handle,
		uintptr(affinity),
	)
	if result == 0 {
		return fmt.Errorf(
			"%w: SetWindowDisplayAffinity failed (%v). "+
				"WDA_EXCLUDEFROMCAPTURE needs Windows 10 2004 or newer",
			ErrUnavailable, callErr,
		)
	}
	return nil
}

// New returns the display-affinity guard on Windows.
func New() Guard { return DisplayAffinityGuard{} }

var _ Guard = DisplayAffinityGuard{}
