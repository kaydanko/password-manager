//go:build darwin && cgo

package screenguard

/*
#cgo CFLAGS: -x objective-c -fobjc-arc
#cgo LDFLAGS: -framework Cocoa
#include <stdint.h>
#include "guard_darwin.h"
*/
import "C"

import "fmt"

// AppKitGuard excludes an NSWindow from capture via NSWindowSharingNone.
//
// The zero value is ready to use. It keeps no state: Protected reads the
// property back from AppKit, so a caller cannot be told the window is
// protected when the call silently failed.
type AppKitGuard struct{}

// Available reports true: every supported macOS version has sharingType.
func (AppKitGuard) Available() bool { return true }

// Protect excludes the window from screenshots, recording, and sharing.
func (AppKitGuard) Protect(handle uintptr) error {
	return applySharing(handle, true)
}

// Unprotect restores normal capture behaviour.
func (AppKitGuard) Unprotect(handle uintptr) error {
	return applySharing(handle, false)
}

// Protected reads the live sharingType back from AppKit.
func (AppKitGuard) Protected(handle uintptr) bool {
	if handle == 0 {
		return false
	}
	return C.pm_screenguard_is_set(C.uintptr_t(handle)) == 1
}

func applySharing(handle uintptr, excluded bool) error {
	if handle == 0 {
		return fmt.Errorf("%w: no native window handle", ErrUnavailable)
	}
	flag := C.int(0)
	if excluded {
		flag = 1
	}
	if C.pm_screenguard_set(C.uintptr_t(handle), flag) != 1 {
		return fmt.Errorf("%w: AppKit rejected the window handle", ErrUnavailable)
	}
	return nil
}

// New returns the AppKit-backed guard on macOS.
func New() Guard { return AppKitGuard{} }

var _ Guard = AppKitGuard{}
