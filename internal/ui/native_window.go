package ui

import "fyne.io/fyne/v2/driver"

// nativeWindowHandle extracts the platform window pointer from the context
// Fyne hands to RunNative.
//
// The context type differs per platform and is not an interface, so this is a
// type switch rather than an assertion. An unrecognised context — Linux, or a
// driver with no native window — yields zero, which every caller treats as
// "no protection available" instead of guessing.
func nativeWindowHandle(context any) uintptr {
	switch native := context.(type) {
	case driver.MacWindowContext:
		return native.NSWindow
	case driver.WindowsWindowContext:
		return native.HWND
	default:
		return 0
	}
}
