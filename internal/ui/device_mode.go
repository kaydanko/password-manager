package ui

import "fyne.io/fyne/v2"

// DeviceMode captures the composition decisions that differ between desktop
// and mobile. Production resolves it from Fyne's current device; tests can
// inject a mode without replacing the toolkit driver.
type DeviceMode struct {
	Mobile bool
}

// CurrentDeviceMode resolves the current Fyne device at the UI composition
// boundary. Keeping this lookup out of individual screens makes the mobile
// branch deterministic for the lifetime of an application shell.
func CurrentDeviceMode() DeviceMode {
	return DeviceMode{Mobile: fyne.CurrentDevice().IsMobile()}
}
