package ui

import (
	"testing"

	"fyne.io/fyne/v2"
	fynetest "fyne.io/fyne/v2/test"
)

func TestInstallScreenAppliesDesktopMinimumOnlyOnDesktop(t *testing.T) {
	tests := []struct {
		name        string
		mode        DeviceMode
		wantObjects int
	}{
		{name: "desktop", mode: DeviceMode{}, wantObjects: 3},
		{name: "mobile", mode: DeviceMode{Mobile: true}, wantObjects: 2},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fyneApp := fynetest.NewApp()
			t.Cleanup(fyneApp.Quit)
			shell := NewApplicationWithDeviceMode(
				fyneApp,
				NewController(&fakeService{}, &fakeGenerator{}),
				inertClipboard{},
				nil,
				true,
				t.TempDir(),
				test.mode,
			)
			t.Cleanup(shell.Shutdown)

			root, ok := shell.window.Content().(*fyne.Container)
			if !ok {
				t.Fatalf(
					"window content type = %T, want *fyne.Container",
					shell.window.Content(),
				)
			}
			if got := len(root.Objects); got != test.wantObjects {
				t.Fatalf("stack objects = %d, want %d", got, test.wantObjects)
			}
		})
	}
}
