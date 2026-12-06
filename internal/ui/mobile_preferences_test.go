package ui

import (
	"strings"
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	fynetest "fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/widget"

	"passwordmanager/internal/platform/biometrics"
	"passwordmanager/internal/platform/screenguard"
)

var mobilePhoneOrientations = []struct {
	name string
	size fyne.Size
}{
	{name: "portrait", size: fyne.NewSize(360, 640)},
	{name: "landscape", size: fyne.NewSize(640, 360)},
}

func newMobilePreferencesShell(t *testing.T) *Application {
	t.Helper()
	fyneApp := fynetest.NewApp()
	fyneApp.Settings().SetTheme(NewAtelierTheme())
	shell := NewApplicationWithDeviceMode(
		fyneApp,
		NewController(&fakeService{}, &fakeGenerator{}),
		inertClipboard{},
		nil,
		false,
		t.TempDir(),
		DeviceMode{Mobile: true},
	)
	t.Cleanup(func() {
		shell.Shutdown()
		fyneApp.Quit()
	})
	return shell
}

func TestMobileSecurityUsesOneScrollableColumnAtPhoneSizes(t *testing.T) {
	for _, orientation := range mobilePhoneOrientations {
		t.Run(orientation.name, func(t *testing.T) {
			shell := newMobilePreferencesShell(t)
			content := shell.securityContent()
			scroll := container.NewVScroll(content)
			scroll.Resize(orientation.size)
			scroll.Refresh()

			if scroll.Direction != container.ScrollVerticalOnly {
				t.Fatalf("security scroll direction = %v, want vertical only", scroll.Direction)
			}
			if width := content.MinSize().Width; width > orientation.size.Width {
				t.Fatalf(
					"security content needs %.0fpx in a %.0fpx %s viewport",
					width,
					orientation.size.Width,
					orientation.name,
				)
			}

			selects := 0
			walkObjects(content, func(object fyne.CanvasObject) {
				if selectWidget, ok := object.(*widget.Select); ok && selectWidget.Visible() {
					selects++
				}
			})
			if selects < 3 {
				t.Fatalf("security exposes %d lock selectors, want at least 3", selects)
			}
		})
	}
}

func TestMobileSecurityFoldsEvenInLandscape(t *testing.T) {
	leading := newMinSizeRect(fyne.NewSize(220, 90))
	trailing := newMinSizeRect(fyne.NewSize(260, 110))
	columns := &foldingColumns{
		trailing: 0,
		gap:      20,
		stacked:  true,
	}

	columns.Layout(
		[]fyne.CanvasObject{leading, trailing},
		fyne.NewSize(608, 240),
	)

	if trailing.Position().Y <= leading.Position().Y {
		t.Fatal("mobile security columns stayed side by side in landscape")
	}
	if trailing.Size().Width != 608 {
		t.Fatalf(
			"mobile trailing column width = %.0f, want available 608px",
			trailing.Size().Width,
		)
	}
}

func TestMobilePreferencesFitAndRemainScrollableAtPhoneSizes(t *testing.T) {
	for _, orientation := range mobilePhoneOrientations {
		t.Run(orientation.name, func(t *testing.T) {
			shell := newMobilePreferencesShell(t)
			shell.window.Resize(orientation.size)
			shell.showSettings()

			overlay := shell.window.Canvas().Overlays().Top()
			if overlay == nil {
				t.Fatal("preferences dialog did not open")
			}
			if size := overlay.Size(); size.Width > orientation.size.Width ||
				size.Height > orientation.size.Height {
				t.Fatalf(
					"preferences overlay %v exceeds %s viewport %v",
					size,
					orientation.name,
					orientation.size,
				)
			}

			scroll := findScroll(overlay)
			if scroll == nil {
				t.Fatal("preferences has no scroll container")
			}
			if scroll.Direction != container.ScrollVerticalOnly {
				t.Fatalf("preferences scroll direction = %v, want vertical only", scroll.Direction)
			}
			if width := scroll.MinSize().Width; width >= 400 {
				t.Fatalf("mobile preferences still impose a %.0fpx desktop width", width)
			}

			var done, changePassword bool
			walkObjects(overlay, func(object fyne.CanvasObject) {
				button, ok := object.(*widget.Button)
				if !ok || !button.Visible() {
					return
				}
				done = done || strings.EqualFold(button.Text, "Done")
				changePassword = changePassword ||
					button.Text == "Change master password"
			})
			if !done || !changePassword {
				t.Fatalf(
					"preferences controls reachable: Done=%t ChangePassword=%t",
					done,
					changePassword,
				)
			}
		})
	}
}

func TestMobileSecurityStatesUnsupportedProtectionsHonestly(t *testing.T) {
	shell := newMobilePreferencesShell(t)
	// Android deliberately selects these adapters until an Android Keystore
	// biometric flow and FLAG_SECURE integration are implemented. Use the
	// concrete capability boundaries so this test cannot pass because a test
	// dependency was merely left nil.
	shell.controller.SetBiometrics(biometrics.Unsupported{}, "android-vault")
	shell.guard = screenguard.Unsupported{}
	if shell.controller.BiometricsAvailable() {
		t.Fatal("unsupported Android biometrics reported available")
	}
	if shell.ScreenGuardAvailable() {
		t.Fatal("unsupported Android screen guard reported available")
	}
	content := shell.securityContent()

	var copy strings.Builder
	walkObjects(content, func(object fyne.CanvasObject) {
		if label, ok := object.(*widget.Label); ok {
			copy.WriteString(label.Text)
			copy.WriteByte('\n')
		}
	})
	rendered := copy.String()
	unavailableBiometrics := unsupportedMobileBiometricCopy().unavailableReason
	if !strings.Contains(rendered, unavailableBiometrics) {
		t.Fatalf(
			"mobile security does not render the platform biometric "+
				"unavailable reason %q",
			unavailableBiometrics,
		)
	}
	if !strings.Contains(rendered, "secure-window integration is not implemented") {
		t.Fatal("mobile security does not explain unavailable screen capture protection")
	}
	for _, falseClaim := range []string{
		"not available on this platform",
		"platform offers no way",
	} {
		if strings.Contains(rendered, falseClaim) {
			t.Fatalf("mobile unsupported copy makes false platform claim %q", falseClaim)
		}
	}
}
