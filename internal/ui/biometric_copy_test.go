package ui

import (
	"errors"
	"strings"
	"testing"

	"passwordmanager/internal/platform/biometrics"
)

func TestBiometricCopyUsesPlatformTerms(t *testing.T) {
	tests := []struct {
		name       string
		goos       string
		want       []string
		mustNotUse []string
	}{
		{
			name:       "Windows",
			goos:       "windows",
			want:       []string{"Windows Hello", "Windows account"},
			mustNotUse: []string{"Mac", "Touch ID"},
		},
		{
			name:       "macOS",
			goos:       "darwin",
			want:       []string{"Mac", "Touch ID"},
			mustNotUse: []string{"Windows Hello"},
		},
		{
			name:       "other platforms",
			goos:       "linux",
			want:       []string{"Biometric unlock", "this build", "not integrated"},
			mustNotUse: []string{"Mac", "Touch ID", "Windows Hello"},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			copy := biometricCopyFor(test.goos)
			rendered := strings.Join([]string{
				copy.name,
				copy.unavailableReason,
				copy.hardwareUnavailableReason,
			}, " ")

			for _, expected := range test.want {
				if !strings.Contains(rendered, expected) {
					t.Errorf("platform copy %q does not contain %q", rendered, expected)
				}
			}
			for _, forbidden := range test.mustNotUse {
				if strings.Contains(rendered, forbidden) {
					t.Errorf("platform copy %q contains %q", rendered, forbidden)
				}
			}
		})
	}
}

func TestWindowsBiometricStrengthCopyDoesNotClaimMacProtection(t *testing.T) {
	rendered := biometricStrengthTextFor(
		biometrics.TierApplicationEnforced,
		"windows",
	)
	for _, expected := range []string{
		"application-enforced",
		"Windows DPAPI",
		"Windows Hello",
		"fingerprint, face, or PIN",
	} {
		if !strings.Contains(rendered, expected) {
			t.Errorf("Windows strength copy %q does not contain %q", rendered, expected)
		}
	}
	for _, forbidden := range []string{
		"macOS",
		"login keychain",
		"Apple Developer ID",
		"hardware-enforced",
	} {
		if strings.Contains(rendered, forbidden) {
			t.Errorf("Windows strength copy %q contains %q", rendered, forbidden)
		}
	}
}

func TestWindowsBiometricErrorsUseWindowsHelloTerms(t *testing.T) {
	tests := []error{
		ErrBiometricKeyStale,
		biometrics.ErrAuthenticationFailed,
		biometrics.ErrUnavailable,
		biometrics.ErrNotEnrolled,
	}
	for _, testErr := range tests {
		message, ok := biometricErrorMessageFor(testErr, "windows")
		if !ok {
			t.Fatalf("no biometric message for %v", testErr)
		}
		if !strings.Contains(message, "Windows Hello") {
			t.Errorf("message %q does not name Windows Hello", message)
		}
		if strings.Contains(message, "Touch ID") {
			t.Errorf("message %q contains Touch ID", message)
		}
	}

	if _, ok := biometricErrorMessageFor(errors.New("other"), "windows"); ok {
		t.Fatal("unrelated error was classified as biometric")
	}
}
