package ui

import (
	"errors"
	"strings"
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/widget"
)

func TestControllerValidatesAndBuildsDuressVaultSeed(t *testing.T) {
	service := &fakeService{}
	controller := NewController(
		service,
		&fakeGenerator{password: "927"},
	)

	if err := controller.ConfigureDuressPassword(
		"pressure password",
		"different password",
	); !errors.Is(err, ErrDuressPasswordConfirmation) {
		t.Fatalf("confirmation error = %v, want mismatch", err)
	}
	if service.duressPassword != nil {
		t.Fatal("service called after mismatched confirmation")
	}

	if err := controller.ConfigureDuressPassword(
		"короткий",
		"короткий",
	); !errors.Is(err, ErrDuressPasswordTooShort) {
		t.Fatalf("short password error = %v, want too short", err)
	}
	if service.duressPassword != nil {
		t.Fatal("service called after too-short duress password")
	}

	if err := controller.ConfigureDuressPassword(
		"pressure password",
		"pressure password",
	); !errors.Is(err, ErrDuressPasswordTooGuessable) {
		t.Fatalf("guessable password error = %v, want too guessable", err)
	}
	if service.duressPassword != nil {
		t.Fatal("service called after a guessable duress password")
	}

	const pressurePassword = "calm alternate password"
	if err := controller.ConfigureDuressPassword(
		pressurePassword,
		pressurePassword,
	); err != nil {
		t.Fatalf("ConfigureDuressPassword: %v", err)
	}
	if string(service.duressPassword) != pressurePassword {
		t.Fatalf(
			"service password = %q, want %q",
			service.duressPassword,
			pressurePassword,
		)
	}
	if len(service.duressSeed) != len(duressTemplates) {
		t.Fatalf(
			"seed entries = %d, want %d",
			len(service.duressSeed),
			len(duressTemplates),
		)
	}
	seen := make(map[string]bool)
	for _, credential := range service.duressSeed {
		if credential.Title == "" || credential.Username == "" ||
			credential.Password == "" {
			t.Fatalf("incomplete generated credential: %#v", credential)
		}
		seen[credential.Title] = true
	}
	for _, title := range []string{
		"Google", "Amazon", "Netflix", "GitHub", "Home Wi-Fi",
	} {
		if !seen[title] {
			t.Fatalf("generated seed is missing %q", title)
		}
	}
}

func TestControllerPropagatesDuressProvisioningError(t *testing.T) {
	expected := errors.New("provisioning failed")
	service := &fakeService{duressErr: expected}
	controller := NewController(
		service,
		&fakeGenerator{password: "927"},
	)
	if err := controller.ConfigureDuressPassword(
		"calm alternate password",
		"calm alternate password",
	); !errors.Is(err, expected) {
		t.Fatalf("ConfigureDuressPassword error = %v, want %v", err, expected)
	}
}

func TestSecurityScreenExplainsDuressAccess(t *testing.T) {
	shell, cleanup := newSecretsShell(t)
	defer cleanup()
	shell.showSecuritySection()

	if findButton(
		shell.window.Content(),
		"Set up duress password",
	) == nil {
		t.Fatal("Security & Backup is missing the duress setup action")
	}
	var copy strings.Builder
	walkObjects(shell.window.Content(), func(object fyne.CanvasObject) {
		if label, ok := object.(*widget.Label); ok {
			copy.WriteString(label.Text)
			copy.WriteByte(' ')
		}
	})
	rendered := copy.String()
	for _, phrase := range []string{
		"someone forces you to unlock",
		"separate, believable vault",
		"every edit is saved only",
	} {
		if !strings.Contains(rendered, phrase) {
			t.Fatalf("Security & Backup copy is missing %q", phrase)
		}
	}
}

func TestSecurityScreenHidesDuressAccessInsideDecoyVault(t *testing.T) {
	shell, cleanup := newSecretsShell(t)
	defer cleanup()
	service, ok := shell.controller.service.(*fakeService)
	if !ok {
		t.Fatal("test shell service is not a fakeService")
	}
	service.duressSession = true
	shell.showSecuritySection()

	if findButton(
		shell.window.Content(),
		"Set up duress password",
	) != nil {
		t.Fatal("decoy Security & Backup exposes the duress setup action")
	}
	var copy strings.Builder
	walkObjects(shell.window.Content(), func(object fyne.CanvasObject) {
		if label, ok := object.(*widget.Label); ok {
			copy.WriteString(label.Text)
			copy.WriteByte(' ')
		}
	})
	for _, phrase := range []string{
		"Duress access",
		"someone forces you to unlock",
		"separate, believable vault",
	} {
		if strings.Contains(copy.String(), phrase) {
			t.Fatalf("decoy Security & Backup exposes %q", phrase)
		}
	}
}
