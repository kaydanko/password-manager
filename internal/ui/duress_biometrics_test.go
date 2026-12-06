package ui

import (
	"errors"
	"strings"
	"testing"

	"passwordmanager/internal/platform/biometrics"
)

// Biometric unlock is stored per vault file. Inside the decoy vault the
// security screen must neither show nor change the primary vault's entry.

func securityScreenText(t *testing.T, duress bool) string {
	t.Helper()
	store := &explainingKeyStore{availability: biometrics.AvailabilityReady}
	shell, cleanup := newAndroidBiometricShell(
		t,
		store,
		&fakeService{duressSession: duress},
	)
	defer cleanup()
	var text string
	onInterfaceThread(shell, func() {
		shell.unlocked = true
		shell.showMain()
		shell.showSecuritySection()
		text = renderedObjectText(shell.window.Content())
	})
	return text
}

func TestSecurityScreenShowsBiometricsOnlyInThePrimaryVault(t *testing.T) {
	copy := currentAndroidBiometricCopy()

	if text := securityScreenText(t, false); !strings.Contains(text, copy.offDetail) {
		t.Fatalf("the primary vault lacks the biometric card:\n%s", text)
	}
	text := securityScreenText(t, true)
	for _, phrase := range []string{copy.offDetail, copy.name} {
		if strings.Contains(text, phrase) {
			t.Fatalf("the decoy vault shows the biometric card (%q):\n%s", phrase, text)
		}
	}
}

func TestDecoyVaultCannotChangeThePrimaryBiometricEntry(t *testing.T) {
	service := &fakeService{}
	store := &explainingKeyStore{
		availability: biometrics.AvailabilityReady,
		stored:       true,
	}
	controller := NewController(service, &fakeGenerator{})
	controller.SetBiometrics(store, "vault")
	if err := controller.Unlock("correct horse battery staple"); err != nil {
		t.Fatal(err)
	}
	service.duressSession = true

	if err := controller.EnrollBiometrics(); !errors.Is(err, biometrics.ErrUnavailable) {
		t.Fatalf("EnrollBiometrics in the decoy vault = %v, want unavailable", err)
	}
	if err := controller.DisableBiometrics(); !errors.Is(err, biometrics.ErrUnavailable) {
		t.Fatalf("DisableBiometrics in the decoy vault = %v, want unavailable", err)
	}
	store.mu.Lock()
	enrolls, unenrolls := store.enrolls, store.unenrolls
	store.mu.Unlock()
	if enrolls != 0 || unenrolls != 0 {
		t.Fatalf("the decoy vault reached the key store: %d enrolls, %d unenrolls",
			enrolls, unenrolls)
	}
	if !controller.BiometricsStored() {
		t.Fatal("the primary vault's biometric entry is gone")
	}
}

func TestReenrollOfferWaitsForThePrimaryVault(t *testing.T) {
	service := &fakeService{}
	store := &explainingKeyStore{availability: biometrics.AvailabilityReady}
	controller := NewController(service, &fakeGenerator{})
	controller.SetBiometrics(store, "vault")
	// The system invalidated the key; the adapter already removed it.
	controller.biometricReenrollOffer.Store(true)

	service.duressSession = true
	if controller.TakeBiometricReenrollOffer() {
		t.Fatal("the decoy vault was offered to re-enable biometric unlock")
	}
	service.duressSession = false
	if !controller.TakeBiometricReenrollOffer() {
		t.Fatal("the decoy unlock used up the primary vault's re-enroll offer")
	}
}
