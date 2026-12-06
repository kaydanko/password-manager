package biometrics

import (
	"os"
	"testing"
)

func TestProbe(t *testing.T) {
	if os.Getenv("PM_BIOMETRICS_INTEGRATION") != "1" {
		t.Skip("set PM_BIOMETRICS_INTEGRATION=1 to mutate the OS key store")
	}
	store := New()
	if !store.Available() {
		t.Skip("OS user verification is unavailable")
	}
	key := make([]byte, 32)
	const vaultID = "passwordmanager-integration-probe-vault"
	if err := store.Enroll(vaultID, key); err != nil {
		t.Fatalf("Enroll() error = %v", err)
	}
	if err := store.Unenroll(vaultID); err != nil {
		t.Fatalf("Unenroll() error = %v", err)
	}
}
