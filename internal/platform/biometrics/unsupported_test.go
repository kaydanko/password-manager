package biometrics

import (
	"errors"
	"testing"
)

func TestUnsupportedKeyStoreNeverExposesAKey(t *testing.T) {
	store := Unsupported{}
	if store.Available() || store.HardwarePresent() || store.Enrolled("vault") {
		t.Fatal("unsupported key store advertised biometric capability")
	}
	if tier := store.Tier(); tier != TierNone {
		t.Fatalf("unsupported key store tier = %v, want unavailable", tier)
	}
	if err := store.Enroll("vault", []byte("key")); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Enroll error = %v, want ErrUnavailable", err)
	}
	key, err := store.Unlock("vault", "unlock")
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Unlock error = %v, want ErrUnavailable", err)
	}
	if key != nil {
		t.Fatalf("unsupported key store returned %d key bytes", len(key))
	}
	if err := store.Unenroll("vault"); err != nil {
		t.Fatalf("Unenroll: %v", err)
	}
}
