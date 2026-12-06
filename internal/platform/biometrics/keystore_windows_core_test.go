package biometrics

import (
	"errors"
	"reflect"
	"testing"
)

type fakeWindowsHelloBackend struct {
	available bool
	exists    bool
	loaded    []byte
	verifyErr error
	loadErr   error
	storeErr  error
	deleteErr error
	events    []string
	stored    []byte
}

func (backend *fakeWindowsHelloBackend) Available() bool {
	return backend.available
}

func (backend *fakeWindowsHelloBackend) CredentialExists(string) bool {
	backend.events = append(backend.events, "exists")
	return backend.exists
}

func (backend *fakeWindowsHelloBackend) StoreCredential(
	_ string,
	key []byte,
) error {
	backend.events = append(backend.events, "store")
	backend.stored = append([]byte(nil), key...)
	return backend.storeErr
}

func (backend *fakeWindowsHelloBackend) Verify(string) error {
	backend.events = append(backend.events, "verify")
	return backend.verifyErr
}

func (backend *fakeWindowsHelloBackend) LoadCredential(string) ([]byte, error) {
	backend.events = append(backend.events, "load")
	return append([]byte(nil), backend.loaded...), backend.loadErr
}

func (backend *fakeWindowsHelloBackend) DeleteCredential(string) error {
	backend.events = append(backend.events, "delete")
	return backend.deleteErr
}

func TestWindowsHelloUnlockAuthenticatesBeforeReadingCredential(t *testing.T) {
	backend := &fakeWindowsHelloBackend{
		available: true,
		exists:    true,
		loaded:    []byte("vault-key"),
	}
	store := windowsHelloKeyStore{backend: backend}

	key, err := store.Unlock("vault", "Unlock vault")
	if err != nil {
		t.Fatalf("Unlock() error = %v", err)
	}
	if string(key) != "vault-key" {
		t.Fatalf("Unlock() key = %q", key)
	}
	wantEvents := []string{"exists", "verify", "load"}
	if !reflect.DeepEqual(backend.events, wantEvents) {
		t.Fatalf("operation order = %v, want %v", backend.events, wantEvents)
	}
}

func TestWindowsHelloUnlockNeverReadsCredentialAfterFailedVerification(
	t *testing.T,
) {
	backend := &fakeWindowsHelloBackend{
		available: true,
		exists:    true,
		loaded:    []byte("must-not-be-read"),
		verifyErr: ErrAuthenticationFailed,
	}
	store := windowsHelloKeyStore{backend: backend}

	key, err := store.Unlock("vault", "Unlock vault")
	if !errors.Is(err, ErrAuthenticationFailed) {
		t.Fatalf("Unlock() error = %v", err)
	}
	if key != nil {
		t.Fatalf("Unlock() returned a key after failed verification")
	}
	wantEvents := []string{"exists", "verify"}
	if !reflect.DeepEqual(backend.events, wantEvents) {
		t.Fatalf("operation order = %v, want %v", backend.events, wantEvents)
	}
}

func TestWindowsHelloUnlockSkipsPromptWithoutEnrollment(t *testing.T) {
	backend := &fakeWindowsHelloBackend{available: true}
	store := windowsHelloKeyStore{backend: backend}

	_, err := store.Unlock("vault", "Unlock vault")
	if !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("Unlock() error = %v", err)
	}
	wantEvents := []string{"exists"}
	if !reflect.DeepEqual(backend.events, wantEvents) {
		t.Fatalf("operations = %v, want %v", backend.events, wantEvents)
	}
}

func TestWindowsHelloEnrollStoresOnlyProvidedVaultKey(t *testing.T) {
	backend := &fakeWindowsHelloBackend{available: true}
	store := windowsHelloKeyStore{backend: backend}
	key := []byte("derived-vault-key")

	if err := store.Enroll("vault", key); err != nil {
		t.Fatalf("Enroll() error = %v", err)
	}
	if !reflect.DeepEqual(backend.stored, key) {
		t.Fatalf("stored key = %q, want %q", backend.stored, key)
	}
	if store.Tier() != TierApplicationEnforced {
		t.Fatalf("Tier() = %v", store.Tier())
	}
}

func TestWindowsHelloUnavailableDoesNotStoreOrPrompt(t *testing.T) {
	backend := &fakeWindowsHelloBackend{}
	store := windowsHelloKeyStore{backend: backend}

	if store.Available() {
		t.Fatal("Available() = true")
	}
	if err := store.Enroll("vault", []byte("key")); !errors.Is(
		err,
		ErrUnavailable,
	) {
		t.Fatalf("Enroll() error = %v", err)
	}
	if _, err := store.Unlock("vault", "Unlock"); !errors.Is(
		err,
		ErrUnavailable,
	) {
		t.Fatalf("Unlock() error = %v", err)
	}
	if len(backend.events) != 0 {
		t.Fatalf("backend operations = %v", backend.events)
	}
}
