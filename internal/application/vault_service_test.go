package application

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"passwordmanager/internal/domain"
	"passwordmanager/internal/storage"
)

func TestVaultServiceLifecycleCRUDSaveReopenAndPasswordChange(t *testing.T) {
	rootPath := t.TempDir()
	fileStore, err := storage.NewFileStore(rootPath)
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	t.Cleanup(func() { _ = fileStore.Close() })
	clock := newTestClock()
	service := NewVaultServiceWithClock(fileStore, clock.Now)

	if state := service.State(); state != domain.VaultClosed {
		t.Fatalf("initial State = %v, want VaultClosed", state)
	}
	if err := service.Create("personal.pmv", []byte("old password")); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if state := service.State(); state != domain.VaultUnlocked {
		t.Fatalf("State after Create = %v, want VaultUnlocked", state)
	}
	initial, err := service.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if initial.Version != CurrentVaultVersion ||
		len(initial.Credentials) != 0 ||
		initial.CreatedAt.IsZero() ||
		!initial.CreatedAt.Equal(initial.UpdatedAt) {
		t.Fatalf("created vault = %#v", initial)
	}

	inputTags := []string{"Work", "Primary"}
	added, err := service.AddCredential(domain.Credential{
		Title:    "Mail",
		Username: "person@example.com",
		Password: "PLAINTEXT-MARKER",
		URL:      "https://mail.example.com",
		Notes:    "Recovery enabled",
		Tags:     inputTags,
	})
	if err != nil {
		t.Fatalf("AddCredential: %v", err)
	}
	if added.ID == "" || added.CreatedAt.IsZero() ||
		!added.CreatedAt.Equal(added.UpdatedAt) {
		t.Fatalf("added credential = %#v", added)
	}
	inputTags[0] = "MUTATED INPUT"
	added.Tags[1] = "MUTATED RETURN"
	credentials, err := service.Credentials()
	if err != nil {
		t.Fatalf("Credentials: %v", err)
	}
	if got := credentials[0].Tags; got[0] != "Work" || got[1] != "Primary" {
		t.Fatalf("stored tags mutated through caller slice: %#v", got)
	}
	credentials[0].Tags[0] = "MUTATED SNAPSHOT"
	again, err := service.Credentials()
	if err != nil {
		t.Fatalf("Credentials(second): %v", err)
	}
	if again[0].Tags[0] != "Work" {
		t.Fatalf("stored tags mutated through returned slice: %#v", again[0].Tags)
	}

	results, err := service.Search("recovery")
	if err != nil {
		t.Fatalf("Search(notes): %v", err)
	}
	if len(results) != 1 || results[0].ID != added.ID {
		t.Fatalf("Search(notes) = %#v", results)
	}
	results, err = service.Search("primary")
	if err != nil {
		t.Fatalf("Search(tag): %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("Search(tag) returned %d results, want 1", len(results))
	}
	results[0].Tags[0] = "MUTATED SEARCH RESULT"
	afterSearchMutation, err := service.Credentials()
	if err != nil {
		t.Fatalf("Credentials after Search mutation: %v", err)
	}
	if afterSearchMutation[0].Tags[0] != "Work" {
		t.Fatalf(
			"stored tags mutated through Search result: %#v",
			afterSearchMutation[0].Tags,
		)
	}
	results, err = service.Search("plaintext-marker")
	if err != nil {
		t.Fatalf("Search(password): %v", err)
	}
	if len(results) != 0 {
		t.Fatal("Search unexpectedly searches password values")
	}

	if _, err := service.UpdateCredential(domain.Credential{
		ID:       "caller-selected-new-id",
		Title:    "Personal Mail",
		Password: "new secret",
	}); !errors.Is(err, ErrCredentialNotFound) {
		t.Fatalf("UpdateCredential(changed ID) error = %v", err)
	}
	spoofedCreatedAt := time.Date(1999, 1, 1, 0, 0, 0, 0, time.UTC)
	updated, err := service.UpdateCredential(domain.Credential{
		ID:        added.ID,
		Title:     "Personal Mail",
		Username:  "new@example.com",
		Password:  "new secret",
		Tags:      []string{"Personal"},
		CreatedAt: spoofedCreatedAt,
	})
	if err != nil {
		t.Fatalf("UpdateCredential: %v", err)
	}
	if updated.ID != added.ID ||
		!updated.CreatedAt.Equal(added.CreatedAt) ||
		!updated.UpdatedAt.After(added.UpdatedAt) {
		t.Fatalf("updated timestamps/ID = %#v, original %#v", updated, added)
	}
	if err := service.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}

	capturedVault := service.vault
	service.Lock()
	if state := service.State(); state != domain.VaultLocked {
		t.Fatalf("State after Lock = %v, want VaultLocked", state)
	}
	if capturedVault.Version != 0 ||
		capturedVault.Credentials != nil ||
		!capturedVault.CreatedAt.IsZero() {
		t.Fatalf("Lock did not clear captured in-memory vault: %#v", capturedVault)
	}
	if _, err := service.Credentials(); !errors.Is(err, ErrVaultNotUnlocked) {
		t.Fatalf("Credentials while locked error = %v", err)
	}
	if err := service.Save(); !errors.Is(err, ErrVaultNotUnlocked) {
		t.Fatalf("Save while locked error = %v", err)
	}

	if err := service.Open("personal.pmv", []byte("wrong password")); !errors.Is(
		err,
		storage.ErrAuthentication,
	) {
		t.Fatalf("Open(wrong password) error = %v, want ErrAuthentication", err)
	}
	if err := service.Open("personal.pmv", []byte("old password")); err != nil {
		t.Fatalf("Open(old password): %v", err)
	}
	reopened, err := service.Credentials()
	if err != nil {
		t.Fatalf("Credentials after reopen: %v", err)
	}
	if len(reopened) != 1 ||
		reopened[0].Title != "Personal Mail" ||
		reopened[0].Password != "new secret" {
		t.Fatalf("reopened credentials = %#v", reopened)
	}

	if err := service.ChangeMasterPassword([]byte("new password")); err != nil {
		t.Fatalf("ChangeMasterPassword: %v", err)
	}
	for _, name := range []string{"personal.pmv.backup", "personal.pmv"} {
		container, err := os.ReadFile(filepath.Join(rootPath, name))
		if err != nil {
			t.Fatalf("ReadFile(%s): %v", name, err)
		}
		if _, err := storage.Open(
			container,
			[]byte("old password"),
		); !errors.Is(err, storage.ErrAuthentication) {
			t.Fatalf("%s still opens with old password: %v", name, err)
		}
		if _, err := storage.Open(
			container,
			[]byte("new password"),
		); err != nil {
			t.Fatalf("%s does not open with new password: %v", name, err)
		}
	}
	service.Lock()
	if err := service.Open("personal.pmv", []byte("old password")); !errors.Is(
		err,
		storage.ErrAuthentication,
	) {
		t.Fatalf("Open(old password after change) error = %v", err)
	}
	if err := service.Open("personal.pmv", []byte("new password")); err != nil {
		t.Fatalf("Open(new password): %v", err)
	}
	second, err := service.AddCredential(domain.Credential{
		Title:    "Second",
		Password: "second secret",
		Tags:     []string{"keep-me"},
	})
	if err != nil {
		t.Fatalf("AddCredential(second): %v", err)
	}
	if err := service.DeleteCredential(added.ID); err != nil {
		t.Fatalf("DeleteCredential: %v", err)
	}
	remaining, err := service.Credentials()
	if err != nil {
		t.Fatalf("Credentials after shifted delete: %v", err)
	}
	if len(remaining) != 1 ||
		remaining[0].ID != second.ID ||
		len(remaining[0].Tags) != 1 ||
		remaining[0].Tags[0] != "keep-me" {
		t.Fatalf("shifted credential corrupted by delete: %#v", remaining)
	}
	if err := service.DeleteCredential(added.ID); !errors.Is(err, ErrCredentialNotFound) {
		t.Fatalf("DeleteCredential(missing) error = %v", err)
	}
	if err := service.DeleteCredential(second.ID); err != nil {
		t.Fatalf("DeleteCredential(second): %v", err)
	}
	if remaining, err := service.Credentials(); err != nil || len(remaining) != 0 {
		t.Fatalf("Credentials after delete = %#v, %v", remaining, err)
	}
}

func TestVaultServiceChangeMasterPasswordRollsBackOnFilesystemWriteFailure(
	t *testing.T,
) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows directory write permissions do not use Unix mode bits")
	}

	rootPath := filepath.Join(t.TempDir(), "vaults")
	fileStore, err := storage.NewFileStore(rootPath)
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(rootPath, 0o700)
		_ = fileStore.Close()
	})
	service := NewVaultServiceWithClock(fileStore, newTestClock().Now)
	if err := service.Create("vault.pmv", []byte("old password")); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := os.Chmod(rootPath, 0o500); err != nil {
		t.Fatalf("Chmod(read-only): %v", err)
	}
	changeErr := service.ChangeMasterPassword([]byte("new password"))
	if err := os.Chmod(rootPath, 0o700); err != nil {
		t.Fatalf("Chmod(writable): %v", err)
	}
	if changeErr == nil {
		t.Skip("test process bypassed directory write permissions")
	}

	if err := service.Save(); err != nil {
		t.Fatalf("old session unusable after filesystem failure: %v", err)
	}
	service.Lock()
	if err := service.Open("vault.pmv", []byte("old password")); err != nil {
		t.Fatalf("Open(old password after filesystem rollback): %v", err)
	}
}

func TestVaultServiceValidationAndStateErrors(t *testing.T) {
	store := newMemoryStore()
	service := NewVaultServiceWithClock(store, newTestClock().Now)

	if err := service.Save(); !errors.Is(err, ErrVaultNotUnlocked) {
		t.Fatalf("Save closed error = %v", err)
	}
	if err := service.Create("vault.pmv", nil); !errors.Is(err, ErrInvalidMasterPassword) {
		t.Fatalf("Create(empty password) error = %v", err)
	}
	if err := service.Create("vault.pmv", []byte("password")); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := service.Open("vault.pmv", []byte("password")); !errors.Is(
		err,
		ErrVaultAlreadyUnlocked,
	) {
		t.Fatalf("Open while unlocked error = %v", err)
	}
	if _, err := service.AddCredential(domain.Credential{
		Password: "secret",
	}); !errors.Is(err, ErrInvalidCredential) {
		t.Fatalf("AddCredential(missing title) error = %v", err)
	}
	if _, err := service.AddCredential(domain.Credential{
		Title: "Title",
	}); !errors.Is(err, ErrInvalidCredential) {
		t.Fatalf("AddCredential(missing password) error = %v", err)
	}
	if service.IsDirty() {
		t.Fatal("rejected credential mutation marked service dirty")
	}
	if _, err := service.UpdateCredential(domain.Credential{
		Title:    "Title",
		Password: "secret",
	}); !errors.Is(err, ErrInvalidCredential) {
		t.Fatalf("UpdateCredential(missing ID) error = %v", err)
	}
	if err := service.ChangeMasterPassword(nil); !errors.Is(err, ErrInvalidMasterPassword) {
		t.Fatalf("ChangeMasterPassword(empty) error = %v", err)
	}
}

func TestVaultServiceChangeMasterPasswordRollsBackOnSaveFailure(t *testing.T) {
	store := newMemoryStore()
	service := NewVaultServiceWithClock(store, newTestClock().Now)
	if err := service.Create("vault.pmv", []byte("old password")); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, err := service.AddCredential(domain.Credential{
		Title:    "Entry",
		Password: "secret",
	}); err != nil {
		t.Fatalf("AddCredential: %v", err)
	}
	if err := service.Save(); err != nil {
		t.Fatalf("Save baseline: %v", err)
	}

	injected := errors.New("injected save failure")
	store.setSaveError(injected)
	if err := service.ChangeMasterPassword([]byte("new password")); !errors.Is(err, injected) {
		t.Fatalf("ChangeMasterPassword error = %v, want injected failure", err)
	}
	store.setSaveError(nil)
	if err := service.Save(); err != nil {
		t.Fatalf("old session unusable after rollback: %v", err)
	}
	service.Lock()
	if err := service.Open("vault.pmv", []byte("old password")); err != nil {
		t.Fatalf("Open(old password after rollback): %v", err)
	}
}

func TestVaultServiceAdoptsPasswordAfterDurabilityWarning(t *testing.T) {
	store := newMemoryStore()
	service := NewVaultServiceWithClock(store, newTestClock().Now)
	if err := service.Create("vault.pmv", []byte("old password")); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, err := service.AddCredential(domain.Credential{
		Title:    "Entry",
		Password: "secret",
	}); err != nil {
		t.Fatalf("AddCredential: %v", err)
	}
	injected := errors.New("injected directory sync failure")
	warning := &storage.PublicationError{
		Operation:        "replace password",
		PrimaryCommitted: true,
		Err:              injected,
	}
	store.setReplaceAfterCommitError(warning)
	changeErr := service.ChangeMasterPassword([]byte("new password"))
	if !errors.Is(changeErr, storage.ErrDurabilityUncertain) ||
		!errors.Is(changeErr, injected) {
		t.Fatalf("ChangeMasterPassword error = %v, want durability warning", changeErr)
	}
	if service.IsDirty() {
		t.Fatal("committed password change did not clear dirty state")
	}
	store.setReplaceAfterCommitError(nil)
	if err := service.Lock(); err != nil {
		t.Fatalf("Lock: %v", err)
	}
	if err := service.Open(
		"vault.pmv",
		[]byte("old password"),
	); !errors.Is(err, storage.ErrAuthentication) {
		t.Fatalf("Open(old password) error = %v", err)
	}
	if err := service.Open(
		"vault.pmv",
		[]byte("new password"),
	); err != nil {
		t.Fatalf("Open(new password): %v", err)
	}
}

func TestVaultServiceKeepsOldSessionAfterPartialPasswordPublication(
	t *testing.T,
) {
	store := newMemoryStore()
	service := NewVaultServiceWithClock(store, newTestClock().Now)
	if err := service.Create("vault.pmv", []byte("old password")); err != nil {
		t.Fatalf("Create: %v", err)
	}
	injected := &storage.PublicationError{
		Operation: "publish new-password primary",
		Err:       errors.New("injected primary failure"),
	}
	store.setReplaceBeforePrimaryError(injected)
	if err := service.ChangeMasterPassword(
		[]byte("new password"),
	); !errors.Is(err, storage.ErrPartialPublication) {
		t.Fatalf("ChangeMasterPassword error = %v, want partial publication", err)
	}
	store.setReplaceBeforePrimaryError(nil)
	if err := service.Save(); err != nil {
		t.Fatalf("old session unusable after partial publication: %v", err)
	}
	if err := service.Lock(); err != nil {
		t.Fatalf("Lock: %v", err)
	}
	if err := service.Open(
		"vault.pmv",
		[]byte("old password"),
	); err != nil {
		t.Fatalf("Open(old password): %v", err)
	}
}

func TestVaultServiceRejectsAuthenticatedInvalidVaultJSON(t *testing.T) {
	store := newMemoryStore()
	container, err := storage.Seal([]byte("{not-json"), []byte("password"))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	store.files["invalid.pmv"] = container
	service := NewVaultService(store)

	if err := service.Open("invalid.pmv", []byte("password")); !errors.Is(
		err,
		ErrInvalidVaultData,
	) {
		t.Fatalf("Open(invalid JSON) error = %v, want ErrInvalidVaultData", err)
	}
	if state := service.State(); state != domain.VaultClosed {
		t.Fatalf("State after invalid Open = %v, want VaultClosed", state)
	}
}

func TestVaultServiceLockRefusesDirtyStateAndExplicitDiscardLocks(
	t *testing.T,
) {
	service := NewVaultServiceWithClock(newMemoryStore(), newTestClock().Now)
	if err := service.Create("vault.pmv", []byte("password")); err != nil {
		t.Fatalf("Create: %v", err)
	}
	added, err := service.AddCredential(domain.Credential{
		Title:    "Entry",
		Password: "secret",
	})
	if err != nil {
		t.Fatalf("AddCredential: %v", err)
	}
	if !service.IsDirty() {
		t.Fatal("successful mutation did not mark service dirty")
	}
	if err := service.Lock(); !errors.Is(err, ErrUnsavedChanges) {
		t.Fatalf("Lock error = %v, want ErrUnsavedChanges", err)
	}
	if service.State() != domain.VaultUnlocked {
		t.Fatal("failed Lock changed lifecycle state")
	}
	credentials, err := service.Credentials()
	if err != nil || len(credentials) != 1 ||
		credentials[0].ID != added.ID {
		t.Fatalf("failed Lock changed data: %#v, %v", credentials, err)
	}

	service.DiscardAndLock()
	if service.State() != domain.VaultLocked || service.IsDirty() {
		t.Fatal("DiscardAndLock did not clear dirty state and lock")
	}
	if _, err := service.Credentials(); !errors.Is(
		err,
		ErrVaultNotUnlocked,
	) {
		t.Fatalf("Credentials after discard error = %v", err)
	}
}

func TestVaultServiceRestoreSnapshotClearsFailedMutationState(
	t *testing.T,
) {
	service := NewVaultServiceWithClock(
		newMemoryStore(),
		newTestClock().Now,
	)
	if err := service.Create("vault.pmv", []byte("password")); err != nil {
		t.Fatalf("Create: %v", err)
	}
	baseline, err := service.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if _, err := service.AddCredential(domain.Credential{
		Title:    "Entry",
		Password: "secret",
	}); err != nil {
		t.Fatalf("AddCredential: %v", err)
	}
	if err := service.RestoreSnapshot(baseline); err != nil {
		t.Fatalf("RestoreSnapshot: %v", err)
	}
	if service.IsDirty() {
		t.Fatal("restored snapshot remained dirty")
	}
	credentials, err := service.Credentials()
	if err != nil {
		t.Fatalf("Credentials: %v", err)
	}
	if len(credentials) != 0 {
		t.Fatalf("restored credentials = %#v", credentials)
	}
	if err := service.Lock(); err != nil {
		t.Fatalf("Lock after restore: %v", err)
	}
}

func TestVaultServiceConcurrentModificationPreservesDirtyState(
	t *testing.T,
) {
	rootPath := t.TempDir()
	firstStore, err := storage.NewFileStore(rootPath)
	if err != nil {
		t.Fatalf("NewFileStore(first): %v", err)
	}
	t.Cleanup(func() { _ = firstStore.Close() })
	secondStore, err := storage.NewFileStore(rootPath)
	if err != nil {
		t.Fatalf("NewFileStore(second): %v", err)
	}
	t.Cleanup(func() { _ = secondStore.Close() })
	first := NewVaultServiceWithClock(firstStore, newTestClock().Now)
	second := NewVaultServiceWithClock(secondStore, newTestClock().Now)
	password := []byte("password")
	if err := first.Create("vault.pmv", password); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := second.Open("vault.pmv", password); err != nil {
		t.Fatalf("Open(second): %v", err)
	}
	if _, err := first.AddCredential(domain.Credential{
		Title:    "First",
		Password: "secret",
	}); err != nil {
		t.Fatalf("AddCredential(first): %v", err)
	}
	if _, err := second.AddCredential(domain.Credential{
		Title:    "Second",
		Password: "secret",
	}); err != nil {
		t.Fatalf("AddCredential(second): %v", err)
	}
	if err := first.Save(); err != nil {
		t.Fatalf("Save(first): %v", err)
	}
	if err := second.Save(); !errors.Is(
		err,
		storage.ErrConcurrentModification,
	) {
		t.Fatalf("Save(second) error = %v, want concurrent modification", err)
	}
	if !second.IsDirty() {
		t.Fatal("conflicting save cleared dirty state")
	}
	if err := second.Lock(); !errors.Is(err, ErrUnsavedChanges) {
		t.Fatalf("Lock after conflict error = %v", err)
	}
}

func TestVaultServiceOversizedMutationIsTransactional(t *testing.T) {
	service := NewVaultServiceWithClock(newMemoryStore(), newTestClock().Now)
	if err := service.Create("vault.pmv", []byte("password")); err != nil {
		t.Fatalf("Create: %v", err)
	}
	oversized := strings.Repeat("x", storage.MaxPlaintextLength)
	if _, err := service.AddCredential(domain.Credential{
		Title:    "Too large",
		Password: oversized,
	}); !errors.Is(err, storage.ErrPlaintextTooLarge) {
		t.Fatalf("AddCredential error = %v, want ErrPlaintextTooLarge", err)
	}
	if service.IsDirty() {
		t.Fatal("failed oversized mutation marked service dirty")
	}
	credentials, err := service.Credentials()
	if err != nil || len(credentials) != 0 {
		t.Fatalf("oversized mutation changed vault: %#v, %v", credentials, err)
	}
}

func TestVaultServiceRejectsFutureVaultVersionDistinctly(t *testing.T) {
	store := newMemoryStore()
	futureJSON := []byte(
		`{"version":2,"credentials":[],"created_at":` +
			`"2026-07-25T12:00:00Z","updated_at":` +
			`"2026-07-25T12:00:00Z"}`,
	)
	container, err := storage.Seal(futureJSON, []byte("password"))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	store.files["future.pmv"] = container
	service := NewVaultService(store)
	if err := service.Open(
		"future.pmv",
		[]byte("password"),
	); !errors.Is(err, ErrUnsupportedVaultVersion) {
		t.Fatalf(
			"Open(future version) error = %v, want unsupported version",
			err,
		)
	}
}

func TestVaultServiceRejectsAuthenticatedOutOfOrderTimestamps(t *testing.T) {
	store := newMemoryStore()
	invalidJSON := []byte(
		`{"version":1,"credentials":[],"created_at":` +
			`"2026-07-25T13:00:00Z","updated_at":` +
			`"2026-07-25T12:00:00Z"}`,
	)
	container, err := storage.Seal(invalidJSON, []byte("password"))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	store.files["invalid-time.pmv"] = container
	service := NewVaultService(store)
	if err := service.Open(
		"invalid-time.pmv",
		[]byte("password"),
	); !errors.Is(err, ErrInvalidVaultData) {
		t.Fatalf(
			"Open(out-of-order timestamps) error = %v, want invalid data",
			err,
		)
	}
}

func TestVaultServiceConcurrentAccess(t *testing.T) {
	store := newMemoryStore()
	service := NewVaultServiceWithClock(store, newTestClock().Now)
	if err := service.Create("vault.pmv", []byte("password")); err != nil {
		t.Fatalf("Create: %v", err)
	}

	const credentialCount = 64
	var wait sync.WaitGroup
	errorsChannel := make(chan error, credentialCount*2)
	for index := 0; index < credentialCount; index++ {
		index := index
		wait.Add(2)
		go func() {
			defer wait.Done()
			_, err := service.AddCredential(domain.Credential{
				Title:    fmt.Sprintf("Entry %02d", index),
				Password: "secret",
				Tags:     []string{"concurrent"},
			})
			errorsChannel <- err
		}()
		go func() {
			defer wait.Done()
			_, err := service.Search("entry")
			errorsChannel <- err
		}()
	}
	wait.Wait()
	close(errorsChannel)
	for err := range errorsChannel {
		if err != nil {
			t.Fatalf("concurrent operation: %v", err)
		}
	}

	credentials, err := service.Credentials()
	if err != nil {
		t.Fatalf("Credentials: %v", err)
	}
	if len(credentials) != credentialCount {
		t.Fatalf("credential count = %d, want %d", len(credentials), credentialCount)
	}
	ids := make(map[string]struct{}, credentialCount)
	for _, credential := range credentials {
		if _, exists := ids[credential.ID]; exists {
			t.Fatalf("duplicate random credential ID: %s", credential.ID)
		}
		ids[credential.ID] = struct{}{}
	}
}

type testClock struct {
	nanos atomic.Int64
}

func newTestClock() *testClock {
	clock := &testClock{}
	clock.nanos.Store(time.Date(2026, 7, 25, 12, 0, 0, 0, time.UTC).UnixNano())
	return clock
}

func (clock *testClock) Now() time.Time {
	return time.Unix(0, clock.nanos.Add(int64(time.Second))).UTC()
}

type memoryStore struct {
	mu                      sync.Mutex
	files                   map[string][]byte
	saveErr                 error
	replaceBeforePrimaryErr error
	replaceAfterCommitErr   error
}

func newMemoryStore() *memoryStore {
	return &memoryStore{files: make(map[string][]byte)}
}

func (store *memoryStore) Create(
	name string,
	container []byte,
) (storage.Revision, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	if _, exists := store.files[name]; exists {
		return storage.Revision{}, storage.ErrVaultAlreadyExists
	}
	store.files[name] = bytes.Clone(container)
	return storage.ContainerRevision(container), nil
}

func (store *memoryStore) Load(
	name string,
) ([]byte, storage.Revision, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	container, exists := store.files[name]
	if !exists {
		return nil, storage.Revision{}, storage.ErrVaultNotFound
	}
	return bytes.Clone(container), storage.ContainerRevision(container), nil
}

func (store *memoryStore) Save(
	name string,
	container []byte,
	expected storage.Revision,
) (storage.Revision, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.saveErr != nil {
		return storage.Revision{}, store.saveErr
	}
	previous, exists := store.files[name]
	if !exists {
		return storage.Revision{}, storage.ErrVaultNotFound
	}
	if storage.ContainerRevision(previous) != expected {
		return storage.Revision{}, storage.ErrConcurrentModification
	}
	store.files[name+".backup"] = bytes.Clone(previous)
	store.files[name] = bytes.Clone(container)
	return storage.ContainerRevision(container), nil
}

func (store *memoryStore) ReplacePassword(
	name string,
	backupContainer, primaryContainer []byte,
	expected storage.Revision,
) (storage.Revision, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.saveErr != nil {
		return storage.Revision{}, store.saveErr
	}
	previous, exists := store.files[name]
	if !exists {
		return storage.Revision{}, storage.ErrVaultNotFound
	}
	if storage.ContainerRevision(previous) != expected {
		return storage.Revision{}, storage.ErrConcurrentModification
	}
	store.files[name+".backup"] = bytes.Clone(backupContainer)
	if store.replaceBeforePrimaryErr != nil {
		return storage.Revision{}, store.replaceBeforePrimaryErr
	}
	store.files[name] = bytes.Clone(primaryContainer)
	revision := storage.ContainerRevision(primaryContainer)
	return revision, store.replaceAfterCommitErr
}

func (store *memoryStore) setSaveError(err error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.saveErr = err
}

func (store *memoryStore) setReplaceAfterCommitError(err error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.replaceAfterCommitErr = err
}

func (store *memoryStore) setReplaceBeforePrimaryError(err error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.replaceBeforePrimaryErr = err
}
