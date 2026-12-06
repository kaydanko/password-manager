package storage

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestFileStoreCreateSaveLoadAndBackup(t *testing.T) {
	rootPath := filepath.Join(t.TempDir(), "private", "vaults")
	store, err := NewFileStore(rootPath)
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	const marker = "PLAINTEXT-MARKER-DO-NOT-STORE"
	first := sealTestContainer(
		t,
		[]byte(`{"secret":"`+marker+`","revision":1}`),
		[]byte("password"),
	)
	second := sealTestContainer(
		t,
		[]byte(`{"secret":"`+marker+`","revision":2}`),
		[]byte("password"),
	)

	revision, err := store.Create("personal.pmv", first)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, err := os.Stat(filepath.Join(rootPath, "personal.pmv.backup")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("initial backup Stat error = %v, want not found", err)
	}
	assertStoredCiphertext(t, rootPath, "personal.pmv", first, marker)

	revision, err = store.Save("personal.pmv", second, revision)
	if err != nil {
		t.Fatalf("Save: %v", err)
	}
	assertStoredCiphertext(t, rootPath, "personal.pmv", second, marker)
	assertStoredCiphertext(t, rootPath, "personal.pmv.backup", first, marker)

	loaded, loadedRevision, err := store.Load("personal.pmv")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loadedRevision != revision {
		t.Fatal("Load returned a different revision")
	}
	if !bytes.Equal(loaded, second) {
		t.Fatal("Load returned bytes different from saved container")
	}
	assertNoTemporaryFiles(t, rootPath)

	if runtime.GOOS != "windows" {
		rootInfo, err := os.Stat(rootPath)
		if err != nil {
			t.Fatalf("Stat(root): %v", err)
		}
		if permissions := rootInfo.Mode().Perm(); permissions != 0o700 {
			t.Fatalf("root permissions = %o, want 700", permissions)
		}
		for _, name := range []string{"personal.pmv", "personal.pmv.backup"} {
			info, err := os.Stat(filepath.Join(rootPath, name))
			if err != nil {
				t.Fatalf("Stat(%s): %v", name, err)
			}
			if permissions := info.Mode().Perm(); permissions != 0o600 {
				t.Fatalf("%s permissions = %o, want 600", name, permissions)
			}
		}
	}
}

func TestFileStoreRejectsUnsafeNames(t *testing.T) {
	store, err := NewFileStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	unsafeNames := []string{
		"",
		".",
		"..",
		"../vault.pmv",
		"folder/vault.pmv",
		`folder\vault.pmv`,
		"/absolute.pmv",
		`C:\absolute.pmv`,
		"name..pmv",
		"CON",
		".pm-lock-user-controlled",
		rootLockFilename,
		strings.ToUpper(rootLockFilename),
		"vault.pmv.backup",
		"vault.pmv.",
		"vault\x00.pmv",
	}
	for _, name := range unsafeNames {
		t.Run(name, func(t *testing.T) {
			if _, _, err := store.Load(name); !errors.Is(err, ErrUnsafeVaultPath) {
				t.Fatalf("Load(%q) error = %v, want ErrUnsafeVaultPath", name, err)
			}
		})
	}
}

func TestFileStoreRejectsEmptyOversizedAndCorruptFiles(t *testing.T) {
	rootPath := t.TempDir()
	store, err := NewFileStore(rootPath)
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	if err := os.WriteFile(filepath.Join(rootPath, "empty.pmv"), nil, 0o600); err != nil {
		t.Fatalf("WriteFile(empty): %v", err)
	}
	if _, _, err := store.Load("empty.pmv"); !errors.Is(err, ErrVaultFileEmpty) {
		t.Fatalf("Load(empty) error = %v, want ErrVaultFileEmpty", err)
	}

	oversizedPath := filepath.Join(rootPath, "oversized.pmv")
	file, err := os.OpenFile(oversizedPath, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("OpenFile(oversized): %v", err)
	}
	if err := file.Truncate(int64(MaxContainerLength) + 1); err != nil {
		_ = file.Close()
		t.Fatalf("Truncate(oversized): %v", err)
	}
	if err := file.Close(); err != nil {
		t.Fatalf("Close(oversized): %v", err)
	}
	if _, _, err := store.Load("oversized.pmv"); !errors.Is(err, ErrVaultFileTooLarge) {
		t.Fatalf("Load(oversized) error = %v, want ErrVaultFileTooLarge", err)
	}

	if err := os.WriteFile(
		filepath.Join(rootPath, "corrupt.pmv"),
		[]byte(Magic),
		0o600,
	); err != nil {
		t.Fatalf("WriteFile(corrupt): %v", err)
	}
	if _, _, err := store.Load("corrupt.pmv"); !errors.Is(err, ErrInvalidFormat) {
		t.Fatalf("Load(corrupt) error = %v, want ErrInvalidFormat", err)
	}
}

func TestFileStoreRejectsSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating symlinks normally requires elevated privileges on Windows")
	}

	rootPath := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside.pmv")
	if err := os.WriteFile(outside, []byte("outside"), 0o600); err != nil {
		t.Fatalf("WriteFile(outside): %v", err)
	}
	if err := os.Symlink(outside, filepath.Join(rootPath, "linked.pmv")); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	store, err := NewFileStore(rootPath)
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	if _, _, err := store.Load("linked.pmv"); !errors.Is(err, ErrUnsafeVaultPath) {
		t.Fatalf("Load(symlink) error = %v, want ErrUnsafeVaultPath", err)
	}
}

func TestFileStoreRejectsRootLockSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating symlinks normally requires elevated privileges on Windows")
	}

	rootPath := t.TempDir()
	outsideLock := filepath.Join(t.TempDir(), "outside-lock")
	if err := os.WriteFile(outsideLock, nil, 0o600); err != nil {
		t.Fatalf("WriteFile(outside lock): %v", err)
	}
	if err := os.Symlink(
		outsideLock,
		filepath.Join(rootPath, rootLockFilename),
	); err != nil {
		t.Fatalf("Symlink(root lock): %v", err)
	}
	store, err := NewFileStore(rootPath)
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	container := sealTestContainer(t, []byte("vault"), []byte("password"))
	if _, err := store.Create("vault.pmv", container); !errors.Is(
		err,
		ErrUnsafeVaultPath,
	) {
		t.Fatalf(
			"Create with symlink root lock error = %v, want ErrUnsafeVaultPath",
			err,
		)
	}
}

func TestFileStoreCleansTemporaryFileAfterFailure(t *testing.T) {
	rootPath := t.TempDir()
	store, err := NewFileStore(rootPath)
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	injected := errors.New("injected rename failure")
	const marker = "TEMP-PLAINTEXT-MARKER"
	store.beforeRename = func(temporaryName, _ string) error {
		temporaryBytes, readErr := store.root.ReadFile(temporaryName)
		if readErr != nil {
			t.Fatalf("ReadFile(temporary): %v", readErr)
		}
		if !bytes.HasPrefix(temporaryBytes, []byte(Magic)) {
			t.Fatal("temporary file does not contain PMV1 ciphertext")
		}
		if bytes.Contains(temporaryBytes, []byte(marker)) {
			t.Fatal("temporary file contains plaintext marker")
		}
		return injected
	}

	container := sealTestContainer(t, []byte(marker), []byte("password"))
	if _, err := store.Create("vault.pmv", container); !errors.Is(err, injected) {
		t.Fatalf("Create error = %v, want injected failure", err)
	}
	assertNoTemporaryFiles(t, rootPath)
	if _, err := os.Stat(filepath.Join(rootPath, "vault.pmv")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("failed Create left primary file, Stat error = %v", err)
	}
}

func TestFileStoreFailedPrimaryReplacementKeepsPreviousVault(t *testing.T) {
	rootPath := t.TempDir()
	store, err := NewFileStore(rootPath)
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	first := sealTestContainer(t, []byte("first"), []byte("password"))
	second := sealTestContainer(t, []byte("second"), []byte("password"))
	revision, err := store.Create("vault.pmv", first)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	injected := errors.New("injected primary rename failure")
	renameCount := 0
	store.beforeRename = func(_, _ string) error {
		renameCount++
		if renameCount == 2 {
			return injected
		}
		return nil
	}
	if _, err := store.Save("vault.pmv", second, revision); !errors.Is(err, injected) ||
		!errors.Is(err, ErrPartialPublication) {
		t.Fatalf(
			"Save error = %v, want injected and ErrPartialPublication",
			err,
		)
	}
	primary, err := os.ReadFile(filepath.Join(rootPath, "vault.pmv"))
	if err != nil {
		t.Fatalf("ReadFile(primary): %v", err)
	}
	if !bytes.Equal(primary, first) {
		t.Fatal("failed replacement changed the primary vault")
	}
	backup, err := os.ReadFile(filepath.Join(rootPath, "vault.pmv.backup"))
	if err != nil {
		t.Fatalf("ReadFile(backup): %v", err)
	}
	if !bytes.Equal(backup, first) {
		t.Fatal("backup does not contain the previous valid vault")
	}
	assertNoTemporaryFiles(t, rootPath)
}

func TestFileStoreExistingAndMissingErrors(t *testing.T) {
	store, err := NewFileStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	container := sealTestContainer(t, []byte("secret"), []byte("password"))

	if _, _, err := store.Load("missing.pmv"); !errors.Is(err, ErrVaultNotFound) {
		t.Fatalf("Load(missing) error = %v, want ErrVaultNotFound", err)
	}
	if _, err := store.Save("missing.pmv", container, Revision{}); !errors.Is(err, ErrVaultNotFound) {
		t.Fatalf("Save(missing) error = %v, want ErrVaultNotFound", err)
	}
	if _, err := store.Create("vault.pmv", container); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, err := store.Create("vault.pmv", container); !errors.Is(err, ErrVaultAlreadyExists) {
		t.Fatalf("Create(existing) error = %v, want ErrVaultAlreadyExists", err)
	}
}

func TestFileStoreRejectsStaleRevisionAcrossInstances(t *testing.T) {
	rootPath := t.TempDir()
	firstStore, err := NewFileStore(rootPath)
	if err != nil {
		t.Fatalf("NewFileStore(first): %v", err)
	}
	t.Cleanup(func() { _ = firstStore.Close() })
	secondStore, err := NewFileStore(rootPath)
	if err != nil {
		t.Fatalf("NewFileStore(second): %v", err)
	}
	t.Cleanup(func() { _ = secondStore.Close() })

	first := sealTestContainer(t, []byte("first"), []byte("password"))
	second := sealTestContainer(t, []byte("second"), []byte("password"))
	stale := sealTestContainer(t, []byte("stale"), []byte("password"))
	revision, err := firstStore.Create("vault.pmv", first)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	_, staleRevision, err := secondStore.Load("vault.pmv")
	if err != nil {
		t.Fatalf("Load(second store): %v", err)
	}
	if staleRevision != revision {
		t.Fatal("instances disagreed on the initial revision")
	}
	if _, err := firstStore.Save("vault.pmv", second, revision); err != nil {
		t.Fatalf("Save(first store): %v", err)
	}
	if _, err := secondStore.Save(
		"vault.pmv",
		stale,
		staleRevision,
	); !errors.Is(err, ErrConcurrentModification) {
		t.Fatalf(
			"stale Save error = %v, want ErrConcurrentModification",
			err,
		)
	}
	loaded, _, err := firstStore.Load("vault.pmv")
	if err != nil {
		t.Fatalf("Load(final): %v", err)
	}
	if !bytes.Equal(loaded, second) {
		t.Fatal("stale save overwrote the committed container")
	}
}

func TestFileStoreSerializesCASWithRootOSLock(t *testing.T) {
	rootPath := t.TempDir()
	firstStore, err := NewFileStore(rootPath)
	if err != nil {
		t.Fatalf("NewFileStore(first): %v", err)
	}
	t.Cleanup(func() { _ = firstStore.Close() })
	secondStore, err := NewFileStore(rootPath)
	if err != nil {
		t.Fatalf("NewFileStore(second): %v", err)
	}
	t.Cleanup(func() { _ = secondStore.Close() })

	initial := sealTestContainer(t, []byte("initial"), []byte("password"))
	first := sealTestContainer(t, []byte("first"), []byte("password"))
	second := sealTestContainer(t, []byte("second"), []byte("password"))
	revision, err := firstStore.Create("vault.pmv", initial)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	assertRootLockSerializesSaves(
		t,
		firstStore,
		secondStore,
		"vault.pmv",
		"vault.pmv",
		first,
		second,
		revision,
	)
}

func TestFileStoreSerializesCaseAliasCASWithRootOSLock(t *testing.T) {
	rootPath := t.TempDir()
	firstStore, err := NewFileStore(rootPath)
	if err != nil {
		t.Fatalf("NewFileStore(first): %v", err)
	}
	t.Cleanup(func() { _ = firstStore.Close() })
	secondStore, err := NewFileStore(rootPath)
	if err != nil {
		t.Fatalf("NewFileStore(second): %v", err)
	}
	t.Cleanup(func() { _ = secondStore.Close() })

	const firstName = "AliasVault.pmv"
	const secondName = "aliasvault.pmv"
	initial := sealTestContainer(t, []byte("initial"), []byte("password"))
	first := sealTestContainer(t, []byte("first"), []byte("password"))
	second := sealTestContainer(t, []byte("second"), []byte("password"))
	revision, err := firstStore.Create(firstName, initial)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	firstInfo, err := os.Stat(filepath.Join(rootPath, firstName))
	if err != nil {
		t.Fatalf("Stat(%q): %v", firstName, err)
	}
	secondInfo, err := os.Stat(filepath.Join(rootPath, secondName))
	if errors.Is(err, fs.ErrNotExist) {
		t.Skip("filesystem is case-sensitive")
	}
	if err != nil {
		t.Fatalf("Stat(%q): %v", secondName, err)
	}
	if !os.SameFile(firstInfo, secondInfo) {
		t.Skip("filename spellings are not aliases on this filesystem")
	}

	_, aliasRevision, err := secondStore.Load(secondName)
	if err != nil {
		t.Fatalf("Load(case alias): %v", err)
	}
	if aliasRevision != revision {
		t.Fatal("case aliases did not load the same starting revision")
	}

	assertRootLockSerializesSaves(
		t,
		firstStore,
		secondStore,
		firstName,
		secondName,
		first,
		second,
		revision,
	)
}

func TestFileStoreUsesOnePersistentReservedRootLock(t *testing.T) {
	rootPath := t.TempDir()
	store, err := NewFileStore(rootPath)
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	for _, name := range []string{"first.pmv", "second.pmv"} {
		container := sealTestContainer(
			t,
			[]byte(name),
			[]byte("password"),
		)
		if _, err := store.Create(name, container); err != nil {
			t.Fatalf("Create(%q): %v", name, err)
		}
	}

	entries, err := os.ReadDir(rootPath)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	var internalNames []string
	for _, entry := range entries {
		if strings.HasPrefix(strings.ToLower(entry.Name()), ".pm-") {
			internalNames = append(internalNames, entry.Name())
		}
	}
	if len(internalNames) != 1 || internalNames[0] != rootLockFilename {
		t.Fatalf(
			"internal files = %q, want only %q",
			internalNames,
			rootLockFilename,
		)
	}
	if _, err := SafeVaultFilename(rootLockFilename); !errors.Is(
		err,
		ErrUnsafeVaultPath,
	) {
		t.Fatalf(
			"SafeVaultFilename(%q) error = %v, want ErrUnsafeVaultPath",
			rootLockFilename,
			err,
		)
	}
}

func assertRootLockSerializesSaves(
	t *testing.T,
	firstStore, secondStore *FileStore,
	firstName, secondName string,
	first, second []byte,
	revision Revision,
) {
	t.Helper()

	firstHoldingLock := make(chan struct{})
	firstPaused := make(chan struct{})
	secondAttemptedLock := make(chan struct{})
	secondAcquiredLock := make(chan struct{})
	releaseFirst := make(chan struct{})

	firstStore.afterLock = func() {
		close(firstHoldingLock)
	}
	firstStore.beforeRename = func(_, target string) error {
		if target == firstName+".backup" {
			close(firstPaused)
			<-releaseFirst
		}
		return nil
	}
	secondStore.beforeLock = func() {
		close(secondAttemptedLock)
	}
	secondStore.afterLock = func() {
		close(secondAcquiredLock)
	}

	results := make(chan error, 2)
	go func() {
		_, saveErr := firstStore.Save(firstName, first, revision)
		results <- saveErr
	}()
	<-firstHoldingLock
	<-firstPaused

	go func() {
		_, saveErr := secondStore.Save(secondName, second, revision)
		results <- saveErr
	}()
	<-secondAttemptedLock

	acquiredBeforeRelease := false
	select {
	case <-secondAcquiredLock:
		acquiredBeforeRelease = true
	case <-time.After(250 * time.Millisecond):
	}
	close(releaseFirst)

	var successes, conflicts int
	for range 2 {
		saveErr := <-results
		switch {
		case saveErr == nil:
			successes++
		case errors.Is(saveErr, ErrConcurrentModification):
			conflicts++
		default:
			t.Fatalf("concurrent Save error = %v", saveErr)
		}
	}
	if successes != 1 || conflicts != 1 {
		t.Fatalf(
			"concurrent outcomes = %d success, %d conflict",
			successes,
			conflicts,
		)
	}
	if acquiredBeforeRelease {
		t.Fatal("second writer acquired the root lock before the first released it")
	}
}

func TestFileStoreReportsPostPublicationDurabilityFailure(t *testing.T) {
	rootPath := t.TempDir()
	store, err := NewFileStore(rootPath)
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	initial := sealTestContainer(t, []byte("initial"), []byte("password"))
	replacement := sealTestContainer(
		t,
		[]byte("replacement"),
		[]byte("password"),
	)
	revision, err := store.Create("vault.pmv", initial)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	injected := errors.New("injected post-publication failure")
	store.afterRename = func(_, target string) error {
		if target == "vault.pmv" {
			return injected
		}
		return nil
	}
	committedRevision, saveErr := store.Save(
		"vault.pmv",
		replacement,
		revision,
	)
	if !errors.Is(saveErr, injected) ||
		!errors.Is(saveErr, ErrDurabilityUncertain) {
		t.Fatalf(
			"Save error = %v, want injected and ErrDurabilityUncertain",
			saveErr,
		)
	}
	if committedRevision != ContainerRevision(replacement) {
		t.Fatal("Save did not return the committed revision")
	}
	loaded, loadedRevision, err := store.Load("vault.pmv")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !bytes.Equal(loaded, replacement) ||
		loadedRevision != committedRevision {
		t.Fatal("post-publication error did not leave new primary visible")
	}
}

func TestFileStorePasswordReplacementEncryptsBackupAndPrimaryAnew(
	t *testing.T,
) {
	rootPath := t.TempDir()
	store, err := NewFileStore(rootPath)
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	plaintext := []byte(`{"secret":"value"}`)
	oldPassword := []byte("old password")
	newPassword := []byte("new password")
	initial := sealTestContainer(t, plaintext, oldPassword)
	backup := sealTestContainer(t, plaintext, newPassword)
	primary := sealTestContainer(t, plaintext, newPassword)
	if bytes.Equal(backup, primary) {
		t.Fatal("fresh seals unexpectedly produced identical containers")
	}
	revision, err := store.Create("vault.pmv", initial)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, err := store.ReplacePassword(
		"vault.pmv",
		backup,
		primary,
		revision,
	); err != nil {
		t.Fatalf("ReplacePassword: %v", err)
	}

	for _, name := range []string{"vault.pmv.backup", "vault.pmv"} {
		container, err := os.ReadFile(filepath.Join(rootPath, name))
		if err != nil {
			t.Fatalf("ReadFile(%s): %v", name, err)
		}
		if _, err := Open(container, oldPassword); err == nil {
			t.Fatalf("%s still opens with old password", name)
		}
		opened, err := Open(container, newPassword)
		if err != nil {
			t.Fatalf("Open(%s, new password): %v", name, err)
		}
		if !bytes.Equal(opened, plaintext) {
			t.Fatalf("Open(%s) plaintext mismatch", name)
		}
	}
}

func TestFileStorePasswordReplacementPartialPublication(t *testing.T) {
	rootPath := t.TempDir()
	store, err := NewFileStore(rootPath)
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	oldPassword := []byte("old password")
	newPassword := []byte("new password")
	initial := sealTestContainer(t, []byte("initial"), oldPassword)
	backup := sealTestContainer(t, []byte("backup"), newPassword)
	primary := sealTestContainer(t, []byte("primary"), newPassword)
	revision, err := store.Create("vault.pmv", initial)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	injected := errors.New("injected primary publication failure")
	store.beforeRename = func(_, target string) error {
		if target == "vault.pmv" {
			return injected
		}
		return nil
	}
	if _, err := store.ReplacePassword(
		"vault.pmv",
		backup,
		primary,
		revision,
	); !errors.Is(err, injected) ||
		!errors.Is(err, ErrPartialPublication) {
		t.Fatalf(
			"ReplacePassword error = %v, want partial publication",
			err,
		)
	}
	assertStoredCiphertext(t, rootPath, "vault.pmv", initial, "initial")
	assertStoredCiphertext(
		t,
		rootPath,
		"vault.pmv.backup",
		backup,
		"backup",
	)
}

func assertStoredCiphertext(
	t *testing.T,
	rootPath, name string,
	want []byte,
	plaintextMarker string,
) {
	t.Helper()
	stored, err := os.ReadFile(filepath.Join(rootPath, name))
	if err != nil {
		t.Fatalf("ReadFile(%s): %v", name, err)
	}
	if !bytes.Equal(stored, want) {
		t.Fatalf("%s bytes differ from expected ciphertext", name)
	}
	if !bytes.HasPrefix(stored, []byte(Magic)) {
		t.Fatalf("%s does not begin with PMV1", name)
	}
	if bytes.Contains(stored, []byte(plaintextMarker)) {
		t.Fatalf("%s contains plaintext marker", name)
	}
}

// TestFileStoreDestroyRemovesVaultAndBackup covers the only exit from a
// forgotten master password. The container cannot be decrypted without it, so
// the name must become free for a new vault — and the backup, which is
// protected by the same lost password, must go with it.
func TestFileStoreDestroyRemovesVaultAndBackup(t *testing.T) {
	rootPath := filepath.Join(t.TempDir(), "private", "vaults")
	store, err := NewFileStore(rootPath)
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	first := sealTestContainer(
		t,
		[]byte(`{"revision":1}`),
		[]byte("forgotten password"),
	)
	second := sealTestContainer(
		t,
		[]byte(`{"revision":2}`),
		[]byte("forgotten password"),
	)
	revision, err := store.Create("personal.pmv", first)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, err := store.Save("personal.pmv", second, revision); err != nil {
		t.Fatalf("Save: %v", err)
	}

	if err := store.Destroy("personal.pmv"); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	for _, name := range []string{
		"personal.pmv",
		"personal.pmv.backup",
	} {
		if _, err := os.Lstat(
			filepath.Join(rootPath, name),
		); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("%s Lstat error = %v, want not found", name, err)
		}
	}
	if _, _, err := store.Load("personal.pmv"); !errors.Is(
		err, ErrVaultNotFound,
	) {
		t.Fatalf("Load after Destroy error = %v, want %v", err, ErrVaultNotFound)
	}
	assertNoTemporaryFiles(t, rootPath)

	// Destroying what is already gone is the state the caller asked for, not
	// an error: a half-finished earlier reset must not block a new vault.
	if err := store.Destroy("personal.pmv"); err != nil {
		t.Fatalf("Destroy on a missing vault: %v", err)
	}

	const marker = "PLAINTEXT-MARKER-DO-NOT-STORE"
	replacement := sealTestContainer(
		t,
		[]byte(`{"secret":"`+marker+`"}`),
		[]byte("replacement password"),
	)
	if _, err := store.Create("personal.pmv", replacement); err != nil {
		t.Fatalf("Create after Destroy: %v", err)
	}
	assertStoredCiphertext(t, rootPath, "personal.pmv", replacement, marker)
}

// TestFileStoreDestroyRejectsUnsafeNames keeps erasure inside the same path
// rules as every other operation: it is the one call that deletes, so it must
// never be reachable with a traversal, a device name, or a reserved internal
// filename.
func TestFileStoreDestroyRejectsUnsafeNames(t *testing.T) {
	store, err := NewFileStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	for _, name := range []string{
		"../escape.pmv",
		"nested/vault.pmv",
		".pm-root.lock",
		"personal.pmv.backup",
		"",
	} {
		if err := store.Destroy(name); !errors.Is(err, ErrUnsafeVaultPath) {
			t.Fatalf("Destroy(%q) error = %v, want %v",
				name, err, ErrUnsafeVaultPath)
		}
	}
}

// TestFileStoreDestroyRefusesSymbolicLinks mirrors the guard on every other
// path: an attacker who can plant a symlink in the vault directory must not be
// able to turn "erase my vault" into "delete that other file".
func TestFileStoreDestroyRefusesSymbolicLinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symbolic links require elevation on Windows")
	}
	rootPath := t.TempDir()
	store, err := NewFileStore(rootPath)
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	outside := filepath.Join(t.TempDir(), "elsewhere.pmv")
	if err := os.WriteFile(outside, []byte("PMV1"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if err := os.Symlink(
		outside,
		filepath.Join(rootPath, "personal.pmv"),
	); err != nil {
		t.Fatalf("Symlink: %v", err)
	}

	if err := store.Destroy("personal.pmv"); !errors.Is(
		err, ErrUnsafeVaultPath,
	) {
		t.Fatalf("Destroy through symlink error = %v, want %v",
			err, ErrUnsafeVaultPath)
	}
	if _, err := os.Stat(outside); err != nil {
		t.Fatalf("linked file was removed: %v", err)
	}
}

func assertNoTemporaryFiles(t *testing.T, rootPath string) {
	t.Helper()
	entries, err := os.ReadDir(rootPath)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".pmv-") {
			t.Fatalf("temporary file was not cleaned up: %s", entry.Name())
		}
	}
}
