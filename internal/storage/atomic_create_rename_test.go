package storage

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type renameOnlyRoot struct {
	targetExists bool
	renamed      bool
}

func (root *renameOnlyRoot) Lstat(string) (fs.FileInfo, error) {
	if root.targetExists {
		return nil, nil
	}
	return nil, fs.ErrNotExist
}

func (root *renameOnlyRoot) Rename(string, string) error {
	root.renamed = true
	return nil
}

func TestPublishNewFileByRenameLockedDoesNotRequireHardLinks(t *testing.T) {
	root := &renameOnlyRoot{}
	published, err := publishNewFileByRenameLocked(
		root,
		"temporary.pmv",
		"vault.pmv",
	)
	if err != nil {
		t.Fatalf("publishNewFileByRenameLocked: %v", err)
	}
	if !published {
		t.Fatal("publishNewFileByRenameLocked reported no publication")
	}
	if !root.renamed {
		t.Fatal("publishNewFileByRenameLocked did not rename the temporary file")
	}
}

func TestPublishNewFileByRenameLockedRefusesExistingTarget(t *testing.T) {
	root := &renameOnlyRoot{targetExists: true}
	published, err := publishNewFileByRenameLocked(
		root,
		"temporary.pmv",
		"vault.pmv",
	)
	if !errors.Is(err, fs.ErrExist) {
		t.Fatalf("publishNewFileByRenameLocked error = %v, want %v", err, fs.ErrExist)
	}
	if published {
		t.Fatal("publishNewFileByRenameLocked reported publication over an existing target")
	}
	if root.renamed {
		t.Fatal("publishNewFileByRenameLocked renamed over an existing target")
	}
}

func TestRenameCreatePublisherPreservesNoOverwriteUnderRootLock(t *testing.T) {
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

	const (
		firstTemporary  = ".pmv-first.tmp"
		secondTemporary = ".pmv-second.tmp"
		target          = "vault.pmv"
	)
	if err := os.WriteFile(
		filepath.Join(rootPath, firstTemporary),
		[]byte("first"),
		privateFileMode,
	); err != nil {
		t.Fatalf("WriteFile(first temporary): %v", err)
	}
	if err := os.WriteFile(
		filepath.Join(rootPath, secondTemporary),
		[]byte("second"),
		privateFileMode,
	); err != nil {
		t.Fatalf("WriteFile(second temporary): %v", err)
	}

	firstHoldingLock := make(chan struct{})
	secondAttemptedLock := make(chan struct{})
	secondAcquiredLock := make(chan struct{})
	releaseFirst := make(chan struct{})
	firstStore.afterLock = func() {
		close(firstHoldingLock)
		<-releaseFirst
	}
	secondStore.beforeLock = func() {
		close(secondAttemptedLock)
	}
	secondStore.afterLock = func() {
		close(secondAcquiredLock)
	}

	results := make(chan error, 2)
	go func() {
		results <- firstStore.withRootLockLocked(func() error {
			_, publishErr := publishNewFileByRenameLocked(
				firstStore.root,
				firstTemporary,
				target,
			)
			return publishErr
		})
	}()
	<-firstHoldingLock

	go func() {
		results <- secondStore.withRootLockLocked(func() error {
			_, publishErr := publishNewFileByRenameLocked(
				secondStore.root,
				secondTemporary,
				target,
			)
			return publishErr
		})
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
		switch publishErr := <-results; {
		case publishErr == nil:
			successes++
		case errors.Is(publishErr, fs.ErrExist):
			conflicts++
		default:
			t.Fatalf("concurrent rename publication error = %v", publishErr)
		}
	}
	if successes != 1 || conflicts != 1 {
		t.Fatalf("concurrent outcomes = %d success, %d conflict", successes, conflicts)
	}
	if acquiredBeforeRelease {
		t.Fatal("second publisher acquired the root lock before the first released it")
	}
	stored, err := os.ReadFile(filepath.Join(rootPath, target))
	if err != nil {
		t.Fatalf("ReadFile(target): %v", err)
	}
	if string(stored) != "first" {
		t.Fatalf("target contents = %q, want first publisher contents", stored)
	}
}
