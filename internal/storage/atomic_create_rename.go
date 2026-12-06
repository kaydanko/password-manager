package storage

import (
	"errors"
	"io/fs"
)

// renameCreateRoot is intentionally smaller than os.Root: Android publication
// must not depend on hard links, which SELinux denies to ordinary apps even in
// their private data directory.
type renameCreateRoot interface {
	Lstat(name string) (fs.FileInfo, error)
	Rename(oldName, newName string) error
}

// publishNewFileByRenameLocked publishes a synced temporary file without a
// hard link. Rename can replace an existing destination, so callers must hold
// the FileStore root lock; the target is rechecked while that lock is held.
func publishNewFileByRenameLocked(
	root renameCreateRoot,
	temporaryName, targetName string,
) (bool, error) {
	_, err := root.Lstat(targetName)
	if err == nil {
		return false, fs.ErrExist
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	if err := root.Rename(temporaryName, targetName); err != nil {
		return false, err
	}
	return true, nil
}
