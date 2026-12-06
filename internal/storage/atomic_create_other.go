//go:build !android

package storage

import (
	"fmt"
	"os"
)

func publishNewFileAtomic(
	root *os.Root,
	temporaryName, targetName string,
) (bool, error) {
	// A hard link publishes the fully synced temporary inode without an
	// overwrite window and fails atomically if another process won a
	// concurrent create. Keep this stronger desktop/server behavior where the
	// platform permits it.
	if err := root.Link(temporaryName, targetName); err != nil {
		return false, err
	}
	if err := root.Remove(temporaryName); err != nil {
		return true, fmt.Errorf("remove linked temporary vault: %w", err)
	}
	return true, nil
}
