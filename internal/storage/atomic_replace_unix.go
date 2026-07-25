//go:build !windows

package storage

import "os"

func replaceFileAtomic(
	root *os.Root,
	_ string,
	temporaryName, targetName string,
) error {
	return root.Rename(temporaryName, targetName)
}
