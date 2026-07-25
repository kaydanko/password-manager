//go:build windows

package storage

import "os"

func replaceFileAtomic(
	root *os.Root,
	_ string,
	temporaryName, targetName string,
) error {
	// os.Root.Rename is handle-relative on Windows. Go uses
	// NtSetInformationFile with FILE_RENAME_REPLACE_IF_EXISTS and falls back
	// to the legacy handle-relative implementation when necessary.
	return root.Rename(temporaryName, targetName)
}
