//go:build android

package storage

import "os"

func publishNewFileAtomic(
	root *os.Root,
	temporaryName, targetName string,
) (bool, error) {
	return publishNewFileByRenameLocked(root, temporaryName, targetName)
}
