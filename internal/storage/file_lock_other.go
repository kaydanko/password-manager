//go:build !(darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris || windows)

package storage

import (
	"errors"
	"os"
)

func lockFileExclusive(_ *os.File) error {
	return errors.New("root file locking is unsupported on this OS")
}

func unlockFile(_ *os.File) error {
	return nil
}
