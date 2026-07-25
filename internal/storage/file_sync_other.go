//go:build !(aix || darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris)

package storage

import "os"

func syncRootDirectory(_ *os.Root) error {
	return nil
}
