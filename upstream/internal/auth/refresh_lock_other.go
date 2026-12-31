//go:build !windows && !darwin && !dragonfly && !freebsd && !illumos && !linux && !netbsd && !openbsd

package auth

import (
	"errors"
	"os"
)

const refreshLockOpenFlags = 0

func transientRefreshRename(error) bool { return false }

func singleRefreshLockFile(*os.File, os.FileInfo) bool { return false }

func lockRefreshFile(*os.File) error {
	return errors.New("refresh locking unsupported on this platform")
}
