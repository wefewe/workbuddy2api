//go:build !unix

package auth

import "os"

// Windows 等平台不使用 POSIX 属主。
func setNewRefreshLockOwner(*os.File, string) error { return nil }

func preserveAuthOwner(*os.File, os.FileInfo, os.FileInfo) error { return nil }
