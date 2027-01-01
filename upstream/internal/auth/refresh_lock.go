package auth

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// ErrRefreshLockBusy 表示另一个进程正在处理同一账号，不能再次发送轮换凭据。
var ErrRefreshLockBusy = errors.New("another process is refreshing this account")

var errUnsafeRefreshLock = errors.New("unsafe refresh lock file")

// 与面板按相同字节串取名。只折叠 ASCII 字母，不对 Unicode 做语言相关的大小写转换。
func refreshLockPath(path string) string {
	name := []byte(filepath.Base(path))
	for i, b := range name {
		if b >= 'A' && b <= 'Z' {
			name[i] = b + ('a' - 'A')
		}
	}
	sum := sha256.Sum256([]byte(strings.TrimSuffix(string(name), ".disabled")))
	return filepath.Join(filepath.Dir(path), ".wb-refresh-"+hex.EncodeToString(sum[:12])+".lock")
}

// TryRefreshLock 在账号文件旁非阻塞加锁。账号会被原子替换，故不能锁它本身。
// 关闭句柄即释放，不删除锁文件，避免并发打开者锁到不同 inode。
func TryRefreshLock(authPath string) (release func(), err error) {
	if authPath == "" {
		return nil, errUnsafeRefreshLock
	}
	path := refreshLockPath(authPath)
	before, err := os.Lstat(path)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	if before != nil && (!before.Mode().IsRegular() || before.Size() != 0) {
		return nil, errUnsafeRefreshLock
	}
	flags := os.O_RDWR | refreshLockOpenFlags
	var f *os.File
	created := false
	if before == nil {
		f, err = os.OpenFile(path, flags|os.O_CREATE|os.O_EXCL, 0o600)
		created = err == nil
	}
	if before != nil || os.IsExist(err) {
		f, err = os.OpenFile(path, flags, 0)
	}
	if err != nil {
		return nil, err
	}
	closeFile := func() { _ = f.Close() }
	opened, err := f.Stat()
	if err != nil || !opened.Mode().IsRegular() || opened.Size() != 0 || !singleRefreshLockFile(f, opened) ||
		(before != nil && !os.SameFile(before, opened)) {
		closeFile()
		return nil, errUnsafeRefreshLock
	}
	if err := lockRefreshFile(f); err != nil {
		closeFile()
		return nil, err
	}
	after, err := os.Lstat(path)
	if err != nil || !after.Mode().IsRegular() || after.Size() != 0 || !os.SameFile(opened, after) ||
		!singleRefreshLockFile(f, after) {
		closeFile()
		return nil, errUnsafeRefreshLock
	}
	// 仅本进程独占创建、已持锁且复核通过的新文件可以调整属主。
	// O_EXCL 竞争失败后打开的现存锁也必须原样保留。
	if created {
		if err := setNewRefreshLockOwner(f, authPath); err != nil {
			closeFile()
			return nil, err
		}
	}
	return closeFile, nil
}
