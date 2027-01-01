package auth

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const refreshWaitLimit = 512

var errUnsafeRefreshWait = errors.New("cannot verify refresh wait file")

// RefreshWaitFile 只在持有该账号的 TryRefreshLock 期间使用。锁本身始终
// 为空且不改名，等待记录是同目录内另一个可原子替换的文件。
type RefreshWaitFile struct {
	account string
	info    os.FileInfo
	data    []byte
}

func (w *RefreshWaitFile) path() string {
	return strings.TrimSuffix(refreshLockPath(w.account), ".lock") + ".wait"
}

// Bytes 返回已复核的等待记录。仅当文件不存在时返回 nil。
func (w *RefreshWaitFile) Bytes() []byte { return bytes.Clone(w.data) }

func readRefreshWait(path string) ([]byte, os.FileInfo, error) {
	before, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil, nil, nil
	}
	if err != nil || !before.Mode().IsRegular() || before.Size() < 1 || before.Size() > refreshWaitLimit {
		return nil, nil, errUnsafeRefreshWait
	}
	f, err := os.OpenFile(path, os.O_RDONLY|refreshLockOpenFlags, 0)
	if err != nil {
		return nil, nil, errUnsafeRefreshWait
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(before, opened) ||
		!singleRefreshLockFile(f, opened) {
		return nil, nil, errUnsafeRefreshWait
	}
	raw, err := io.ReadAll(io.LimitReader(f, refreshWaitLimit+1))
	if err != nil || int64(len(raw)) != before.Size() {
		return nil, nil, errUnsafeRefreshWait
	}
	after, err := os.Lstat(path)
	if err != nil || !after.Mode().IsRegular() || !os.SameFile(opened, after) ||
		!singleRefreshLockFile(f, after) || after.Size() != before.Size() ||
		!before.ModTime().Equal(after.ModTime()) {
		return nil, nil, errUnsafeRefreshWait
	}
	return raw, after, nil
}

// OpenRefreshWait 在已有的续期锁内读取当前版本，缺失表示尚无等待。
func OpenRefreshWait(account string) (*RefreshWaitFile, error) {
	if account == "" {
		return nil, errUnsafeRefreshWait
	}
	w := &RefreshWaitFile{account: account}
	var err error
	w.data, w.info, err = readRefreshWait(w.path())
	if err != nil {
		return nil, err
	}
	return w, nil
}

// 同一锁之外的文件替换（例如手工恢复备份）也不能被迟到回执覆盖或删除。
func (w *RefreshWaitFile) current() bool {
	data, info, err := readRefreshWait(w.path())
	return err == nil && bytes.Equal(w.data, data) && ((w.info == nil && info == nil) ||
		(w.info != nil && info != nil && os.SameFile(w.info, info) && w.info.ModTime().Equal(info.ModTime())))
}

// Replace 用已确认的版本做比较后替换；nil 仅删除自己的那一份记录。
func (w *RefreshWaitFile) Replace(next []byte) error {
	path := w.path()
	if next == nil {
		if !w.current() || (w.info != nil && os.Remove(path) != nil) {
			return errUnsafeRefreshWait
		}
		w.data, w.info = nil, nil
		return nil
	}
	if len(next) == 0 || len(next) > refreshWaitLimit {
		return errUnsafeRefreshWait
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".wb-refresh-wait-*.tmp")
	if err != nil {
		return errUnsafeRefreshWait
	}
	renamed := false
	defer func() {
		if !renamed {
			_ = os.Remove(tmp.Name())
		}
	}()
	if _, err = tmp.Write(next); err != nil {
		tmp.Close()
		return errUnsafeRefreshWait
	}
	opened, err := tmp.Stat()
	if err != nil || !opened.Mode().IsRegular() || !singleRefreshLockFile(tmp, opened) ||
		setNewRefreshLockOwner(tmp, w.account) != nil || tmp.Sync() != nil {
		tmp.Close()
		return errUnsafeRefreshWait
	}
	if tmp.Close() != nil {
		return errUnsafeRefreshWait
	}
	staged, info, err := readRefreshWait(tmp.Name())
	if err != nil || info == nil || !os.SameFile(opened, info) || !bytes.Equal(staged, next) ||
		!w.current() || os.Rename(tmp.Name(), path) != nil {
		return errUnsafeRefreshWait
	}
	renamed = true
	w.data, w.info = staged, info
	if !w.current() {
		return errUnsafeRefreshWait
	}
	return nil
}
