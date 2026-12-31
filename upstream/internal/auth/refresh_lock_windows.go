package auth

import (
	"errors"
	"os"
	"syscall"
	"unsafe"
)

const refreshLockOpenFlags = 0

func transientRefreshRename(err error) bool {
	// ERROR_SHARING_VIOLATION / ERROR_LOCK_VIOLATION，权限被拒绝不重试。
	return errors.Is(err, syscall.Errno(32)) || errors.Is(err, syscall.Errno(33))
}

var lockFileEx = syscall.NewLazyDLL("kernel32.dll").NewProc("LockFileEx")

func singleRefreshLockFile(f *os.File, _ os.FileInfo) bool {
	var info syscall.ByHandleFileInformation
	return syscall.GetFileInformationByHandle(syscall.Handle(f.Fd()), &info) == nil &&
		info.NumberOfLinks == 1 && info.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT == 0
}

// 与面板的 msvcrt.locking(LK_NBLCK, 1) 锁同一个字节，允许范围超过空文件末尾。
func lockRefreshFile(f *os.File) error {
	const (
		failImmediately = 0x01
		exclusiveLock   = 0x02
		lockViolation   = syscall.Errno(33)
	)
	var offset syscall.Overlapped
	ok, _, err := lockFileEx.Call(f.Fd(), failImmediately|exclusiveLock, 0, 1, 0, uintptr(unsafe.Pointer(&offset)))
	if ok != 0 {
		return nil
	}
	if err == lockViolation {
		return ErrRefreshLockBusy
	}
	return err
}
