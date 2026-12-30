//go:build unix

package auth

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// root 与普通用户共享账号目录时，空锁也必须能由另一端再次打开。
// 首选当前账号，其次是启停改名前的另一种文件名，最后才看真实目录。
func setNewRefreshLockOwner(f *os.File, authPath string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	alternate, disabled := strings.CutSuffix(authPath, ".disabled")
	if !disabled {
		alternate = authPath + ".disabled"
	}
	dir := filepath.Dir(authPath)
	for _, path := range []string{authPath, alternate, dir} {
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		if (path == dir && !info.IsDir()) || (path != dir && !info.Mode().IsRegular()) {
			continue // 不跟随软链接，也不从特殊文件推断身份。
		}
		if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Uid != 0 {
			return f.Chown(int(st.Uid), int(st.Gid))
		}
	}
	return nil
}

// 凭据只能继承已读取且复核过的原账号文件属主。新账号和 root 的私有账号
// 不使用目录属主兜底，也不调整已有文件的权限。
func preserveAuthOwner(tmp *os.File, original, current os.FileInfo) error {
	if os.Geteuid() != 0 || original == nil {
		return nil
	}
	before, ok := original.Sys().(*syscall.Stat_t)
	after, valid := current.Sys().(*syscall.Stat_t)
	if !ok || !valid || before.Uid != after.Uid || before.Gid != after.Gid {
		return ErrUnsafeAuthFile
	}
	if before.Uid == 0 {
		return nil
	}
	// 只交接由 CreateTemp 创建的私有普通文件，不对凭据路径做 Chown。
	opened, err := tmp.Stat()
	if err != nil {
		return err
	}
	target, err := os.Lstat(tmp.Name())
	if err != nil {
		return err
	}
	st, ok := target.Sys().(*syscall.Stat_t)
	if !ok || st.Nlink != 1 || !target.Mode().IsRegular() || target.Mode().Perm()&0o077 != 0 ||
		!os.SameFile(opened, target) {
		return ErrUnsafeAuthFile
	}
	return tmp.Chown(int(before.Uid), int(before.Gid))
}
