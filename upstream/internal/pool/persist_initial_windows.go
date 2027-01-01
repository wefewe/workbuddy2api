package pool

import "syscall"

// Windows 上先创建硬链接再移除临时名，可能导致下一次替换 state.json
// 被拒绝，使首次绑定和冷却丢失。MoveFileW 在同目录改名且不会覆盖已有文件。
func publishNewStateFile(tmp, path string) error {
	from, err := syscall.UTF16PtrFromString(tmp)
	if err != nil {
		return err
	}
	to, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	return syscall.MoveFile(from, to)
}
