//go:build unix

package prompt

import (
	"os"
	"syscall"
)

// 初始检查与打开之间若被替换为管道，不能让监听器等待读写的另一端。
const promptReadFlags = os.O_RDONLY | syscall.O_NONBLOCK
