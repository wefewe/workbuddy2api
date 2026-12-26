package server

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestMediaLogRowIncludesModelAccountCreditStatusAndTask(t *testing.T) {
	withChatLog(t)
	out := captureStdout(t, func() {
		logMediaRow(1500*time.Millisecond, &chatStat{
			model: "cn:minimax-video-h3", mode: "video", uid: "account-12345678", nick: "测试号",
			status: http.StatusOK, credit: 57.14, hasCredit: true, task: "task-abc",
		})
	})
	for _, want := range []string{"cn:minimax-video-h3", "测试号", "account-", "credit=57.14", "task=task-abc", "| 200 |"} {
		if !strings.Contains(out, want) {
			t.Fatalf("媒体日志缺少 %q：%s", want, out)
		}
	}
}
