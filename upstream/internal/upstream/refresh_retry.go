package upstream

import (
	"net/http"
	"strings"
	"time"
)

// 续期限流使用与面板相同的明确等待，向上取整到秒。超出可信范围的
// 数字头无其他依据时沿用原有六小时保护，不截断有效的一天以内截止时间。
func refreshRetryAfter(header http.Header, raw []byte) time.Duration {
	wait := retryWait(header, string(raw))
	if wait <= 0 {
		value := strings.TrimSpace(header.Get("Retry-After"))
		if isAllDigits(value) && strings.Trim(value, "0") != "" {
			return 6 * time.Hour
		}
	}
	return max(5*time.Minute, ((wait+time.Second-1)/time.Second)*time.Second)
}
