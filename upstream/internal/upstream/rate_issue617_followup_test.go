package upstream

import (
	"net/http"
	"testing"
	"time"
)

// #617 的 14003 也用于普通限流。只有同一错误节点明确给出容量提示，才是模型繁忙。
func TestIssue617PlainRateEvidence(t *testing.T) {
	for _, tc := range []struct {
		name    string
		status  int
		body    string
		want    ErrKind
		seconds int
	}{
		{"bare", 200, `{"code":14003}`, ErrSoftRate, 0},
		{"nested", 400, `{"error":{"code":"14003","retry_policy":{"retry_after":"90"}}}`, ErrSoftRate, 90},
		{"no-echo", 200, `{"code":14003,"data":{"retry_after":300},"retry_policy":{"retry_after":86401}}`, ErrSoftRate, 0},
		{"ordinary", 429, `{"error":{"code":429,"retry_policy":{"retry_after":38}}}`, ErrSoftRate, 38},
		{"queue", 200, `{"error":{"code":6020}}`, ErrUpstreamQueue, 0},
		{"alias-conflict", 200, `{"code":14003,"errCode":12153}`, ErrSessionDead, 0},
		{"account-denial", 400, `{"error":{"code":14003,"message":"账号访问受限"}}`, ErrAccountRestricted, 0},
		{"data-only", 200, `{"success":false,"data":{"code":14003}}`, ErrClient, 0},
		{"mixed", 400, `{"code":14003,"error_code":12345}`, ErrClient, 0},
		{"success", 200, `{"code":14003,"success":true}`, ErrClient, 0},
		{"choices", 200, `{"code":14003,"choices":[{"delta":{"content":"hello"}}]}`, ErrClient, 0},
		{"other-reason", 200, `{"error":{"code":14003,"reason":"restricted"}}`, ErrClient, 0},
		{"unavailable", 503, `{"code":14003}`, ErrServer, 0},
		{"normal-body", 200, `{"code":0,"data":{"code":14003},"choices":[{"delta":{"content":"14003","tool_calls":[{"function":{"arguments":"{\"code\":6020}"}}]}}]}`, ErrNone, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := HTTPError(tc.status, nil, tc.body)
			if tc.want == ErrNone {
				if e != nil {
					t.Fatalf("normal response became an error: %v", e)
				}
				return
			}
			if e == nil || e.Kind != tc.want || e.RetryAfter != time.Duration(tc.seconds)*time.Second {
				t.Fatalf("got %+v, want kind=%v and wait=%ds", e, tc.want, tc.seconds)
			}
			if e.Kind.Throttled() && !e.StopsReplay() {
				t.Fatal("throttle must stop dispatch")
			}
		})
	}
	e := HTTPError(200, http.Header{"Retry-After": {"87"}}, `{"code":14003,"retry_policy":{"retry_after":150}}`)
	if e == nil || e.Kind != ErrSoftRate || e.RetryAfter != 87*time.Second {
		t.Fatalf("valid Retry-After lost: %+v", e)
	}
}

func TestIssue617MixedSSEIsNotRateEvidence(t *testing.T) {
	frame := classifySSEFrame("", map[string]any{
		"code":    14003,
		"choices": []any{map[string]any{"delta": map[string]any{"content": "too many requests"}}},
	}, false)
	if frame.failure == nil || frame.failure.Kind != ErrClient {
		t.Fatalf("mixed response changed rate policy: %+v", frame.failure)
	}
}
