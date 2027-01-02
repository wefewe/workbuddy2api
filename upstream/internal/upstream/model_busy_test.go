package upstream

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestModelBusyEvidence(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		want   ErrKind
		wait   time.Duration
	}{
		{"actual envelope", 429, `{"code":14003,"msg":"too many requests","retry_policy":{"retry":true,"retry_after":30},"displayMsg":{"zh":"模型繁忙，请换模型或稍后重试"}}`, ErrModelBusy, 30 * time.Second},
		{"string", 200, `{"code":"14003","displayMsg":{"zh-hant":"模型繁忙，請更換模型或稍後重試"},"retry_after":"7"}`, ErrModelBusy, 7 * time.Second},
		{"nested", 200, `{"error":{"code":14003,"message":"Model busy. Please switch models or retry later","retry_policy":{"retry_after":"12"}}}`, ErrModelBusy, 12 * time.Second},
		{"outer policy", 429, `{"error":{"code":"14003","msg":"Model busy."},"retry_policy":{"retry_after":12}}`, ErrModelBusy, 12 * time.Second},
		{"status wrapper", 429, `{"code":429,"error":{"code":"14003","msg":"Model busy."},"retry_after":7}`, ErrModelBusy, 7 * time.Second},
		{"ambiguous", 429, `{"code":429,"error":{"code":"14003","msg":"Model busy.","errCode":6004}}`, ErrSoftRate, 0},
		{"account refusal", 429, `{"code":14003,"msg":"Account banned","displayTips":{"zh":"模型繁忙"}}`, ErrSoftRate, 0},
		{"tips", 400, `{"errCode":"14003","displayTips":{"en":"This model is currently saturated. It is not a network issue."}}`, ErrModelBusy, 0},
		{"no invented wait", 429, `{"code":14003,"msg":"Model busy","data":{"retry_after":3600},"retry_after":"NaN","retry_policy":{"retry_after":86401}}`, ErrModelBusy, 0},
		{"max", 429, `{"code":14003,"msg":"Model busy","retry_after":86400}`, ErrModelBusy, MaxRetryAfter},
		{"ordinary", 429, `{"code":14003,"msg":"Too many requests. Please retry after a while"}`, ErrSoftRate, 0},
		{"id", 429, `{"requestId":"14003","msg":"Model busy."}`, ErrSoftRate, 0},
		{"echo", 429, `{"code":14003,"request":{"message":"Model busy."}}`, ErrSoftRate, 0},
		{"echoed data", 429, `{"code":14003,"data":{"code":14003,"msg":"Model busy."}}`, ErrSoftRate, 0},
		{"different node", 429, `{"code":14003,"error":{"message":"Model busy."}}`, ErrSoftRate, 0},
		{"different code", 429, `{"code":140030,"msg":"Model busy."}`, ErrSoftRate, 0},
		{"generic rate", 429, `{"code":14003,"msg":"Model busywork limit exceeded"}`, ErrSoftRate, 0},
		{"expired", 401, `{"code":14003,"msg":"Model busy.","error":"token_expired"}`, ErrTokenExpired, 0},
		{"denied", 403, `{"code":14003,"msg":"Model busy.","displayMsg":{"zh":"账号访问受限"}}`, ErrAccountRestricted, 0},
		{"credit", 429, `{"code":14018,"msg":"Model busy."}`, ErrHardCredit, 0},
		{"wrong status", 402, `{"code":14003,"message":"Model busy."}`, ErrHardCredit, 0},
		{"metered", 429, `{"code":14003,"msg":"Model busy.","error":{"code":6004}}`, ErrSoftRate, 0},
		{"queued", 429, `{"code":6020,"msg":"Model busy."}`, ErrUpstreamQueue, 0},
		{"session", 400, `{"code":14003,"msg":"Model busy.","data":{"code":12153}}`, ErrSessionDead, 0},
		{"channel", 429, `{"code":14003,"msg":"request illegal","displayMsg":{"zh":"模型繁忙"}}`, ErrAccountFault, 0},
		{"successful data", 200, `{"code":0,"data":{"code":14003,"message":"Model busy."}}`, ErrNone, 0},
		{"choice", 200, `{"choices":[{"message":{"content":"Model busy.","code":14003}}]}`, ErrNone, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ue := HTTPError(tc.status, nil, tc.body)
			if tc.want == ErrNone {
				if ue != nil {
					t.Fatal(ue)
				}
				return
			}
			if ue == nil || ue.Kind != tc.want || ue.RetryAfter != tc.wait {
				t.Fatalf("got %+v, want %v wait %v", ue, tc.want, tc.wait)
			}
			if tc.want == ErrModelBusy && (ue.Code != "14003" || !ue.StopsReplay() || !ue.Kind.Throttled() || ue.Kind.String() != "model_busy" || !strings.Contains(GatewayHint(ue.Kind, ue.Msg, HintContext{}), "model is busy")) {
				t.Fatalf("wrong public classification %+v", ue)
			}
		})
	}
}

func TestModelBusyCodeOnlyCannotAuthorizeReplay(t *testing.T) {
	// 14003 可以是普通限流。缺少模型繁忙文案不应自动换号或改写原请求重试。
	for _, status := range []int{200, 400, 429} {
		ue := HTTPError(status, nil, `{"code":14003}`)
		if ue == nil || ue.Kind == ErrModelBusy || !ue.StopsReplay() {
			t.Fatalf("status=%d err=%+v", status, ue)
		}
	}
}

func TestModelBusyHeaderPriorityAndPrivacy(t *testing.T) {
	const body = `{"code":14003,"displayMsg":{"zh":"模型繁忙"},"retry_policy":{"retry_after":30},"accessToken":"private-marker"}`
	for value, want := range map[string]time.Duration{"75": 75 * time.Second, "0": 30 * time.Second, "86401": 30 * time.Second, "1.1": 30 * time.Second, "-1": 30 * time.Second} {
		ue := HTTPError(429, http.Header{"Retry-After": {value}}, body)
		if ue == nil || ue.Kind != ErrModelBusy || ue.RetryAfter != want || strings.Contains(ue.Msg, "private-marker") || FrameKind(ue.Msg) != ErrModelBusy {
			t.Fatalf("header %q: %+v", value, ue)
		}
	}
}
