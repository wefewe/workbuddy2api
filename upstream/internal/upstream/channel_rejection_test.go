package upstream

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestChannelRejectionNeedsSameEnvelopeEvidence(t *testing.T) {
	for _, body := range []string{
		`{"code":11128,"msg":"Illegal API invocation from an unapproved channel"}`,
		`{"code":"11-128","message":"Illegal API invocation from an unapproved channel."}`,
		`{"code":11-128,"displayTips":{"en":"This call failed channel verification"}}`,
		`{"code":400,"error":{"code":"11128","displayMsg":{"zh":"渠道校验失败"}}}`,
		`{"error":{"errCode":11128,"displayTips":"不符合渠道校驗"}}`,
		`{"error_code":"11128","msg":"request illegal","displayTips":{"en":"not sent from an official client"}}`,
		`{"error":{"code":"channel_check_rejected","message":"private"}}`,
	} {
		for _, status := range []int{http.StatusOK, http.StatusBadRequest, http.StatusForbidden} {
			ue := HTTPError(status, http.Header{"Retry-After": {"123"}}, body)
			if !IsChannelCheck(body) || !ue.RequestRejected() || !ue.StopsReplay() || ue.RetryAfter != 0 {
				t.Fatalf("unrecognized channel error for %s, %v", body, ue)
			}
			if ue.Msg != channelMessage || !json.Valid([]byte(ue.RedactedBody())) || !IsChannelCheck(ue.RedactedBody()) ||
				strings.Contains(ue.RedactedBody(), "private") || strings.Contains(ue.RedactedBody(), "retry_after") {
				t.Fatalf("invalid sanitized response %q", ue.RedactedBody())
			}
		}
	}
	for _, body := range []string{
		`{"code":11128,"msg":"blocked by security policy","requestId":"channel verification"}`,
		`{"code":11128,"msg":"blocked by security policy","data":{"displayTips":"渠道校验失败"}}`,
		`{"code":"11128","error":{"message":"channel verification"}}`,
		`{"message":"channel verification","error":{"code":"11128"}}`,
		`{"code":11128,"msg":"unapproved channel"}`,
		`{"code":11128,"msg":"request illegal"}`,
		`{"code":111280,"msg":"channel verification"}`,
		`{"msg":"Illegal API invocation from an unapproved channel"}`,
		`{"choices":[{"delta":{"content":"channel verification","code":11128}}]}`,
		`{"data":{"code":11128,"displayTips":{"zh":"渠道校验失败"}}}`,
		`{"data":{"error":{"code":"channel_check_rejected"}}}`,
		`{"code":11128,"msg":"channel verification"`,
	} {
		if IsChannelCheck(body) || HTTPError(http.StatusBadRequest, nil, body).rejection == "channel_check_rejected" {
			t.Fatalf("false positive %s", body)
		}
	}
	ue := HTTPError(400, nil, `{"code":11128,"msg":"blocked by security policy","requestId":"official client"}`)
	if ue.Kind != ErrContentBlocked || !ue.StopsReplay() {
		t.Fatal("content-policy classification was lost")
	}
}

func TestRequestRejectionAmbiguous11128(t *testing.T) {
	for _, body := range []string{
		`{"code":11128}`,
		`{"code":"11-128","msg":"unrelated"}`,
		`{"error":{"code":11128},"displayMsg":{"zh":"请求被拦截，请重新发送"}}`,
		`{"code":11128,"error":{"message":"channel verification"}}`,
		`{"code":11128,"msg":"Request blocked. Please send it again"}`,
		`{"code":11-128,"msg":"请求被拦截，请重新发送"}`,
		`{"error":{"code":"11-128","displayMsg":{"zh":"请求被拦截，请重新发送"}}}`,
		`{"error":{"code":"request_rejected"}}`,
	} {
		for _, status := range []int{200, 400, 403} {
			ue := HTTPError(status, nil, body)
			if IsChannelCheck(body) || !ue.RequestRejected() || ue.rejection != "request_rejected" || !ue.StopsReplay() {
				t.Fatalf("wrong ambiguous denial %q: %v", body, ue)
			}
		}
	}
	for _, body := range []string{
		`{"code":"11-128","msg":"conversation id missing"}`,
		`{"code":11128,"msg":"blocked by security policy","displayMsg":{"zh":"请求被拦截，请重新发送"}}`,
		`{"code":11128,"msg":"Request blocked by security policy"}`,
		`{"choices":[{"delta":{"content":"Request blocked. Please send it again","code":11128}}]}`,
	} {
		if HTTPError(400, nil, body).RequestRejected() {
			t.Fatalf("false rejection classification %q", body)
		}
	}
}
