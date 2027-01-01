package upstream

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
)

func TestAuthenticationEvidence(t *testing.T) {
	const revoked = `Bearer error="invalid_token", error_description="The access token has been revoked, secret-SENTINEL"`
	for _, tt := range []struct {
		name            string
		status          int
		challenge, body string
		kind            ErrKind
	}{
		{"bare", 401, "", "", ErrAuthRejected},
		{"gateway HTML", 401, "", "<html>Unauthorized</html>", ErrAuthGateway},
		{"invalid alone", 401, `Bearer error="invalid_token"`, "", ErrAuthRejected},
		{"revoked", 401, revoked, "", ErrTokenRevoked},
		{"multi", 401, `Basic realm="test", bEaReR realm="x,y", error = "invalid_token", error_description = "expired"`, "", ErrTokenExpired},
		{"mixed challenges", 401, `Bearer error="invalid_token", Basic realm="x", error_description="revoked"`, "", ErrAuthRejected},
		{"wrong scheme", 401, `Basic error="invalid_token", error_description="revoked"`, "", ErrAuthRejected},
		{"realm text", 401, `Bearer realm="revoked", error="invalid_token"`, "", ErrAuthRejected},
		{"ambiguous", 401, `Bearer error="invalid_token", error_description="Expired or revoked"`, "", ErrAuthRejected},
		{"negated", 401, `Bearer error="invalid_token", error_description="token is not revoked"`, "", ErrAuthRejected},
		{"body oauth", 401, "", `{"error":"invalid_token","error_description":"The access token has expired"}`, ErrTokenExpired},
		{"chinese revoked", 401, "", `{"msg":"访问令牌已被撤销"}`, ErrTokenRevoked},
		{"nested status", 200, "", `{"error":{"data":{"code":"12153"}}}`, ErrSessionDead},
		{"nested display", 200, "", `{"code":11140,"data":{"displayMsg":{"zh":"账号存在异常行为"}}}`, ErrAccountRestricted},
		{"business session", 200, "", `{"code":12153,"msg":"session expired"}`, ErrSessionDead},
		{"header precedence", 401, revoked, `{"code":12153}`, ErrTokenRevoked},
		{"session wording", 401, "", `{"msg":"OFFLINE user session NOT FOUND"}`, ErrSessionDead},
		{"id substring", 401, "", `{"requestId":"ref-12153-id","msg":"failed"}`, ErrAuthRejected},
		{"longer code", 401, "", `{"code":"121530"}`, ErrAuthRejected},
		{"bad code suffix", 401, "", `{"code":"12153bad"}`, ErrAuthRejected},
		{"opaque request id", 403, "", `{"code":7,"requestId":"u11140","msg":"unusual activity"}`, ErrClient},
		{"credit", 200, "", `{"code":11140,"msg":"insufficient credit"}`, ErrHardCredit},
		{"throttle", 429, "", `{"code":11140,"msg":"model provider is rate-limiting requests"}`, ErrSoftRate},
		{"legacy denied", 403, "", `{"code":11140,"msg":"request illegal"}`, ErrAccountFault},
		{"policy", 401, revoked, `{"code":11140,"displayMsg":{"zh":"账号存在异常行为，已被限制使用"}}`, ErrAccountRestricted},
		{"policy text", 403, "", `{"msg":"您的账号因安全策略限制，当前无法访问。","requestId":"7d76aea1"}`, ErrAccountRestricted},
		{"long policy", 200, "", `{"code":11140,"msg":"` + strings.Repeat("a", 300) + `","displayMsg":{"en":"Restricted due to unusual activity"}}`, ErrAccountRestricted},
		{"no code on normal frame", 200, "", `{"choices":[{"delta":{"content":"access token revoked"}}],"error":null}`, ErrNone},
		{"successful data", 200, "", `{"code":0,"data":{"code":12153,"msg":"token revoked"}}`, ErrNone},
		{"normal frame", 200, "", `{"code":0,"choices":[{"message":{"content":"12153"}}]}`, ErrNone},
		{"other error", 200, "", `{"error":{"message":"misc","code":"x"}}`, ErrClient},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := http.Header{"WWW-Authenticate": []string{tt.challenge}}
			got := HTTPError(tt.status, h, tt.body)
			if tt.kind == ErrNone {
				if got != nil {
					t.Fatalf("unexpected error: %v", got)
				}
				return
			}
			if got == nil || got.Kind != tt.kind || got.Status != tt.status {
				t.Fatalf("got %v, want %s status %d", got, tt.kind, tt.status)
			}
			if IsAuthFailure(got.Kind) {
				if got.Msg == "" || strings.Contains(got.Error(), "SENTINEL") {
					t.Fatal("unsafe or empty authentication summary")
				}
				if FrameKind(fmt.Sprintf(`{"error":{"code":"%s","message":%q}}`, got.Kind, got.Msg)) != got.Kind {
					t.Fatalf("lost SSE kind %s", got.Kind)
				}
				if GatewayHint(got.Kind, got.Msg, HintContext{}) == "" {
					t.Fatal("missing user guidance")
				}
			}
		})
	}
}

func TestHTTPFailurePrivacyAcrossEndpoints(t *testing.T) {
	const marker = "sentinel-secret"
	var output bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&output)
	defer log.SetOutput(prev)
	ctx := context.Background()
	for _, tt := range []struct {
		status          int
		body, challenge string
		want            ErrKind
	}{
		{401, `{"refreshToken":"sentinel-secret"}`, `Bearer error="invalid_token",error_description="revoked sentinel-secret"`, ErrTokenRevoked},
		{200, `{"code":12153,"msg":"sentinel-secret"}`, "", ErrSessionDead},
		{200, `{"code":11140,"msg":"账号访问受限 sentinel-secret"}`, "", ErrAccountRestricted},
	} {
		a := &auth.Auth{UID: "user-test", AccessToken: marker, RefreshToken: marker}
		var calls int
		rt := func(r *http.Request) (*http.Response, error) {
			calls++
			resp := jsonResp(tt.status, tt.body)
			resp.Header.Set("WWW-Authenticate", tt.challenge)
			return resp, nil
		}
		c := testClient(rt)
		for _, path := range []string{"chat", "single", "search", "refresh", "billing", "image", "video", "enterprise", "v3", "global", "reserve"} {
			t.Run(fmt.Sprintf("%s/%s", tt.want, path), func(t *testing.T) {
				calls = 0
				var err error
				var raw []byte
				switch path {
				case "chat":
					_, _, raw, err = c.ChatStream(a, []byte(`{}`), "", ChatMeta{})
				case "single":
					_, _, raw, err = c.ChatStreamOnce(ctx, a, []byte(`{}`), "", ChatMeta{})
				case "search":
					_, err = c.AgentToolSearch(ctx, a, AgentToolSearchRequest{Query: "test"})
				case "refresh":
					err = c.RefreshToken(a)
				case "billing":
					_, err = c.UserResource(a)
				case "image":
					_, err = c.ImageGenerations(a, map[string]any{})
				case "video":
					_, err = c.VideoTask(a, "test")
				case "enterprise":
					_, err = c.fetchEnterpriseModels(a)
				case "v3":
					_, err = c.fetchV3Models(a)
				case "global":
					_, _, _, _, err = c.globalModelsOnce(a, v3ConfigPath)
				case "reserve":
					_, err = reserveTestClient(rt).CheckCreditReserve(ctx, a, 10, "")
				}
				var ue *Error
				if calls != 1 || !errors.As(err, &ue) || ue.Kind != tt.want || ue.Status != tt.status {
					t.Fatalf("got %v, requests=%d", err, calls)
				}
				if tt.status == 200 && ue.Code == "" {
					t.Error("missing business code")
				}
				encoded, _ := json.Marshal(ue)
				if strings.Contains(string(raw)+err.Error()+string(encoded)+output.String(), marker) {
					t.Fatal("credential disclosed")
				}
			})
		}
	}
}

func TestSafeErrorDetails(t *testing.T) {
	for _, body := range []string{
		`{"authorization":"sentinel-secret"}`,
		`{"accessToken":"sentinel-secret"}`,
		`{"refresh_token":"sentinel-secret"}`,
		`{"\u0061ccessToken":"sentinel-secret"}`,
		`{"message":"Bearer sentinel-secret"}`,
		`{"cookie":"sentinel-secret"}`,
		`{"message":"password=sentinel-secret"}`,
		`{"message":"socks5h://user:sentinel-secret@proxy.invalid:3128"}`,
	} {
		ue := HTTPError(502, nil, body)
		if strings.Contains(SafeErrorBody(body)+ue.Error(), "sentinel-secret") {
			t.Fatal("unsafe error body")
		}
	}
	raw := `{"code":11140,"msg":"The model provider is rate-limiting requests."}`
	if SafeErrorBody(raw) != raw {
		t.Error("lost ordinary diagnostic")
	}
	ue := HTTPError(429, nil, `{"code":6004,"accessToken":"sentinel-secret","retry_after":10800}`)
	if strings.Contains(ue.Error(), "sentinel-secret") || !IsModelRateLimit(ue.Msg) ||
		HTTPError(200, nil, ue.RedactedBody()).RetryAfter != 3*time.Hour {
		t.Fatal("redacting a model error must preserve only its public code and retry delay")
	}
}

func TestInvalidRefreshWaitCannotSkipPause(t *testing.T) {
	for _, v := range []string{"NaN", "-Inf", "-5", "invalid", "0"} {
		h := http.Header{"Retry-After": []string{v}}
		got := refreshRetryAfter(h, []byte(`{"retry_after":900}`))
		if got != 15*time.Minute {
			t.Fatalf("%q ignored valid body: %v", v, got)
		}
	}
}

func TestDualCatalogKeepsExplicitRefusal(t *testing.T) {
	for _, primaryRevoked := range []bool{false, true} {
		c := testClient(func(r *http.Request) (*http.Response, error) {
			resp := jsonResp(401, "")
			if (r.URL.Path == v3ConfigPath) == primaryRevoked {
				resp.Header.Set("WWW-Authenticate", `Bearer error="invalid_token",error_description="token revoked"`)
			}
			return resp, nil
		})
		a := &auth.Auth{UID: "test", AccessToken: "test"}
		_, err := c.FetchModels(a)
		_, _, _, _, globalErr := c.probeGlobalModels(a)
		for _, got := range []error{err, globalErr} {
			var ue *Error
			if !errors.As(got, &ue) || ue.Kind != ErrTokenRevoked {
				t.Fatalf("revocation lost: %v", got)
			}
		}
	}
}

func TestModelCodeBoundariesAndWait(t *testing.T) {
	for _, raw := range []string{`{"code":60040}`, `{"code":"6004abc"}`, `{"requestId":"6004"}`, `{"choices":[{"code":6004}]}`, `{"code":0,"data":{"code":6004}}`} {
		if IsModelRateLimit(raw) {
			t.Errorf("false model cooldown: %s", raw)
		}
	}
	if !IsModelRateLimit(`{"error":{"data":{"code":"6004"}}}`) {
		t.Error("missing nested model code")
	}
	now := time.Now()
	for _, tt := range []struct {
		header, body string
		want         time.Duration
	}{
		{"10800", "", 3 * time.Hour},
		{"86400", "", 24 * time.Hour},
		{"86401", "", 0},
		{"18446744074", "", 0},
		{now.Add(3 * time.Hour).UTC().Format(http.TimeFormat), "", 3 * time.Hour},
		{now.Add(-time.Hour).UTC().Format(http.TimeFormat), `{"retry_after":120}`, 2 * time.Minute},
		{"", `{"retry_policy":{"retry_after":"240"}}`, 4 * time.Minute},
		{"", `{"data":{"retry_after":60}}`, time.Minute},
		{"", `{"msg":"将在 ` + now.Add(3*time.Hour).In(SoftRateResetLoc()).Format(softRateTimeLayout) + ` UTC+8 重置"}`, 3 * time.Hour},
		{"", `{"msg":"将在 ` + now.Add(48*time.Hour).In(SoftRateResetLoc()).Format(softRateTimeLayout) + ` UTC+8 重置"}`, 0},
	} {
		h := http.Header{}
		h.Set("Retry-After", tt.header)
		got := HTTPError(429, h, tt.body).RetryAfter
		if got > tt.want || got < tt.want-2*time.Second {
			t.Errorf("header=%q body=%q got %v, want %v", tt.header, tt.body, got, tt.want)
		}
	}
}
