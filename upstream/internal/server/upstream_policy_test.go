package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
	"workbuddy2api/internal/session"
	"workbuddy2api/internal/upstream"
)

const (
	policyChat      = "/v1/chat/completions"
	policyImage     = "/v1/images/generations"
	policyVideo     = "/v1/videos/generations"
	policySearch    = "/v1/tools/search"
	policyImageBody = `{"model":"cn:hunyuan-image-alpha","prompt":"x"}`
	policyVideoBody = `{"model":"cn:minimax-video-h3","prompt":"x","seconds":4,"wait":false}`
)

func policyClient(answer func(*http.Request) *http.Response) *upstream.Client {
	c := upstream.New()
	rt := roundTripFunc(func(r *http.Request) (*http.Response, error) { return answer(r), nil })
	c.HTTP.Transport, c.ChatHTTP.Transport = rt, rt
	return c
}

func policyReply(status int, body, challenge string) *http.Response {
	header := http.Header{"Content-Type": {"application/json"}}
	if challenge != "" {
		header.Set("WWW-Authenticate", challenge)
	}
	return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(body))}
}

func TestCredentialFailureClassification(t *testing.T) {
	for _, tc := range []struct {
		status          int
		body, challenge string
		code, reason    string
	}{
		{401, "", `Bearer error="invalid_token", error_description="the token has been revoked: private-marker"`, "token_revoked", "401 token revoked"},
		{401, "private-marker", `Bearer error="invalid_token", error_description="token expired private-marker"`, "token_expired", ""},
		{401, `{"requestId":"private-marker-12153","msg":"denied"}`, "", "auth_rejected", ""},
		{401, `{"msg":"账号访问受限，您的账号因安全策略限制，当前无法访问","requestId":"private-marker"}`, "", "account_restricted", "account restricted by upstream (policy restriction)"},
		{200, `{"code":12153,"msg":"session expired","requestId":"private-marker"}`, "", "session_dead", "12153 session dead"},
		{400, `{"code":11140,"msg":"request illegal","displayMsg":{"zh":"账号存在异常行为，已被限制使用"},"requestId":"private-marker"}`, "", "account_restricted", "account restricted by upstream (policy restriction)"},
	} {
		t.Run(fmt.Sprintf("%d_%s", tc.status, tc.code), func(t *testing.T) {
			var calls atomic.Int32
			client := policyClient(func(*http.Request) *http.Response {
				calls.Add(1)
				return policyReply(tc.status, tc.body, tc.challenge)
			})
			a, b := reserveAuth("acct-first-private", 0), reserveAuth("acct-other-private", 0)
			h := newSearchHandler(client, a, b)
			h.cfg.Pool.SetCredits(a.UID, 4000)
			res := postWithReserve(h, policyChat, reserveChatBody)
			if res.Code != 503 || calls.Load() != 1 || strings.Contains(res.Body.String(), "private") || res.Header().Get("WWW-Authenticate") != "" {
				t.Fatalf("status=%d calls=%d body=%s", res.Code, calls.Load(), res.Body)
			}
			assertJSONErrorCode(t, res.Body.String(), tc.code)
			st, _ := h.cfg.Pool.Status(a.UID)
			if st.DisabledReason != tc.reason || st.Disabled != (tc.reason != "") || st.SuccessCount != 0 || st.InFlight != 0 {
				t.Fatalf("unexpected state: %+v", st)
			}
			other, _ := h.cfg.Pool.Status(b.UID)
			if other.Disabled || other.Cooling || other.SuccessCount != 0 || other.ErrTotal != 0 {
				t.Fatalf("unrelated account changed: %+v", other)
			}
		})
	}
}

func TestGatewayUnauthorizedDoesNotReplayOrAdvanceAuthStreak(t *testing.T) {
	for _, tc := range []struct {
		path, body string
		refresh    bool
	}{
		{policyChat, reserveChatBody, false},
		{policyChat, reserveChatBody, true},
		{policyImage, policyImageBody, false},
		{policyVideo, policyVideoBody, false},
		{policySearch, reserveSearchBody, false},
	} {
		t.Run(fmt.Sprintf("%s-refresh-%v", tc.path, tc.refresh), func(t *testing.T) {
			var calls atomic.Int32
			client := policyClient(func(req *http.Request) *http.Response {
				calls.Add(1)
				if strings.HasSuffix(req.URL.Path, "/token/refresh") != tc.refresh {
					t.Errorf("unexpected endpoint %s", req.URL.Path)
				}
				return policyReply(401, "<html>APISIX 401 Authorization Required private-marker</html>", "")
			})
			a, b := reserveAuth("primary", 0), reserveAuth("other", 0)
			if tc.refresh {
				a.RefreshToken, a.ExpiresAt = "rt", 1
				b.RefreshToken, b.ExpiresAt = "other-rt", 1
			}
			h := newSearchHandler(client, a, b)
			h.cfg.Pool.SetCredits(a.UID, 5000)
			if tc.refresh {
				// 多个独立请求钉在同一会话，验证每枚凭据的短暂退避。
				h.cfg.Session = session.New(session.Config{TTL: time.Minute, Store: newBindStore(),
					Available: func() []string { return []string{a.UID, b.UID} }})
				h.cfg.Session.Bind("conv-1", a.UID)
			}
			for n := int32(1); n <= 4; n++ {
				res := postWithReserve(h, tc.path, tc.body)
				want := n
				if tc.refresh {
					want = 1 // 刷新网关暂不可用，连续调用只复用等待状态。
					if res.Header().Get("Retry-After") == "" {
						t.Fatal("refresh gateway outage must include a retry delay")
					}
				}
				if res.Code != 503 || calls.Load() != want || strings.Contains(res.Body.String(), "private") {
					t.Fatalf("status=%d calls=%d body=%s", res.Code, calls.Load(), res.Body)
				}
				if !strings.Contains(res.Body.String(), `"code":"auth_gateway_unavailable"`) {
					t.Fatalf("unexpected response: %s", res.Body)
				}
			}
			for _, uid := range []string{a.UID, b.UID} {
				st, _ := h.cfg.Pool.Status(uid)
				if st.InFlight != 0 || st.Disabled || st.Cooling || st.SuccessCount != 0 || st.ErrTotal != 0 || st.AuthFailures != 0 {
					t.Fatalf("gateway failure changed account state: %+v", st)
				}
			}
		})
	}
}

func TestCredentialFailureSurfaces(t *testing.T) {
	for _, tc := range []struct {
		path, request string
		status        int
	}{
		{policyImage, policyImageBody, 404},
		{policyVideo, policyVideoBody, 400},
		{policySearch, reserveSearchBody, 200},
		{policySearch + "/cn", reserveSearchBody, 401},
	} {
		t.Run(tc.path, func(t *testing.T) {
			var calls atomic.Int32
			client := policyClient(func(*http.Request) *http.Response {
				calls.Add(1)
				return policyReply(tc.status, `{"code":12153,"msg":"session dead","detail":"private-marker"}`, "")
			})
			a, b := reserveAuth("primary", 0), reserveAuth("other", 0)
			h := newSearchHandler(client, a, b)
			h.cfg.Pool.SetCredits(a.UID, 5000)
			res := postWithReserve(h, tc.path, tc.request)
			st, _ := h.cfg.Pool.Status(a.UID)
			if res.Code != 503 || calls.Load() != 1 || st.InFlight != 0 || !st.Disabled || st.DisabledReason != "12153 session dead" || st.SuccessCount != 0 ||
				!strings.Contains(res.Body.String(), `"code":"session_dead"`) || strings.Contains(res.Body.String(), "private-marker") {
				t.Fatalf("status=%d calls=%d body=%s state=%+v", res.Code, calls.Load(), res.Body, st)
			}
		})
	}
}

func TestCredentialFailureDuringBalanceCheck(t *testing.T) {
	for _, tc := range []struct{ path, body string }{
		{policyChat, reserveChatBody}, {policySearch, reserveSearchBody},
		{policyImage, policyImageBody}, {policyVideo, policyVideoBody},
	} {
		t.Run(tc.path, func(t *testing.T) {
			var checks, work atomic.Int32
			client := policyClient(func(r *http.Request) *http.Response {
				if strings.Contains(r.URL.Path, "/billing/") {
					checks.Add(1)
				} else {
					work.Add(1)
				}
				return policyReply(401, "", `Bearer error="invalid_token", error_description="revoked: private-marker"`)
			})
			a, b := reserveAuth("primary", 5), reserveAuth("other", 5)
			h := newSearchHandler(client, a, b)
			h.cfg.Pool.SetCredits(a.UID, 5000)
			res := postWithReserve(h, tc.path, tc.body)
			st, _ := h.cfg.Pool.Status(a.UID)
			if res.Code != 503 || checks.Load() != 1 || work.Load() != 0 || !st.Disabled || st.InFlight != 0 ||
				!strings.Contains(res.Body.String(), `"code":"token_revoked"`) || strings.Contains(res.Body.String(), "private-marker") {
				t.Fatalf("status=%d checks=%d work=%d body=%s state=%+v", res.Code, checks.Load(), work.Load(), res.Body, st)
			}
		})
	}
}

func TestCredentialFailureSSEIsTerminal(t *testing.T) {
	for _, stream := range []bool{false, true} {
		t.Run(fmt.Sprint(stream), func(t *testing.T) {
			withChatLog(t)
			var calls atomic.Int32
			client := policyClient(func(*http.Request) *http.Response {
				calls.Add(1)
				res := policyReply(200, "data: "+`{"error":{"code":12153,"message":"session expired private-marker"}}`+"\n\ndata: [DONE]\n\n", "")
				res.Header.Set("Content-Type", "text/event-stream")
				return res
			})
			a := reserveAuth("a", 0)
			store := newBindStore()
			sess := session.New(session.Config{TTL: time.Minute, Store: store, Available: func() []string { return []string{a.UID} }})
			h := NewHandler(Config{Pool: testPoolWith(a), Session: sess, Upstream: client, MaxRotate: 3})
			body := fmt.Sprintf(`{"model":"glm-5.2","stream":%t,"messages":[],"metadata":{"conversation_id":"conv-1"}}`, stream)
			out := captureStdout(t, func() {
				res := postWithReserve(h, policyChat, body)
				if (stream && (res.Code != 200 || strings.Count(res.Body.String(), "[DONE]") != 1)) || (!stream && res.Code != 503) ||
					strings.Contains(res.Body.String(), "private-marker") || !strings.Contains(res.Body.String(), `"code":"session_dead"`) {
					t.Fatalf("code=%d body=%s", res.Code, res.Body)
				}
			})
			st, _ := h.cfg.Pool.Status(a.UID)
			if _, bound := store.lastUID("conv-1"); bound || st.SuccessCount != 0 || st.InFlight != 0 || !st.Disabled || calls.Load() != 1 ||
				!strings.Contains(out, "| 503 |") || strings.Contains(out, "private-marker") {
				t.Fatalf("bound=%v state=%+v calls=%d log=%s", bound, st, calls.Load(), out)
			}
		})
	}
}

func TestLateCredentialRejectionDoesNotDisableReplacement(t *testing.T) {
	old, replacement := reserveAuth("same", 0), reserveAuth("same", 0)
	replacement.AccessToken = "new-credential"
	p := testPoolWith(old)
	client := policyClient(func(*http.Request) *http.Response {
		p.SyncToDir([]*auth.Auth{replacement})
		return policyReply(401, `{"code":12153,"msg":"session expired"}`, "")
	})
	h := NewHandler(Config{Pool: p, Upstream: client})
	res := postWithReserve(h, policyChat, reserveChatBody)
	st, _ := p.Status("same")
	if res.Code != 503 || st.Disabled || st.Cooling || st.SuccessCount != 0 || st.InFlight != 0 || p.AuthByUID("same") == old {
		t.Fatalf("code=%d state=%+v", res.Code, st)
	}
}

func TestLateCredentialResponseAfterInPlaceRefresh(t *testing.T) {
	for _, tc := range []struct {
		path, request, response string
		restricted              bool
	}{
		{policyChat, reserveChatBody, `{"code":12153,"msg":"session expired"}`, false},
		{policyChat, reserveChatBody, `{"msg":"账号访问受限，您的账号因安全策略限制，当前无法访问"}`, true},
		{policyImage, policyImageBody, `{"code":12153,"msg":"session expired"}`, false},
		{policyVideo, policyVideoBody, `{"code":12153,"msg":"session expired"}`, false},
		{policySearch, reserveSearchBody, `{"code":12153,"msg":"session expired"}`, false},
	} {
		t.Run(tc.path, func(t *testing.T) {
			a := reserveAuth("stable", 0)
			client := policyClient(func(*http.Request) *http.Response {
				a.Lock()
				a.AccessToken = "rotated-credential"
				a.Unlock()
				return policyReply(401, tc.response, "")
			})
			h := newSearchHandler(client, a)
			res := postWithReserve(h, tc.path, tc.request)
			st, _ := h.cfg.Pool.Status(a.UID)
			if res.Code != 503 || st.Disabled != tc.restricted || st.InFlight != 0 || st.SuccessCount != 0 ||
				strings.Contains(res.Body.String(), "rotated-credential") {
				t.Fatalf("code=%d body=%s state=%+v", res.Code, res.Body, st)
			}
		})
	}
}

func TestCooldownCarriesRetryAcrossSurfaces(t *testing.T) {
	for _, tc := range []struct{ path, request, reason string }{
		{policyChat, reserveChatBody, "model_cooling"}, {policyImage, policyImageBody, "model_cooling"},
		{policyVideo, policyVideoBody, "model_cooling"}, {policySearch, reserveSearchBody, "cooling"},
	} {
		t.Run(tc.path, func(t *testing.T) {
			var calls atomic.Int32
			client := policyClient(func(*http.Request) *http.Response {
				calls.Add(1)
				resp := policyReply(429, `{"code":6004,"msg":"将在 2020-01-02 15:04:05 UTC+8 重置"}`, "")
				resp.Header.Set("Retry-After", "10800")
				return resp
			})
			h := newSearchHandler(client, reserveAuth("cn-primary-private", 0), reserveAuth("cn-other-private", 0))
			h.cfg.Pool.SetSingleAccount(true)
			for _, status := range []int{429, 503} {
				r := postWithReserve(h, tc.path, tc.request)
				if wait, _ := strconv.Atoi(r.Header().Get("Retry-After")); r.Code != status || calls.Load() != 1 || wait < 10790 || wait > 10800 || strings.Contains(r.Body.String(), "private") {
					t.Fatalf("status=%d calls=%d wait=%s body=%s", r.Code, calls.Load(), r.Header().Get("Retry-After"), r.Body)
				}
				if status == 503 && !strings.Contains(r.Body.String(), `"reason":"`+tc.reason+`"`) {
					t.Fatalf("wrong reason: %s", r.Body)
				}
			}
		})
	}
}

func TestExplicitCreditRefusalAcrossSurfaces(t *testing.T) {
	for _, tc := range []struct{ path, request string }{
		{policyImage, policyImageBody}, {policyVideo, policyVideoBody}, {policySearch, reserveSearchBody},
	} {
		for _, code := range []int{200, 429} {
			var calls atomic.Int32
			up := policyClient(func(*http.Request) *http.Response {
				calls.Add(1)
				return policyReply(code, `{"code":14018,"msg":"credit exhausted"}`, "")
			})
			h := newSearchHandler(up, reserveAuth("a", 0), reserveAuth("b", 0))
			res := postWithReserve(h, tc.path, tc.request)
			if res.Code != 503 || calls.Load() != 1 || !strings.Contains(res.Body.String(), "credit_exhausted") {
				t.Fatalf("path=%s upstream=%d status=%d calls=%d body=%s", tc.path, code, res.Code, calls.Load(), res.Body)
			}
		}
	}
}

func TestUnavailabilityReasonIsScopedToRealm(t *testing.T) {
	a, b := reserveAuth("cn-private", 0), reserveAuth("global-private", 0)
	b.Domain = "www.workbuddy.ai"
	h := newSearchHandler((&reserveTransport{}).client(), a, b)
	h.cfg.Pool.Disable(a.UID, "401 token revoked")
	r := postWithReserve(h, policyChat, `{"model":"cn:glm-5.2","messages":[]}`)
	if r.Code != 503 || strings.Contains(r.Body.String(), "private") || r.Header().Get("Retry-After") != "" {
		t.Fatalf("status=%d body=%s", r.Code, r.Body)
	}
	var payload struct{ Error struct{ Code, Reason string } }
	if json.Unmarshal(r.Body.Bytes(), &payload) != nil || payload.Error.Code != "no_healthy_account" || payload.Error.Reason != "reauth" {
		t.Fatalf("unexpected response %s", r.Body)
	}
}

func TestRefreshFailuresShareOneCounterEvent(t *testing.T) {
	a := reserveAuth("identity", 0)
	a.RefreshToken = "valid-refresh"
	a.ExpiresAt = 1
	var calls atomic.Int32
	ready, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	client := policyClient(func(*http.Request) *http.Response {
		if calls.Add(1) == 1 {
			close(ready)
		}
		<-release
		return policyReply(401, `{"code":12153,"msg":"session expired"}`, "")
	})
	h := newSearchHandler(client, a)
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	first := make(chan int, 1)
	go func() { first <- postWithReserve(h, policyChat, reserveChatBody).Code }()
	select {
	case <-ready:
	case <-time.After(3 * time.Second):
		t.Fatal("missing refresh")
	}
	// A different credential object with the same UID must not adopt a pending result.
	other := reserveAuth(a.UID, 0)
	other.RefreshToken = "other-refresh"
	other.ExpiresAt = 1
	otherHandler := newSearchHandler(client, other)
	failSafe := time.AfterFunc(2*time.Second, unblock)
	defer failSafe.Stop()
	replaced := postWithReserve(otherHandler, policyChat, reserveChatBody)
	assertJSONErrorCode(t, replaced.Body.String(), "account_changed")
	if st, _ := otherHandler.cfg.Pool.Status(a.UID); st.Disabled || st.ErrTotal != 0 || st.InFlight != 0 || replaced.Code != 503 {
		t.Fatalf("replacement changed: %+v status=%d", st, replaced.Code)
	}
	// Both handlers below share one trip to the refresh endpoint.
	timer := time.AfterFunc(100*time.Millisecond, unblock)
	defer timer.Stop()
	second := postWithReserve(h, policyChat, reserveChatBody)
	if code := <-first; code != 503 || second.Code != 503 || calls.Load() != 1 {
		t.Fatalf("first=%d second=%d refresh calls=%d", code, second.Code, calls.Load())
	}
	if h.cfg.Pool.NoteSessionDead(a.UID) || !h.cfg.Pool.NoteSessionDead(a.UID) {
		t.Fatal("a shared refresh must add precisely one failure")
	}
}

func TestVideoProbeAuthenticationAndSingleSelection(t *testing.T) {
	var calls atomic.Int32
	client := policyClient(func(*http.Request) *http.Response {
		calls.Add(1)
		return policyReply(404, `{"code":12153,"msg":"session expired private-marker"}`, "")
	})
	a, b := reserveAuth("a", 0), reserveAuth("b", 0)
	h := newSearchHandler(client, a, b)
	p := h.cfg.Pool
	p.SetSingleAccount(true)
	if rec := getVideo(t, h, "unknown"); rec.Code != 503 || calls.Load() != 0 {
		t.Fatalf("an unknown task must not bind the account: calls=%d status=%d", calls.Load(), rec.Code)
	}
	p.SetCredits("a", 5000)
	if p.Pick("") != a {
		t.Fatal("missing primary")
	}
	rec := getVideo(t, h, "probe")
	st, _ := p.Status(a.UID)
	if rec.Code != 503 || calls.Load() != 1 || !st.Disabled || st.InFlight != 0 || strings.Contains(rec.Body.String(), "private-marker") {
		t.Fatalf("probe status=%d calls=%d body=%s state=%+v", rec.Code, calls.Load(), rec.Body, st)
	}
	assertJSONErrorCode(t, rec.Body.String(), "session_dead")
}

func TestLateRateLimitFollowsOnlyItsBillingIdentity(t *testing.T) {
	for _, tc := range []struct {
		label, domain, enterprise string
		expectWait                bool
	}{
		{"same account", "www.codebuddy.cn", "one", true},
		{"different realm", "www.workbuddy.ai", "one", false},
		{"different enterprise", "www.codebuddy.cn", "two", false},
	} {
		t.Run(tc.label, func(t *testing.T) {
			a, next := reserveAuth("same", 0), reserveAuth("same", 0)
			a.Domain, a.EnterpriseID = "www.codebuddy.cn", "one"
			next.Domain, next.EnterpriseID, next.AccessToken = tc.domain, tc.enterprise, "next"
			p := testPoolWith(a)
			p.SetSingleAccount(true)
			var calls atomic.Int32
			up := policyClient(func(*http.Request) *http.Response {
				calls.Add(1)
				p.SyncToDir(nil)
				p.SyncToDir([]*auth.Auth{next})
				return singleResponse(429, `{"code":6004,"msg":"model rate limit"}`)
			})
			h := NewHandler(Config{Pool: p, Upstream: up})
			res := postWithReserve(h, policyChat, reserveChatBody)
			st, _ := p.Status(a.UID)
			if res.Code != 429 || calls.Load() != 1 || (len(st.RateLimitedModels) != 0) != tc.expectWait || st.InFlight != 0 {
				t.Fatalf("code=%d calls=%d state=%+v", res.Code, calls.Load(), st)
			}
		})
	}
}

func TestLateAccountRestrictionDoesNotCrossEnterprises(t *testing.T) {
	a, next := reserveAuth("same", 0), reserveAuth("same", 0)
	a.EnterpriseID, next.EnterpriseID = "old", "new"
	p := testPoolWith(a)
	up := policyClient(func(*http.Request) *http.Response {
		p.SyncToDir(nil)
		p.SyncToDir([]*auth.Auth{next})
		return policyReply(401, `{"msg":"账号访问受限，您的账号因安全策略限制，当前无法访问"}`, "")
	})
	res := postWithReserve(NewHandler(Config{Pool: p, Upstream: up}), policyChat, reserveChatBody)
	if st, _ := p.Status(a.UID); res.Code != 503 || st.Disabled || st.Cooling || st.InFlight != 0 {
		t.Fatalf("code=%d state=%+v", res.Code, st)
	}
}

func TestVideoTaskOwnerMustMatchBillingIdentity(t *testing.T) {
	a, next := reserveAuth("same", 0), reserveAuth("same", 0)
	a.EnterpriseID, next.EnterpriseID = "old", "new"
	var calls atomic.Int32
	up := policyClient(func(*http.Request) *http.Response {
		calls.Add(1)
		return policyReply(200, `{"code":0,"data":{"id":"existing","status":"queued"}}`, "")
	})
	h := newSearchHandler(up, a)
	res := postWithReserve(h, policyVideo, policyVideoBody)
	if res.Code != 200 {
		t.Fatal(res.Body)
	}
	h.videoLedger.noteState("existing", upstream.VideoTaskState{Status: "completed", URLs: []string{"https://private-marker.invalid"}})
	h.cfg.Pool.SyncToDir(nil)
	h.cfg.Pool.SyncToDir([]*auth.Auth{next})
	if r := getVideo(t, h, "existing"); r.Code != 404 || calls.Load() != 1 || strings.Contains(r.Body.String(), "private-marker") {
		t.Fatalf("code=%d calls=%d body=%s", r.Code, calls.Load(), r.Body)
	}
}

func TestModelCacheRecoveryKeepsOtherRealmAndRequestBudget(t *testing.T) {
	a, b := reserveAuth("cn", 0), reserveAuth("global", 0)
	b.Domain = "www.workbuddy.ai"
	p := testPoolWith(a, b)
	for _, uid := range []string{a.UID, b.UID} {
		p.BlockModelBackoff(uid, "glm-5.2", "11102 model not available")
	}
	var calls atomic.Int32
	up := policyClient(func(*http.Request) *http.Response {
		calls.Add(1)
		return sseResponse(200, sseOK)
	})
	h := NewHandler(Config{Pool: p, Upstream: up, MaxRotate: 1})
	res := postWithReserve(h, policyChat, reserveChatBody)
	st, _ := p.Status(b.UID)
	if res.Code != 200 || calls.Load() != 1 || len(st.RateLimitedModels) != 1 {
		t.Fatalf("code=%d calls=%d unrelated=%+v body=%s", res.Code, calls.Load(), st, res.Body)
	}
}

func TestEmbeddedChatRejectionDoesNotResubmit(t *testing.T) {
	for _, body := range []string{
		channelCheckBody(),
		`{"code":11128,"msg":"blocked by security policy"}`,
		`{"code":6020,"msg":"queue.waiting.title"}`,
	} {
		var calls atomic.Int32
		up := policyClient(func(*http.Request) *http.Response {
			calls.Add(1)
			return policyReply(200, body, "")
		})
		h := NewHandler(Config{Upstream: up, Pool: testPoolWith(reserveAuth("one", 0), reserveAuth("two", 0)), MaxRotate: 3, PromptMode: "passthrough"})
		res := postWithReserve(h, policyChat, `{"model":"glm-5.2","messages":[{"role":"system","content":"short"},{"role":"user","content":"hi"}]}`)
		if res.Code < 400 || calls.Load() != 1 {
			t.Fatalf("upstream=%s status=%d calls=%d", body, res.Code, calls.Load())
		}
	}
}

func TestCurrentModelRejectionNeverClearsItself(t *testing.T) {
	a := reserveAuth("one", 0)
	var calls atomic.Int32
	up := policyClient(func(*http.Request) *http.Response {
		calls.Add(1)
		return policyReply(400, `{"code":11102,"msg":"model [glm-5.2] service info not found"}`, "")
	})
	h := newSearchHandler(up, a)
	res := postWithReserve(h, policyChat, reserveChatBody)
	st, _ := h.cfg.Pool.Status(a.UID)
	var payload struct{ Error struct{ Code, Reason string } }
	if err := json.Unmarshal(res.Body.Bytes(), &payload); err != nil || payload.Error.Code != "no_healthy_account" || payload.Error.Reason != "model_missing" {
		t.Fatalf("unexpected model block: %s", res.Body)
	}
	if res.Code != 503 || calls.Load() != 1 || len(st.RateLimitedModels) != 1 || res.Header().Get("Retry-After") != "" {
		t.Fatalf("code=%d calls=%d wait=%s status=%+v", res.Code, calls.Load(), res.Header().Get("Retry-After"), st)
	}
}

func TestCatalogProbeHoldsSingleLease(t *testing.T) {
	resetModelsCache()
	t.Cleanup(resetModelsCache)
	a, b := reserveAuth("primary", 0), reserveAuth("other", 0)
	p := testPoolWith(a, b)
	p.SetCredits(a.UID, 5000)
	p.SetSingleAccount(true)
	started, release := make(chan struct{}), make(chan struct{})
	var once, stop sync.Once
	unblock := func() { stop.Do(func() { close(release) }) }
	defer unblock()
	up := policyClient(func(*http.Request) *http.Response {
		once.Do(func() { close(started) })
		<-release
		return policyReply(500, "", "")
	})
	h := NewHandler(Config{Pool: p, Upstream: up})
	done := make(chan struct{})
	go func() { h.fetchDynamicModels(); close(done) }()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("missing catalog request")
	}
	p.SetManualDisabled(a.UID, true, "maintenance")
	if st, _ := p.Status(a.UID); st.InFlight != 1 || p.Pick("") != nil {
		t.Fatalf("catalog probe lost primary lease: %+v", st)
	}
	unblock()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("catalog probe did not finish")
	}
	if st, _ := p.Status(a.UID); st.InFlight != 0 || p.Pick("") != b {
		t.Fatalf("lease not released: %+v", st)
	}
}

func TestSearchRequiresValidBusinessResponse(t *testing.T) {
	for _, tc := range []struct {
		body   string
		status int
	}{
		{`null`, 502}, {`{}`, 502}, {`{"code":null}`, 502},
		{`{"code":999,"results":[{"title":"bad partial data"}]}`, 502},
		{`{"results":[]}`, 200}, {`{"code":"0","results":[]}`, 200},
	} {
		var calls atomic.Int32
		up := policyClient(func(*http.Request) *http.Response {
			calls.Add(1)
			return policyReply(200, tc.body, "")
		})
		h := newSearchHandler(up, reserveAuth("a", 0), reserveAuth("b", 0))
		res := postWithReserve(h, policySearch, reserveSearchBody)
		if res.Code != tc.status || calls.Load() != 1 || strings.Contains(res.Body.String(), "bad partial data") {
			t.Fatalf("upstream=%s status=%d calls=%d body=%s", tc.body, res.Code, calls.Load(), res.Body)
		}
	}
}

func TestSearchQuotaPreservesExplicitRetryAfter(t *testing.T) {
	for _, body := range []string{
		`{"code":15001,"msg":"quota"}`,
		`{"error":{"code":"15001","message":"quota"}}`,
		`{"code":15001,"msg":"Authorization: Bearer private-marker"}`,
	} {
		var calls atomic.Int32
		up := policyClient(func(*http.Request) *http.Response {
			calls.Add(1)
			response := policyReply(200, body, "")
			response.Header.Set("Retry-After", "10800")
			return response
		})
		h := newSearchHandler(up, reserveAuth("active", 0))
		h.cfg.Pool.SetSingleAccount(true)
		for _, status := range []int{429, 503} {
			r := postWithReserve(h, policySearch, reserveSearchBody)
			wait, _ := strconv.Atoi(r.Header().Get("Retry-After"))
			if r.Code != status || wait < 10790 || wait > 10800 || calls.Load() != 1 || strings.Contains(r.Body.String(), "private-marker") {
				t.Fatalf("status=%d wait=%d calls=%d body=%s", r.Code, wait, calls.Load(), r.Body)
			}
		}
	}
}

func TestVideoProbePauseReturnsRemainingWait(t *testing.T) {
	for _, status := range []int{429, 503} {
		var calls atomic.Int32
		client := policyClient(func(*http.Request) *http.Response {
			calls.Add(1)
			response := policyReply(status, `{"msg":"temporarily unavailable"}`, "")
			response.Header.Set("Retry-After", "120")
			return response
		})
		h := newSearchHandler(client, reserveAuth("owner", 0))
		for _, id := range []string{"unknown", "unknown", "other"} {
			res := getVideo(t, h, id)
			wait, _ := strconv.Atoi(res.Header().Get("Retry-After"))
			if res.Code != status || wait < 115 || wait > 120 || calls.Load() != 1 {
				t.Fatalf("id=%s want=%d status=%d wait=%d calls=%d", id, status, res.Code, wait, calls.Load())
			}
		}
	}
}

func TestVideoCreditExhaustionIsNotAPollLimit(t *testing.T) {
	for _, known := range []bool{true, false} {
		var calls atomic.Int32
		client := policyClient(func(*http.Request) *http.Response {
			calls.Add(1)
			return policyReply(429, `{"code":14018,"msg":"credit exhausted"}`, "")
		})
		a := reserveAuth("owner", 0)
		h := newSearchHandler(client, a, reserveAuth("other", 0))
		if known {
			h.videoLedger.put("scheduled", a.UID, "cn", "minimax-video-h3")
		}
		res := getVideo(t, h, "scheduled")
		if res.Code != 503 || res.Header().Get("Retry-After") != "" || !strings.Contains(res.Body.String(), "credit_exhausted") || calls.Load() != 1 {
			t.Fatalf("known=%t status=%d calls=%d body=%s", known, res.Code, calls.Load(), res.Body)
		}
	}
}

func TestVideoPollHonorsExplicitWaitWithoutCachedState(t *testing.T) {
	var calls atomic.Int32
	client := policyClient(func(*http.Request) *http.Response {
		calls.Add(1)
		response := policyReply(429, `{"msg":"rate limit"}`, "")
		response.Header.Set("Retry-After", "120")
		return response
	})
	a := reserveAuth("owner", 0)
	h := newSearchHandler(client, a)
	h.videoLedger.put("scheduled", a.UID, "cn", "minimax-video-h3")
	for i := 0; i < 2; i++ {
		res := getVideo(t, h, "scheduled")
		if wait, _ := strconv.Atoi(res.Header().Get("Retry-After")); res.Code != 429 || wait < 115 || wait > 120 || calls.Load() != 1 {
			t.Fatalf("attempt=%d status=%d wait=%d calls=%d", i, res.Code, wait, calls.Load())
		}
	}
}
