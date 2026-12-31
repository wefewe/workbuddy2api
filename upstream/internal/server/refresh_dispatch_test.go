package server

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
	"workbuddy2api/internal/session"
)

func TestRefreshAmbiguousOrLimitedNeverDispatchesAnotherAccount(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
		rate   bool
	}{
		{"http-limit", 429, `{"retry_after":901}`, true},
		{"business-limit", 200, `{"code":429,"data":{"retry_after":901}}`, true},
		{"gateway", 200, "<html>temporary gateway outage</html>", false},
		{"missing-fields", 200, `{"code":0,"data":{}}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := reserveAuth("primary", 0), reserveAuth("second", 0)
			a.ExpiresAt, a.RefreshToken = 1, "test-refresh"
			calls := 0
			client := policyClient(func(r *http.Request) *http.Response {
				calls++
				if !strings.HasSuffix(r.URL.Path, "/token/refresh") || r.Header.Get("X-Refresh-Token") != "test-refresh" {
					t.Fatal("renewal failure produced a second request")
				}
				return policyReply(tc.status, tc.body, "")
			})
			p := testPoolWith(a, b)
			client.OnRefreshRateLimit = p.PauseRefreshRateLimitedFor
			store := newBindStore()
			sess := session.New(session.Config{TTL: time.Minute, Store: store, Available: func() []string { return []string{a.UID, b.UID} }})
			h := NewHandler(Config{Pool: p, Session: sess, Upstream: client, MaxRotate: 3})
			sess.Bind("conv-1", a.UID)
			res := postWithReserve(h, policyChat, reserveChatBody)
			want, wait := 503, "60"
			if tc.rate {
				want, wait = 429, "901"
			}
			if res.Code != want || calls != 1 || res.Header().Get("Retry-After") != wait || p.RiskPaused(a.UID) != tc.rate || p.RiskPaused(b.UID) {
				t.Fatalf("status=%d calls=%d retry=%q paused=%t body=%s", res.Code, calls, res.Header().Get("Retry-After"), p.RiskPaused(a.UID), res.Body)
			}
			if uid, ok := store.lastUID("conv-1"); !ok || uid != a.UID {
				t.Fatal("temporary refresh issue changed the existing binding")
			}
			for _, uid := range []string{a.UID, b.UID} {
				st, _ := p.Status(uid)
				held := tc.rate && uid == a.UID
				if st.InFlight != 0 || st.AuthFailures != 0 || st.ErrTotal != 0 || st.BreakerFails != 0 || st.Disabled ||
					st.Cooling != held || (held && (st.CoolKind != "refresh_risk" || st.RefreshRisk == nil || st.RefreshRisk.Failures != 1)) {
					t.Fatalf("temporary issue penalized account: %+v", st)
				}
			}
		})
	}
}

func TestRefreshAmbiguousResponseWaitsForTheSameSession(t *testing.T) {
	for _, tc := range []struct {
		name         string
		status       int
		body         string
		wantStatus   int
		expectedWait string
	}{
		{"bare", 401, "", 503, "180"},
		{"object", 401, "{}", 503, "180"},
		{"unconfirmed", 401, `{"code":401}`, 503, "180"},
		{"gateway", 401, "<html>login required</html>", 503, "180"},
		{"proxy", 407, "", 503, "180"},
		{"server", 503, "{}", 503, "180"},
		{"business", 200, `{"code":503}`, 503, "180"},
		{"missing", 200, "{}", 503, "180"},
		{"malformed", 200, "{", 503, "180"},
		{"limited", 429, `{"code":429}`, 429, "300"},
		{"queue", 200, `{"code":6020}`, 429, "300"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := reserveAuth("one", 0)
			a.ExpiresAt, a.RefreshToken = 1, "test-refresh"
			calls := 0
			c := policyClient(func(r *http.Request) *http.Response {
				if !strings.HasSuffix(r.URL.Path, "/token/refresh") {
					t.Fatal("unexpected chat")
				}
				calls++
				resp := policyReply(tc.status, tc.body, "")
				resp.Header.Set("Retry-After", "180")
				return resp
			})
			h := newSearchHandler(c, a)
			for i := 0; i < 3; i++ {
				resp := postWithReserve(h, policyChat, reserveChatBody)
				if resp.Code != tc.wantStatus || resp.Header().Get("Retry-After") != tc.expectedWait || calls != 1 {
					t.Fatalf("request %d got HTTP %d with wait %q, sent %d times", i, resp.Code, resp.Header().Get("Retry-After"), calls)
				}
			}
			if st, _ := h.cfg.Pool.Status(a.UID); st.Disabled || st.AuthFailures != 0 || st.InFlight != 0 || st.ErrTotal != 0 || st.BreakerFails != 0 {
				t.Fatal("one unconfirmed response penalized a session")
			}
		})
	}
}

func TestRefreshConcurrentLoginDoesNotResumeRejectedRequest(t *testing.T) {
	raw := []byte(`{"uid":"one","accessToken":"previous","refreshToken":"previous-rt","expiresAt":1}`)
	a, err := auth.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	a.FilePath = filepath.Join(t.TempDir(), "workbuddy-test.json")
	if err := os.WriteFile(a.FilePath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	calls := 0
	client := policyClient(func(r *http.Request) *http.Response {
		calls++
		if calls == 1 {
			if !strings.HasSuffix(r.URL.Path, "/token/refresh") {
				t.Fatal("expected refresh first")
			}
			login := []byte(`{"uid":"one","accessToken":"signed-in","refreshToken":"next-rt","expiresAt":4102444800}`)
			if err := os.WriteFile(a.FilePath, login, 0600); err != nil {
				t.Fatal(err)
			}
			return policyReply(401, `{"code":12153,"msg":"session expired"}`, "")
		}
		if r.Header.Get("Authorization") != "Bearer signed-in" || !strings.HasSuffix(r.URL.Path, "/chat/completions") {
			t.Fatal("unexpected replay or credential after external login")
		}
		return sseResponse(200, sseOK)
	})
	h := newSearchHandler(client, a)
	first := postWithReserve(h, policyChat, reserveChatBody)
	if first.Code != 503 || calls != 1 || a.AccessToken != "signed-in" {
		t.Fatalf("rejection resumed dispatch: code=%d calls=%d", first.Code, calls)
	}
	if st, _ := h.cfg.Pool.Status(a.UID); st.Disabled || st.AuthFailures != 0 || st.InFlight != 0 {
		t.Fatalf("superseded rejection affected new credentials: %+v", st)
	}
	next := postWithReserve(h, policyChat, reserveChatBody)
	if next.Code != 200 || calls != 2 {
		t.Fatalf("new request did not use current login: status=%d calls=%d", next.Code, calls)
	}
}
