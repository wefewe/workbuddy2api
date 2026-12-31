package scheduler

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
	"workbuddy2api/internal/upstream"
)

// Existing unit tests invoke the individual operations without a dispatch context.
func (s *Scheduler) checkActivityStreak(a *auth.Auth) bool {
	return s.readActivityStreak(a, s.activityGuard(context.Background(), a))
}

func (s *Scheduler) claimGrowthRewards(a *auth.Auth) {
	s.runGrowthRewards(a, s.activityGuard(context.Background(), a))
}

// 在 sleepCtx 开始等待的时刻模拟面板完成了第二个账号的续期。
type renewDuringGap struct {
	context.Context
	once  sync.Once
	renew func()
}

func (c *renewDuringGap) Done() <-chan struct{} {
	c.once.Do(c.renew)
	return c.Context.Done()
}

func TestQueuedKeepaliveDoesNotRefreshNewGeneration(t *testing.T) {
	srv, calls := newRefreshRecorder(t, http.StatusOK, `{"code":0,"data":{"accessToken":"firstRenewed","refreshToken":"firstNext","expiresIn":3600}}`)
	a := &auth.Auth{UID: "a", AccessToken: "old-a", RefreshToken: "rt-a", ExpiresAt: 1}
	b := &auth.Auth{UID: "b", AccessToken: "old-b", RefreshToken: "rt-b", ExpiresAt: 1}
	s := newKeepaliveScheduler(t, srv, a, b)
	ctx := &renewDuringGap{Context: context.Background(), renew: func() {
		b.Lock()
		defer b.Unlock()
		b.AccessToken, b.RefreshToken = "fresh-b", "rt-new-b"
		b.RefreshSucceededAt = time.Now().Unix()
		b.ExpiresAt = b.RefreshSucceededAt + 3600
	}}
	s.runKeepalive(ctx)
	if calls.Load() != 1 || b.AccessTokenValue() != "fresh-b" {
		t.Fatalf("queued renewal repeated: calls=%d", calls.Load())
	}
}

// A confirmation threshold controls disabling an account, not permission to
// continue submitting scheduled requests with a rejected session.
func TestScheduledRefreshRejectionStopsCheckin(t *testing.T) {
	for _, tc := range []struct {
		name     string
		status   int
		body     string
		failures int
	}{
		{"rejected", 401, `{"code":401,"message":"unauthorized"}`, 0},
		{"broken", 200, `{"retry_after":120}`, 0},
		{"proxy", 407, "", 0},
		{"session", 401, `{"code":12153,"msg":"Offline user session not found"}`, 1},
		{"forbidden", 403, `{"code":403,"msg":"forbidden"}`, 0},
		{"gateway", 401, "<html>APISIX Bad Gateway</html>", 0},
		{"wait", 503, `{"msg":"wait"}`, 0},
		{"no-retry", 503, `{"code":503,"retry_policy":{"retry":false}}`, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if strings.HasSuffix(r.URL.Path, "/token/refresh") {
					if tc.name == "wait" {
						w.Header().Set("Retry-After", "120")
					}
					w.WriteHeader(tc.status)
					fmt.Fprint(w, tc.body)
					return
				}
				fmt.Fprint(w, openCheckinActivity)
			}))
			defer srv.Close()
			a := &auth.Auth{UID: "u1", AccessToken: "old", RefreshToken: "rt", ExpiresAt: time.Now().Add(5 * time.Minute).Unix()}
			s := newKeepaliveScheduler(t, srv, a)
			out, err := s.CheckinAll()
			if err != nil || len(out) != 1 || out[0].Status != CheckinFail || calls.Load() != 1 {
				t.Fatalf("after refresh refusal: calls=%d out=%+v err=%v", calls.Load(), out, err)
			}
			st, _ := s.cfg.Pool.Status(a.UID)
			if st.Disabled || int(st.AuthFailures) != tc.failures {
				t.Fatalf("status=%+v", st)
			}
		})
	}
}

func TestCheckinDoesNotRetryAfterRejectionOrRotation(t *testing.T) {
	old := checkinRetryDelays
	checkinRetryDelays = []time.Duration{time.Millisecond}
	t.Cleanup(func() { checkinRetryDelays = old })
	for _, tc := range []struct {
		name   string
		status int
		body   string
	}{
		{"forbidden", 403, `{"code":403}`},
		{"wait", 503, `{"code":503}`},
		{"no-retry", 500, `{"code":500,"retry_policy":{"retry":false}}`},
		{"payment", 402, `{"code":402}`},
		{"soft", 500, `{"code":10001}`},
		{"session", 500, `{"code":12153}`},
		{"rotation", 502, `{"code":502}`},
		{"rt-rotation", 401, `{"code":12153}`},
		{"balance-rotation", 401, `{"code":12153}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := &auth.Auth{UID: "u1", AccessToken: "old", RefreshToken: "rt", ExpiresAt: 9999999999}
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if strings.HasSuffix(r.URL.Path, "/checkin-activity-status") {
					fmt.Fprint(w, openCheckinActivity)
					return
				}
				if tc.name == "rotation" {
					a.Lock()
					a.AccessToken = "new"
					a.Unlock()
				}
				if tc.name == "balance-rotation" && strings.HasSuffix(r.URL.Path, "/daily-checkin") {
					fmt.Fprint(w, `{"code":0,"data":{}}`)
					return
				}
				if tc.name == "rt-rotation" || tc.name == "balance-rotation" {
					a.Lock()
					a.RefreshToken = "new-rt"
					a.Unlock()
				}
				if tc.name == "wait" {
					w.Header().Set("Retry-After", "300")
				}
				w.WriteHeader(tc.status)
				fmt.Fprint(w, tc.body)
			}))
			defer srv.Close()
			s := newKeepaliveScheduler(t, srv, a)
			out, err := s.CheckinAll()
			want := int32(2)
			if tc.name == "balance-rotation" {
				want++
			}
			if err != nil || len(out) != 1 || calls.Load() != want {
				t.Fatalf("calls=%d out=%+v err=%v", calls.Load(), out, err)
			}
			if tc.name == "wait" || tc.name == "no-retry" || tc.name == "payment" {
				_, err = s.CheckinAll()
				if err != nil || calls.Load() != 2 {
					t.Fatalf("ignored active wait: calls=%d err=%v", calls.Load(), err)
				}
			}
			if strings.HasSuffix(tc.name, "rotation") && out[0].Status != CheckinSkipped {
				t.Fatalf("stale reply recorded: %+v", out)
			}
			st, _ := s.cfg.Pool.Status(a.UID)
			if st.Disabled || st.AuthFailures != 0 {
				t.Fatalf("misclassified rejection: %+v", st)
			}
		})
	}
}

func TestScriptAndActivitySkipExpiredOrDisabledSessions(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(401)
	}))
	defer srv.Close()
	disabled, _ := writeAuthFile(t, "revoked", 9999999999, time.Now())
	expired, _ := writeAuthFile(t, "expired", 1, time.Now())
	s := newKeepaliveScheduler(t, srv, disabled, expired)
	s.cfg.Pool.Disable(disabled.UID, upstream.AuthFailureReason(upstream.ErrTokenRevoked))
	if files := s.taskAccountFiles(); len(files) != 0 {
		t.Errorf("scheduled invalid files: %v", files)
	}
	s.runActivity(context.Background())
	if calls.Load() != 0 {
		t.Fatalf("activity used expired session %d times", calls.Load())
	}
}

func TestActivityStopsOnUnconfirmedStatusOrSessionChange(t *testing.T) {
	for _, tc := range []string{"expired", "rotated", "disabled", "canceled", "rate-limit", "unknown", "gift-refused", "gift-no-retry", "redeem-refused", "concurrent"} {
		t.Run(tc, func(t *testing.T) {
			a := &auth.Auth{UID: "u1", AccessToken: "old", RefreshToken: "rt", ExpiresAt: 9999999999}
			var s *Scheduler
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var refused, after atomic.Bool
			base := newBonusChainStub().handler()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if refused.Load() {
					after.Store(true)
					w.WriteHeader(403)
					return
				}
				if r.URL.Path == "/activity/growth/streak" {
					switch tc {
					case "expired":
						a.Lock()
						a.ExpiresAt = 1
						a.Unlock()
					case "rotated":
						a.Lock()
						a.AccessToken = "new"
						a.Unlock()
					case "disabled":
						s.cfg.Pool.Disable(a.UID, "token revoked")
					case "canceled":
						cancel()
					case "concurrent":
						refused.Store(true)
						s.runActivity(ctx)
						cancel()
					case "rate-limit":
						refused.Store(true)
						w.Header().Set("Retry-After", "120")
						w.WriteHeader(429)
						return
					case "unknown":
						refused.Store(true)
						w.WriteHeader(502)
						return
					default:
						base.ServeHTTP(w, r)
						return
					}
					refused.Store(true)
				}
				if tc == "gift-no-retry" && strings.HasSuffix(r.URL.Path, "/claim-gift") {
					refused.Store(true)
					w.WriteHeader(400)
					fmt.Fprint(w, `{"code":400,"retry_policy":{"retry":false}}`)
					return
				}
				if (tc == "gift-refused" && strings.HasSuffix(r.URL.Path, "/claim-gift")) || (tc == "redeem-refused" && strings.HasSuffix(r.URL.Path, "/redeem")) {
					refused.Store(true)
					w.WriteHeader(401)
					return
				}
				base.ServeHTTP(w, r)
			}))
			defer srv.Close()
			s = newKeepaliveScheduler(t, srv, a)
			s.runActivity(ctx)
			if tc == "rate-limit" {
				s.runActivity(ctx)
			}
			if !refused.Load() || after.Load() {
				t.Fatalf("reached guard=%v sent afterwards=%v", refused.Load(), after.Load())
			}
		})
	}
}
