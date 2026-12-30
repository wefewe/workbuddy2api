package scheduler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
	"workbuddy2api/internal/pool"
	"workbuddy2api/internal/upstream"
)

func TestScheduledRefusalUsesRequestScope(t *testing.T) {
	for _, tc := range []struct {
		name, endpoint                     string
		change                             func(*auth.Auth)
		keepalive, rateLimit, wantDisabled bool
	}{
		{name: "checkin-settings", endpoint: "daily-checkin", wantDisabled: true},
		{name: "balance-settings", endpoint: "get-enterprise-user-usage", wantDisabled: true},
		{name: "refresh-settings", endpoint: "refresh", wantDisabled: true},
		{name: "keepalive-settings", endpoint: "refresh", keepalive: true, wantDisabled: true},
		{name: "rotated-session", endpoint: "daily-checkin", wantDisabled: true,
			change: func(a *auth.Auth) { a.AccessToken, a.RefreshToken = "next-at", "next-rt" }},
		{name: "other-enterprise", endpoint: "get-enterprise-user-usage",
			change: func(a *auth.Auth) { a.EnterpriseID = "other-team" }},
		{name: "other-realm", endpoint: "daily-checkin",
			change: func(a *auth.Auth) { a.Domain = "www.workbuddy.ai" }},
		{name: "refresh-rate-settings", endpoint: "refresh", rateLimit: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			expiry := time.Now().Add(48 * time.Hour).Unix()
			if tc.endpoint == "refresh" {
				expiry = time.Now().Add(-time.Minute).Unix()
			}
			account := func(weight float64) *auth.Auth {
				return &auth.Auth{UID: "u", EnterpriseID: "team", AccessToken: "at", RefreshToken: "rt", ExpiresAt: expiry, Weight: weight}
			}
			p := pool.New("")
			defer p.Close()
			p.Add(account(1))
			next := account(2)
			if tc.change != nil {
				tc.change(next)
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v2/billing/meter/checkin-activity-status" {
					fmt.Fprint(w, openCheckinActivity)
					return
				}
				if !strings.HasSuffix(r.URL.Path, "/"+tc.endpoint) {
					fmt.Fprint(w, `{"code":0,"data":{}}`)
					return
				}
				p.SyncToDir([]*auth.Auth{next})
				if tc.rateLimit {
					w.Header().Set("Retry-After", "3600")
					w.WriteHeader(http.StatusTooManyRequests)
					fmt.Fprint(w, `{"code":6004,"msg":"rate limit"}`)
					return
				}
				w.WriteHeader(http.StatusUnauthorized)
				fmt.Fprint(w, `{"code":11140,"displayMsg":{"zh":"账号存在异常行为，已被限制使用"}}`)
			}))
			defer srv.Close()
			up := &upstream.Client{
				HTTP: srv.Client(), ChatBaseCN: srv.URL, BillingBaseCN: srv.URL,
				OnRefreshRateLimit: p.PauseRefreshRateLimitedFor,
			}
			s := New(Config{Pool: p, Upstream: up})
			if tc.keepalive {
				s.RunKeepaliveNow()
			} else if out, err := s.CheckinAll(); err != nil || len(out) != 1 || out[0].Status != CheckinFail {
				t.Fatalf("checkin=%+v err=%v", out, err)
			}
			st, ok := p.Status(next.UID)
			if !ok || p.AuthByUID(next.UID) != next || st.Disabled != tc.wantDisabled ||
				p.RiskPaused(next.UID) != tc.rateLimit || st.AuthFailures != 0 {
				t.Fatalf("wrong state after reload: %+v", st)
			}
			if tc.wantDisabled && st.DisabledReason != upstream.AuthFailureReason(upstream.ErrAccountRestricted) {
				t.Fatalf("wrong restriction: %q", st.DisabledReason)
			}
			if tc.rateLimit && (st.RefreshRisk == nil || st.RefreshRisk.RetryAfterSec != 3600) {
				t.Fatalf("lost wait: %+v", st.RefreshRisk)
			}
		})
	}
}
