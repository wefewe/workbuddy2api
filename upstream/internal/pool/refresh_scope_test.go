package pool

import (
	"testing"
	"time"

	"workbuddy2api/internal/auth"
)

func TestRefreshRateLimitMatchesSessionAcrossReload(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*auth.Auth)
		want   bool
	}{
		{"weight", func(a *auth.Auth) { a.Weight = 2 }, true},
		{"access", func(a *auth.Auth) { a.AccessToken = "other-access" }, false},
		{"refresh", func(a *auth.Auth) { a.RefreshToken = "other-refresh" }, false},
		{"enterprise", func(a *auth.Auth) { a.EnterpriseID = "other-team" }, false},
		{"realm", func(a *auth.Auth) { a.Domain = "www.workbuddy.ai" }, false},
		{"uid", func(a *auth.Auth) { a.UID = "other" }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			account := func() *auth.Auth {
				return &auth.Auth{UID: "fixture", EnterpriseID: "team", AccessToken: "access", RefreshToken: "refresh", Weight: 1}
			}
			p := New("")
			defer p.Close()
			old, next := account(), account()
			p.Add(old)
			tc.change(next)
			p.SyncToDir([]*auth.Auth{next})
			if p.AuthByUID(next.UID) != next {
				t.Fatal("replacement was not installed")
			}
			p.PauseRefreshRateLimitedFor(old, time.Hour)
			if p.RiskPaused(next.UID) != tc.want || p.TaskCurrent(next) == tc.want {
				t.Fatalf("wrong refresh pause after %s change", tc.name)
			}
		})
	}
}

func TestRefreshRateLimitRoundsUpDeadline(t *testing.T) {
	base := time.Unix(1000, 0)
	for _, tc := range []struct {
		name                string
		offset, wait, until time.Duration
		retrySeconds        int64
	}{
		{"whole", 0, time.Hour, time.Hour, 3600},
		{"fractional-start", 950 * time.Millisecond, time.Hour, time.Hour + time.Second, 3600},
		{"fractional-wait", 0, time.Hour + time.Nanosecond, time.Hour + time.Second, 3601},
		{"exact-sum", 250 * time.Millisecond, time.Hour + 750*time.Millisecond, time.Hour + time.Second, 3601},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := New("")
			defer p.Close()
			e := &entry{}
			p.noteRefreshRateLimitedLocked(e, tc.wait, base.Add(tc.offset))
			deadline := base.Add(tc.until)
			risk := e.refreshRisk
			if risk.Until != deadline.Unix() || risk.RetryAfterSec != tc.retrySeconds ||
				!e.refreshRiskActive(deadline.Add(-time.Nanosecond)) || e.refreshRiskActive(deadline) {
				t.Fatalf("wrong rounded deadline: %+v", risk)
			}
		})
	}
}
