package pool

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
)

func writeWatchGeneration(t *testing.T, path, access, refresh string, stamp, expires int64, weight int) {
	t.Helper()
	raw := fmt.Sprintf(`{"account":{"uid":"u1"},"auth":{"realm":"cn","accessToken":%q,"refreshToken":%q,"expiresAt":%d},"refresh_succeeded_at":%d,"weight":%d}`,
		access, refresh, expires, stamp, weight)
	if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
}

func watchedGenerationPool(t *testing.T, dir string) *Pool {
	t.Helper()
	p, stop, err := NewWatched(filepath.Join(dir, "state.json"), dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	stop()
	t.Cleanup(p.Close)
	return p
}

func reloadGeneration(t *testing.T, p *Pool, dir string, restart bool) *Pool {
	t.Helper()
	if restart {
		p.Close()
		return watchedGenerationPool(t, dir)
	}
	if _, ok := p.reloadAuthDir(dir); !ok {
		t.Fatal("could not read test directory")
	}
	return p
}

func TestWatchExternalRefreshBreaksPartialFailureStreak(t *testing.T) {
	now := time.Now().Unix()
	for _, restart := range []bool{false, true} {
		for _, initial := range []int64{0, now - 60} {
			t.Run(fmt.Sprintf("restart=%v/initial=%d", restart, initial), func(t *testing.T) {
				dir := t.TempDir()
				path := filepath.Join(dir, "workbuddy-u1.json")
				writeWatchGeneration(t, path, "old", "previous", initial, now+3600, 1)
				p := watchedGenerationPool(t, dir)
				previous := p.AuthByUID("u1")
				for i := 1; i < SessionDeadThreshold(); i++ {
					p.NoteAuthFailureFor(previous, sessionDeadReason)
				}
				p.SetManualDisabled("u1", true, "maintenance")
				p.CooldownSoftForModel("u1", time.Hour, time.Now().Add(time.Hour), "m", "6004 model rate limit")
				p.PauseRefreshRateLimited("u1", time.Hour)
				writeWatchGeneration(t, path, "current", "renewed", now, now+7200, 1)
				p = reloadGeneration(t, p, dir, restart)
				p.NoteAuthFailureFor(previous, sessionDeadReason)
				current := p.AuthByUID("u1")
				if current == nil || current.AccessTokenValue() != "current" ||
					p.NoteAuthFailureFor(current, sessionDeadReason) {
					t.Fatal("first rejection after successful renewal inherited an old streak")
				}
				if e := p.byUID["u1"]; e.disabled || e.sessionDeadFails != 1 || !e.manualDisabled ||
					!e.refreshRiskActive(time.Now()) || !e.modelCooled(time.Now(), "m") {
					t.Fatal("incorrect streak or lost an independent protection")
				}
				p = reloadGeneration(t, p, dir, true)
				if count, ok := p.sessionDeadFailsOf("u1"); !ok || count != 1 {
					t.Fatal("the same renewal was counted a second time after restart")
				}
			})
		}
	}
}

func TestWatchRejectsRefreshRollback(t *testing.T) {
	now := time.Now().Unix()
	for _, restart := range []bool{false, true} {
		t.Run(fmt.Sprintf("restart=%v", restart), func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "workbuddy-u1.json")
			writeWatchGeneration(t, path, "current", "renewed", now-20, now+7200, 1)
			p := watchedGenerationPool(t, dir)
			p.NoteSessionDead("u1")
			p.SetManualDisabled("u1", true, "maintenance")
			p.PauseRefreshRateLimited("u1", time.Hour)
			writeWatchGeneration(t, path, "stale", "spent", now-80, now+3600, 2)
			writeAuthFile(t, dir, "u2", "other")
			if _, ok := p.ReviveSession("u1"); ok {
				t.Error("accepted an older file during session confirmation")
			}
			p = reloadGeneration(t, p, dir, restart)
			if p.AuthByUID("u1") != nil || p.AuthByUID("u2") == nil {
				t.Fatal("rolled-back credentials became active or blocked other accounts")
			}
			p = reloadGeneration(t, p, dir, true)
			if p.AuthByUID("u1") != nil {
				t.Fatal("restart admitted the same old refresh token")
			}
			writeWatchGeneration(t, path, "current", "renewed", now-20, now+7200, 3)
			p = reloadGeneration(t, p, dir, false)
			if e := p.byUID["u1"]; e == nil || e.sessionDeadFails != 1 || !e.manualDisabled ||
				!e.refreshRiskActive(time.Now()) || e.a.AccessTokenValue() != "current" || e.a.Weight != 3 {
				t.Fatal("repaired file did not preserve account state")
			}
		})
	}
}

func TestWatchCredentialEditsDoNotProveARefresh(t *testing.T) {
	now := time.Now().Unix()
	for _, stamp := range []int64{0, now - 60, now + 3600} {
		p := New("")
		t.Cleanup(p.Close)
		a := &auth.Auth{UID: "u1", AccessToken: "old", RefreshSucceededAt: now - 60, ExpiresAt: now + 3600}
		p.Add(a)
		p.NoteSessionDead("u1")
		p.SyncToDir([]*auth.Auth{{UID: "u1", AccessToken: "unconfirmed", RefreshSucceededAt: stamp, ExpiresAt: now + 7200}})
		if count, ok := p.sessionDeadFailsOf("u1"); !ok || count != 1 {
			t.Fatalf("unconfirmed change reset the streak at timestamp %d", stamp)
		}
	}
}

func TestWatchLateRefusalBeforePoll(t *testing.T) {
	now := time.Now().Unix()
	for _, cause := range []string{sessionDeadReason, "401 token revoked", "account restricted by upstream (policy restriction)"} {
		t.Run(cause, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "workbuddy-u1.json")
			writeWatchGeneration(t, path, "old", "previous", now-60, now+3600, 1)
			p := watchedGenerationPool(t, dir)
			old := p.AuthByUID("u1")
			guard := old.AccessUnchanged()
			for i := 1; i < SessionDeadThreshold(); i++ {
				p.NoteAuthFailureFor(old, sessionDeadReason, guard)
			}
			writeWatchGeneration(t, path, "current", "renewed", now, now+7200, 1)
			if cause == sessionDeadReason {
				p.NoteAuthFailureFor(old, cause, guard)
			} else {
				p.DisableFor(old, cause, guard)
			}
			p = reloadGeneration(t, p, dir, false)
			st, ok := p.Status("u1")
			if !ok || st.Disabled == isReauthReason(cause) {
				t.Fatal("late rejection applied to a new session or dropped an account restriction")
			}
			if !st.Disabled && st.AuthFailures != 0 {
				t.Fatal("late rejection survived the new session")
			}
		})
	}
}

func TestWatchExternalRefreshKeepsTerminalDecisions(t *testing.T) {
	now := time.Now().Unix()
	for _, cause := range []string{sessionDeadReason, "401 token revoked", "account restricted by upstream (policy restriction)"} {
		t.Run(cause, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "workbuddy-u1.json")
			writeWatchGeneration(t, path, "old", "previous", 0, now+3600, 1)
			p := watchedGenerationPool(t, dir)
			p.DisableFor(p.AuthByUID("u1"), cause)
			writeWatchGeneration(t, path, "current", "renewed", now, now+7200, 1)
			p = reloadGeneration(t, p, dir, true)
			if st, ok := p.Status("u1"); !ok || !st.Disabled || st.DisabledReason != cause {
				t.Fatal("credential change erased an established disablement")
			}
		})
	}
}

func TestWatchExternalRefreshUnaffectedAccountScope(t *testing.T) {
	now := time.Now().Unix()
	for _, realm := range []bool{false, true} {
		p := New("")
		t.Cleanup(p.Close)
		a := &auth.Auth{UID: "same", AccessToken: "before", RefreshSucceededAt: now - 60, ExpiresAt: now + 3600}
		p.Add(a)
		p.NoteSessionDead("same")
		p.NoteSessionDead("same")
		p.SetManualDisabled("same", true, "maintenance")
		p.PauseRefreshRateLimited("same", time.Hour)
		b := &auth.Auth{UID: "same", AccessToken: "after", RefreshSucceededAt: now - 120, ExpiresAt: now + 1800}
		if realm {
			b.Domain = "www.workbuddy.ai"
		} else {
			b.EnterpriseID = "different"
		}
		p.SyncToDir([]*auth.Auth{b})
		e := p.byUID["same"]
		if e == nil || e.a != b || e.sessionDeadFails != 0 || !e.manualDisabled || !p.RiskPaused("same") {
			t.Fatal("another billing owner inherited a rejection or lost an independent pause")
		}
	}
}

func TestWatchAdoptedSessionHandlesFirstRejectionOnce(t *testing.T) {
	now := time.Now().Unix()
	p := New("")
	t.Cleanup(p.Close)
	a := &auth.Auth{UID: "u1", AccessToken: "old", RefreshToken: "before", RefreshSucceededAt: now - 60, ExpiresAt: now + 3600}
	p.Add(a)
	guard := a.AccessUnchanged()
	p.NoteSessionDead("u1")
	p.NoteSessionDead("u1")
	b := &auth.Auth{UID: "u1", AccessToken: "new", RefreshToken: "after", RefreshSucceededAt: now, ExpiresAt: now + 7200}
	if !a.AdoptNewerTokens(b) {
		t.Fatal("could not adopt fixture")
	}
	if p.NoteAuthFailureFor(a, sessionDeadReason, a.AccessUnchanged()) {
		t.Fatal("first rejection after adoption counted against old session")
	}
	p.NoteAuthFailureFor(a, sessionDeadReason, guard)
	p.SyncToDir([]*auth.Auth{b})
	if count, ok := p.sessionDeadFailsOf("u1"); !ok || count != 1 {
		t.Fatal("stale response counted or fresh rejection erased by next scan")
	}
}

func TestWatchConfirmedSessionRejectsOutstandingReply(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "workbuddy-u1.json")
	now := time.Now().Unix()
	writeWatchGeneration(t, path, "same", "same-rt", now-2, now+3600, 1)
	p := watchedGenerationPool(t, dir)
	old := p.AuthByUID("u1")
	done := p.Lease(old)
	if done == nil {
		t.Fatal("fixture lease missing")
	}
	defer done()
	if changed, ok := p.ReviveSession("u1"); !ok || changed {
		t.Fatal("healthy session confirmation should be idempotent")
	}
	p.DisableFor(old, "401 token revoked", old.AccessUnchanged())
	if st, ok := p.Status("u1"); !ok || st.Disabled {
		t.Fatal("response from before explicit verification disabled the verified login")
	}
	p.Disable("u1", "401 token revoked")
	writeWatchGeneration(t, path, "expired", "expired-rt", now-1, now, 1)
	if _, ok := p.ReviveSession("u1"); ok {
		t.Fatal("session verification accepted an expired replacement")
	}
}

func TestWatchUnconfirmedFileCannotSuppressRefusal(t *testing.T) {
	now := time.Now().Unix()
	for _, tc := range []struct {
		name, access, refresh string
		stamp, expiry         int64
	}{
		{"settings", "old", "old-rt", now - 60, now + 3600},
		{"unknown", "changed", "other-rt", 0, now + 3600},
		{"future", "changed", "other-rt", now + 3600, now + 7200},
		{"expired", "changed", "other-rt", now - 2, now - 1},
		{"invalid", "changed", "other-rt", now, now - 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "workbuddy-u1.json")
			writeWatchGeneration(t, path, "old", "old-rt", now-60, now+3600, 1)
			p := watchedGenerationPool(t, dir)
			old := p.AuthByUID("u1")
			writeWatchGeneration(t, path, tc.access, tc.refresh, tc.stamp, tc.expiry, 2)
			p.NoteAuthFailureFor(old, sessionDeadReason, old.AccessUnchanged())
			p = reloadGeneration(t, p, dir, false)
			if count, ok := p.sessionDeadFailsOf("u1"); !ok || count != 1 {
				t.Fatal("unconfirmed file suppressed an authentication rejection")
			}
		})
	}
}

func TestWatchLegacyStateDoesNotAssumeOrder(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "workbuddy-u1.json")
	now := time.Now().Unix()
	writeWatchGeneration(t, path, "first", "first-rt", now-60, now+3600, 1)
	if err := os.WriteFile(filepath.Join(dir, "state.json"), []byte(`{"accounts":{"u1":{"session_dead_fails":2}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	p := watchedGenerationPool(t, dir)
	if count, ok := p.sessionDeadFailsOf("u1"); !ok || count != 2 {
		t.Fatal("first observation erased the streak from a legacy snapshot")
	}
	writeWatchGeneration(t, path, "second", "second-rt", now, now+7200, 1)
	p = reloadGeneration(t, p, dir, true)
	if count, ok := p.sessionDeadFailsOf("u1"); !ok || count != 0 {
		t.Fatal("legacy snapshot did not retain the first known generation")
	}
}

func TestWatchStatusReportsOnlyLoadedSession(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "workbuddy-u1.json")
	now := time.Now().Unix()
	writeWatchGeneration(t, path, "fixture-at-first", "fixture-rt-first", 0, now+3600, 1)
	p := watchedGenerationPool(t, dir)
	p.NoteSessionDead("u1")
	writeWatchGeneration(t, path, "fixture-at-next", "fixture-rt-next", now, now+7200, 1)
	before := p.List()
	p = reloadGeneration(t, p, dir, false)
	after := p.List()
	// 新登录可以没有续期记录，旧的持久化回滚水位不能被当作它的时间。
	writeWatchGeneration(t, path, "fixture-at-login", "fixture-rt-login", 0, now+7200, 1)
	if _, ok := p.ReviveSession("u1"); !ok {
		t.Fatal("could not confirm login")
	}
	check := func(accounts []Status, want int64, failures int) {
		t.Helper()
		if len(accounts) != 1 || accounts[0].AuthFailures != failures {
			t.Fatal("wrong failure count for loaded session")
		}
		data, err := json.Marshal(accounts[0])
		if err != nil {
			t.Fatal(err)
		}
		var row struct {
			Stamp *int64 `json:"refresh_succeeded_at"`
		}
		if json.Unmarshal(data, &row) != nil || row.Stamp == nil || *row.Stamp != want {
			t.Errorf("expected explicit refresh timestamp %d", want)
		}
		for _, secret := range []string{"fixture-at-", "fixture-rt-", filepath.Base(path)} {
			if bytes.Contains(data, []byte(secret)) {
				t.Fatal("status exposed private session data")
			}
		}
	}
	check(before, 0, 1)
	check(after, now, 0)
	check(p.List(), 0, 0)
}

func TestWatchStatusDuringInPlaceRefresh(t *testing.T) {
	now := time.Now().Unix()
	p := New("")
	t.Cleanup(p.Close)
	a := &auth.Auth{UID: "u1", AccessToken: "old", RefreshToken: "first", RefreshSucceededAt: now - 60, ExpiresAt: now + 3600}
	p.Add(a)
	p.NoteSessionDead("u1")
	next := &auth.Auth{UID: "u1", AccessToken: "new", RefreshToken: "second", RefreshSucceededAt: now, ExpiresAt: now + 7200}
	adopted := make(chan bool, 1)
	go func() { adopted <- a.AdoptNewerTokens(next) }()
	for i := 0; i < 100; i++ {
		st := p.List()[0]
		if !(st.RefreshSucceededAt == now-60 && st.AuthFailures == 1) &&
			!(st.RefreshSucceededAt == now && st.AuthFailures == 0) {
			t.Fatal("mixed failure count and timestamp across login generations")
		}
	}
	if !<-adopted {
		t.Fatal("could not adopt fixture")
	}
	// 原地采用与池回调之间，状态查询不能把旧连续失败挂在新会话上。
	if st, ok := p.Status("u1"); !ok || st.RefreshSucceededAt != now || st.AuthFailures != 0 {
		t.Fatal("status associated the new login with an old rejection")
	}
	p.NoteAuthFailureFor(a, sessionDeadReason, a.AccessUnchanged())
	if st, ok := p.Status("u1"); !ok || st.RefreshSucceededAt != now || st.AuthFailures != 1 {
		t.Fatal("status lost a new rejection")
	}
}
