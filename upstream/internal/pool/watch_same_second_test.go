package pool

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
)

func TestWatchSameSecondLateRefusal(t *testing.T) {
	now := time.Now().Unix()
	for _, cause := range []string{sessionDeadReason, "401 auth rejected", "401 token expired", "401 token revoked", "account restricted by upstream (policy restriction)"} {
		t.Run(cause, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "workbuddy-u1.json")
			writeWatchGeneration(t, path, "first", "first-rt", now, now+3600, 1)
			p := watchedGenerationPool(t, dir)
			old := p.AuthByUID("u1")
			guard := old.AccessUnchanged()
			for i := 1; i < SessionDeadThreshold(); i++ {
				p.NoteAuthFailureFor(old, sessionDeadReason, guard)
			}
			p.SetManualDisabled("u1", true, "maintenance")
			p.CooldownSoftForModel("u1", time.Hour, time.Now().Add(time.Hour), "m", "6004 model rate limit")
			p.PauseRefreshRateLimited("u1", time.Hour)
			writeWatchGeneration(t, path, "second", "second-rt", now, now+7200, 1)
			if cause == sessionDeadReason || cause == "401 auth rejected" {
				if p.NoteAuthFailureFor(old, cause, guard) {
					t.Fatal("late session rejection was counted before the directory poll")
				}
			} else {
				p.DisableFor(old, cause, guard)
			}
			p = reloadGeneration(t, p, dir, false)
			for _, restart := range []bool{false, true} {
				if restart {
					p = reloadGeneration(t, p, dir, true)
				}
				e := p.byUID["u1"]
				if e == nil || e.a.AccessTokenValue() != "second" || !e.manualDisabled || !e.refreshRiskActive(time.Now()) {
					t.Fatal("lost a protection or failed to load the new login")
				}
				if isReauthReason(cause) {
					if e.disabled || e.sessionDeadFails != 0 || !e.modelCooled(time.Now(), "m") {
						t.Fatalf("old session affected the new one: disabled=%v failures=%d", e.disabled, e.sessionDeadFails)
					}
				} else if !e.disabled || e.reason != cause {
					t.Fatal("lost an account restriction")
				}
			}
		})
	}
}

func TestWatchSameSecondUnconfirmedEdits(t *testing.T) {
	now := time.Now().Unix()
	for _, tc := range []struct {
		name, access, refresh string
		stamp, expiry         int64
	}{
		{"settings only", "first", "first-rt", now, now + 3600},
		{"expiry only", "first", "first-rt", now, now + 7200},
		{"only AT changed", "second", "first-rt", now, now + 7200},
		{"only RT changed", "first", "second-rt", now, now + 7200},
		{"no RT", "second", "", now, now + 7200},
		{"blank RT", "second", " ", now, now + 7200},
		{"invalid AT", "second token", "second-rt", now, now + 7200},
		{"no order", "second", "second-rt", now, now + 3600},
		{"shorter", "second", "second-rt", now, now + 1800},
		{"unknown", "second", "second-rt", now, 0},
		{"old", "second", "second-rt", now - 1, now + 7200},
		{"invalid stamp", "second", "second-rt", now + 3600, now + 7200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "workbuddy-u1.json")
			writeWatchGeneration(t, path, "first", "first-rt", now, now+3600, 1)
			p := watchedGenerationPool(t, dir)
			old := p.AuthByUID("u1")
			p.NoteSessionDead("u1")
			writeWatchGeneration(t, path, tc.access, tc.refresh, tc.stamp, tc.expiry, 2)
			p.NoteAuthFailureFor(old, sessionDeadReason, old.AccessUnchanged())
			if failures, _ := p.sessionDeadFailsOf("u1"); failures != 2 {
				t.Fatal("file edit suppressed a real rejection")
			}
			// An older refresh is deliberately quarantined on reload.
			if tc.stamp >= now {
				p = reloadGeneration(t, p, dir, false)
				if failures, _ := p.sessionDeadFailsOf("u1"); failures != 2 {
					t.Fatal("file edit reset the failure count")
				}
			}
		})
	}
}

func TestWatchSameSecondOwnerAndDisablement(t *testing.T) {
	now := time.Now().Unix()
	for _, tc := range []struct{ name, uid, enterprise, realm string }{
		{"uid", "other", "", "cn"}, {"enterprise", "u1", "other", "cn"}, {"edition", "u1", "", "global"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "workbuddy-u1.json")
			writeWatchGeneration(t, path, "first", "first-rt", now, now+3600, 1)
			p := watchedGenerationPool(t, dir)
			old := p.AuthByUID("u1")
			data := fmt.Sprintf(`{"uid":%q,"enterpriseId":%q,"realm":%q,"accessToken":"second","refreshToken":"second-rt","refresh_succeeded_at":%d,"expiresAt":%d}`, tc.uid, tc.enterprise, tc.realm, now, now+7200)
			if err := os.WriteFile(path, []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
			p.DisableFor(old, "401 token revoked", old.AccessUnchanged())
			if !p.byUID["u1"].disabled {
				t.Fatal("a different owner suppressed token revocation")
			}
		})
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "workbuddy-u1.json")
	writeWatchGeneration(t, path, "first", "first-rt", now, now+3600, 1)
	p := watchedGenerationPool(t, dir)
	p.DisableFor(p.AuthByUID("u1"), "401 token revoked")
	writeWatchGeneration(t, path, "second", "second-rt", now, now+7200, 1)
	p = reloadGeneration(t, p, dir, false)
	if !p.byUID["u1"].disabled {
		t.Fatal("already disabled account was revived")
	}
}

func TestWatchSameSecondInPlaceFirstFreshRejection(t *testing.T) {
	now := time.Now().Unix()
	p := New("")
	defer p.Close()
	old := &auth.Auth{UID: "u1", AccessToken: "first", RefreshToken: "first-rt", ExpiresAt: now + 3600, RefreshSucceededAt: now}
	next := &auth.Auth{UID: "u1", AccessToken: "second", RefreshToken: "second-rt", ExpiresAt: now + 7200, RefreshSucceededAt: now}
	p.Add(old)
	stale := old.AccessUnchanged()
	for i := 1; i < SessionDeadThreshold(); i++ {
		p.NoteSessionDead("u1")
	}
	if !old.AdoptNewerTokens(next) {
		t.Fatal("fixture not adopted")
	}
	if st, _ := p.Status("u1"); st.AuthFailures != 0 {
		t.Fatal("old failure count shown on fresh session")
	}
	if p.NoteAuthFailureFor(old, sessionDeadReason, old.AccessUnchanged()) {
		t.Fatal("first rejection disabled a fresh session")
	}
	p.NoteAuthFailureFor(old, sessionDeadReason, stale)
	p.SyncToDir([]*auth.Auth{next})
	if st, _ := p.Status("u1"); st.AuthFailures != 1 || st.Disabled {
		t.Fatal("fresh rejection lost or stale rejection accepted")
	}
}

func TestWatchSameSecondUncommittedChanges(t *testing.T) {
	now := time.Now().Unix()
	dir := t.TempDir()
	path := filepath.Join(dir, "workbuddy-u1.json")
	writeWatchGeneration(t, path, "first", "first-rt", now, now+3600, 1)
	p := watchedGenerationPool(t, dir)
	a := p.AuthByUID("u1")
	p.NoteSessionDead("u1")
	a.Lock()
	a.AccessToken, a.RefreshToken, a.ExpiresAt = "second", "second-rt", now+7200
	a.Unlock()
	if st, _ := p.Status("u1"); st.AuthFailures != 1 {
		t.Fatal("uncommitted credentials implicitly reset the failure streak")
	}
	// A plain edit in memory must not be treated as a verified on-disk rotation.
	p.SyncToDir([]*auth.Auth{{UID: "u1", AccessToken: "third", RefreshToken: "third-rt", ExpiresAt: now + 9000, RefreshSucceededAt: now}})
	if st, _ := p.Status("u1"); st.AuthFailures != 1 {
		t.Fatal("manual replacement implicitly reset the failure streak")
	}
	p.ClearSessionDead("u1")
	if e := p.byUID["u1"]; e.failedSession != nil || e.sessionDeadFails != 0 {
		t.Fatal("clearing the failure streak did not release the observation")
	}
}

func TestWatchSameSecondUnprovenOrderAfterRestart(t *testing.T) {
	now := time.Now().Unix()
	dir := t.TempDir()
	path := filepath.Join(dir, "workbuddy-u1.json")
	writeWatchGeneration(t, path, "fixture-private-first-at", "fixture-private-first-rt", now, now+3600, 1)
	p := watchedGenerationPool(t, dir)
	p.NoteSessionDead("u1")
	p.Close()
	raw, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, credential := range []string{"fixture-private-first-at", "fixture-private-first-rt"} {
		digest := sha256.Sum256([]byte(credential))
		if bytes.Contains(raw, []byte(credential)) || bytes.Contains(raw, []byte(fmt.Sprintf("%x", digest))) {
			t.Fatal("session proof persisted in account state")
		}
	}
	writeWatchGeneration(t, path, "second", "second-rt", now, now+7200, 1)
	p = watchedGenerationPool(t, dir)
	// Persisted state intentionally contains no token digests. Equal timestamps
	// alone must not be used to infer the order of two sessions after restart.
	if e := p.byUID["u1"]; e.failedSession != nil || e.sessionDeadFails != 1 {
		t.Fatal("guessed the session order after a restart")
	}
}
