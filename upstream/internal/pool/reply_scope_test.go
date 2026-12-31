package pool

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
)

func TestReplyScopeAppliesOnlyToSameBillingOwner(t *testing.T) {
	first := &auth.Auth{UID: "u", EnterpriseID: "one", AccessToken: "earlier"}
	s := ScopeOf(first)
	for _, a := range []*auth.Auth{
		nil,
		{UID: "u", EnterpriseID: "one", Domain: "www.workbuddy.ai"},
		{UID: "u", EnterpriseID: "two"},
		{UID: "other", EnterpriseID: "one"},
	} {
		if s.Matches(a) {
			t.Fatal("wrong owner matched")
		}
		if a == nil {
			continue
		}
		p := New("")
		p.Add(first)
		p.SyncToDir(nil)
		p.Add(a)
		p.SetCredits(a.UID, 100)
		p.NoteError(a.UID, s)
		p.NoteFailures(a.UID, s)
		p.NoteMediaCost(a.UID, "image", 10, 0, s)
		p.NoteModelCost(a.UID, "chat", 10, 2300, s)
		p.Disable(a.UID, "restricted", s)
		if e := p.byUID[a.UID]; e.errTotal != 0 || e.consecutiveFails != 0 || e.disabled || e.credits != 100 || len(e.modelCost) != 0 {
			t.Fatal("old owner received another account's result")
		}
		p.Close()
	}
	p := New("")
	defer p.Close()
	newer := &auth.Auth{UID: first.UID, EnterpriseID: first.EnterpriseID, AccessToken: "renewed"}
	p.Add(newer)
	if !s.Matches(newer) || ScopeOf(nil).Matches(newer) {
		t.Fatal("invalid same-owner match")
	}
	p.SetCredits(newer.UID, 100)
	p.NoteError(newer.UID, s)
	p.NoteFailures(newer.UID, s)
	p.NoteMediaCost(newer.UID, "image", 10, 0, s)
	p.NoteModelCost(newer.UID, "chat", 10, 2300, s)
	p.Disable(newer.UID, "restricted", s)
	if e := p.byUID[newer.UID]; e.errTotal != 1 || e.consecutiveFails != 1 || !e.disabled || e.credits != 80 || len(e.modelCost) != 2 {
		t.Fatal("same owner lost results on credential change")
	}
}

func TestBillingEvidenceFollowsOwnerAcrossReloadAndRestart(t *testing.T) {
	for _, kind := range []string{"same", "realm", "enterprise"} {
		for _, mode := range []string{"reload", "restart"} {
			t.Run(kind+"/"+mode, func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "state.json")
				p := New(path)
				t.Cleanup(p.Close)
				a := &auth.Auth{UID: "u", EnterpriseID: "private-company", AccessToken: "old"}
				p.Add(a)
				p.SetCreditsDetailed(a.UID, 100, 50)
				p.NoteModelCost(a.UID, "m", 0, 3000)
				p.SetManualDisabled(a.UID, true, "maintenance")
				p.CooldownSoftForModel(a.UID, time.Hour, time.Now().Add(time.Hour), "m", "6004 model rate limit")
				p.PauseRefreshRateLimited(a.UID, time.Hour)
				p.Disable(a.UID, "401 token revoked")
				p.Flush()
				raw, err := os.ReadFile(path)
				if err != nil || bytes.Contains(raw, []byte(a.EnterpriseID)) {
					t.Fatal("enterprise metadata persisted")
				}
				if mode == "restart" {
					p.Close()
					p = New(path)
					t.Cleanup(p.Close)
				}
				b := &auth.Auth{UID: a.UID, EnterpriseID: a.EnterpriseID, AccessToken: "new"}
				switch kind {
				case "realm":
					b.Domain = "www.workbuddy.ai"
				case "enterprise":
					b.EnterpriseID = "second"
				}
				p.SyncToDir([]*auth.Auth{b})
				e := p.byUID[b.UID]
				if !e.manualDisabled || !e.disabled || !e.refreshRiskActive(time.Now()) || !e.modelCooled(time.Now(), "m") {
					t.Fatal("reloaded credentials removed existing stops")
				}
				if kind == "same" {
					if e.credits != 100 || e.creditsExpiring != 50 || len(e.modelCost) != 1 {
						t.Fatal("same owner lost billing evidence")
					}
				} else if e.credits != 0 || e.creditsExpiring != 0 || len(e.modelCost) != 0 {
					t.Fatal("old balance or free-model evidence crossed a billing owner")
				}
			})
		}
	}
}

func TestOriginalAccessGuardAndStatusCount(t *testing.T) {
	p := New("")
	defer p.Close()
	a := &auth.Auth{UID: "u", AccessToken: "previous"}
	p.Add(a)
	assertCount := func(want int) {
		t.Helper()
		st, ok := p.Status(a.UID)
		if !ok || st.AuthFailures != want {
			t.Fatalf("auth failures %d, want %d", st.AuthFailures, want)
		}
		raw, err := json.Marshal(p.List())
		if err != nil || bytes.Contains(raw, []byte(`"auth_failures"`)) != (want > 0) {
			t.Fatal("invalid session failure count serialization")
		}
	}
	assertCount(0)
	old := a.AccessUnchanged()
	a.Lock()
	a.AccessToken = "current"
	a.Unlock()
	current := a.AccessUnchanged()
	p.NoteAuthFailureFor(a, sessionDeadReason, current)
	p.ClearSessionDeadFor(a, old)
	p.NoteSuccessFor(a, old)
	p.NoteAuthFailureFor(a, sessionDeadReason, old)
	p.DisableFor(a, sessionDeadReason, old)
	assertCount(1)
	if e := p.byUID[a.UID]; e.disabled || e.successCount != 0 {
		t.Fatal("old token results modified new session")
	}
	p.NoteSuccessFor(a, current)
	assertCount(0)
	p.DisableFor(a, sessionDeadReason, current)
	if !p.byUID[a.UID].disabled {
		t.Fatal("current token result ignored")
	}
}
