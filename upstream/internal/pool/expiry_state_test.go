package pool

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
)

func TestCreditFloorKnownZeroAndUnknownAcrossReload(t *testing.T) {
	for _, source := range []string{"panel", "checkin", "debit"} {
		t.Run(source, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "state.json")
			a, b := testExpiryAccount("zero"), testExpiryAccount("rich")
			a.FilePath = filepath.Join(dir, "workbuddy-zero.json")
			p := New(path)
			t.Cleanup(p.Close)
			p.SetCreditFloor(100)
			p.SetExpiryPolicy(168*time.Hour, true)
			p.Add(a)
			p.Add(b)
			p.SetCredits(b.UID, 200)
			p.NoteMediaCost(a.UID, "image", 20, 0)
			if !p.creditFloorOKLocked(p.byUID[a.UID]) {
				t.Fatal("debits cannot establish a zero balance without a prior total")
			}
			switch source {
			case "panel":
				if !p.applyPanelBalance(a, panelFixture(p, a, 0)) {
					t.Fatal("explicit zero rejected")
				}
			case "checkin":
				testExpiryBalance(t, p, a, time.Time{}, 0, 0, 0)
			case "debit":
				testExpiryBalance(t, p, a, time.Now().Add(time.Hour), 101, 20, 20)
				p.NoteModelCost(a.UID, "m", 101, 2)
			}
			if p.PickByUIDForModel(a.UID, "m") != nil || p.WeightedPickAmong([]string{a.UID, b.UID}, "m") != b.UID || p.Pick("m") != b {
				t.Fatal("known zero passed a positive floor")
			}
			edit := a.RefreshSnapshot()
			edit.FilePath, edit.Weight = a.FilePath, 2
			p.Add(edit)
			if p.creditFloorOKLocked(p.byUID[a.UID]) {
				t.Fatal("editing a weight lost confirmation")
			}
			p.SetCredits(b.UID, 80)
			if p.Pick("m") == nil {
				t.Fatal("disabled all-low fallback")
			}
			p.Close()
			r := New(path)
			defer r.Close()
			r.SetCreditFloor(100)
			r.Add(edit)
			if r.creditFloorOKLocked(r.byUID[a.UID]) {
				t.Fatal("restart lost confirmation")
			}
			other := edit.RefreshSnapshot()
			other.FilePath, other.RefreshToken = edit.FilePath, "different"
			r.Add(other)
			if !r.creditFloorOKLocked(r.byUID[a.UID]) {
				t.Fatal("inherited another session's zero")
			}
			if !r.applyPanelBalance(other, panelFixture(r, other, 150*panelBalanceScale)) || r.byUID[a.UID].zeroBalance != nil || r.PickByUIDForModel(a.UID, "m") != other {
				t.Fatal("fresh balance could not replace zero")
			}
		})
	}
}

func TestPanelBalanceNewFileAndWeightOnlyReload(t *testing.T) {
	dir := t.TempDir()
	p, stop, err := newWatched("", dir, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	stop()
	defer p.Close()
	p.SetExpiryPolicy(24*time.Hour, true)
	accountPath := filepath.Join(dir, "workbuddy-u1.json")
	rewriteWatchWeight(t, accountPath, 1)
	a := &auth.Auth{UID: "u1", AccessToken: "private-fixture-token"}
	now := time.Now()
	total := int64(150 * panelBalanceScale)
	b := panelBalance{StartedAtNS: now.UnixNano(), Credits: &total, Expiries: [][]int64{
		{now.Add(20 * time.Hour).Unix(), 40 * panelBalanceScale},
		{now.Add(30 * time.Hour).Unix(), 50 * panelBalanceScale},
	}}
	signPanelFixture(a, &b)
	raw, _ := json.Marshal(b)
	if err := os.WriteFile(filepath.Join(dir, panelBalanceName(a.UID)), raw, 0600); err != nil {
		t.Fatal(err)
	}
	// 新账号和对应查询在同一轮读取，仍采用服务配置的 24h 窗口。
	var w authWatch
	w.poll(p, dir)
	e := p.byUID[a.UID]
	if e == nil || e.credits != 150 || e.creditsExpiring != 40 {
		t.Fatal("missed the first query or used the default window")
	}
	original := e.a
	p.NoteMediaCost(a.UID, "image", 0.5, 0)
	rewriteWatchWeight(t, accountPath, 2)
	w.poll(p, dir)
	e = p.byUID[a.UID]
	if _, n := p.expiryRank(e, now.Add(13*time.Hour)); e.a == original || e.a.Weight != 2 || n != 39 || e.credits != 149 {
		t.Fatal("metadata-only reload lost the account's batch, debit, or window")
	}
	if err := os.WriteFile(accountPath, []byte(`{"uid":"u1","accessToken":"other","realm":"cn","weight":2}`), 0600); err != nil {
		t.Fatal(err)
	}
	w.poll(p, dir)
	if e.creditExpiry != nil || e.creditsExpiring != 0 || p.applyPanelBalance(e.a, b) {
		t.Fatal("reload carried evidence across a replacement login")
	}
}

func TestExpiryStateRequiresSignedCurrentSnapshot(t *testing.T) {
	p := New("")
	defer p.Close()
	a := testExpiryAccount("fixture")
	a.FilePath = filepath.Join(t.TempDir(), "workbuddy-fixture.json")
	p.Add(a)
	now := time.Now()
	testExpiryBalance(t, p, a, now.Add(72*time.Hour), 100, 75, 50)
	e := p.byUID[a.UID]
	if _, n := p.expiryRank(e, now.Add(13*time.Hour)); n != 50 {
		t.Fatal("check-in expired between daily runs")
	}
	p.NoteModelCost(a.UID, "m", 0.3, 5)
	s := p.stateOverviewLocked().Accounts[a.UID]
	if s.CreditExpiry == nil || s.CreditsExpiring != 0 {
		t.Fatal("did not isolate new evidence from legacy aggregate")
	}
	for _, tc := range []struct {
		name   string
		change func(*stateAccount, *auth.Auth)
	}{
		{"missing scope", func(s *stateAccount, a *auth.Auth) { s.BillingID = "" }},
		{"renamed file", func(s *stateAccount, a *auth.Auth) { a.FilePath += ".other" }},
		{"other enterprise", func(s *stateAccount, a *auth.Auth) { a.EnterpriseID = "other" }},
		{"rotated access", func(s *stateAccount, a *auth.Auth) { a.AccessToken += "next" }},
		{"rotated refresh", func(s *stateAccount, a *auth.Auth) { a.RefreshToken += "next" }},
		{"other expiry", func(s *stateAccount, a *auth.Auth) { a.ExpiresAt = now.Add(time.Hour).Unix() }},
		{"mixed balance", func(s *stateAccount, a *auth.Auth) { s.Credits++ }},
		{"mixed timestamp", func(s *stateAccount, a *auth.Auth) { s.CreditExpiry.StartedAtNS-- }},
		{"edited spend", func(s *stateAccount, a *auth.Auth) { s.CreditExpiry.Spent = 0 }},
		{"edited day", func(s *stateAccount, a *auth.Auth) { s.CreditExpiry.FirstAt-- }},
		{"missing proof", func(s *stateAccount, a *auth.Auth) { s.CreditExpiry.Proof = "" }},
		{"old query", func(s *stateAccount, a *auth.Auth) {
			s.CreditExpiry.StartedAtNS = now.Add(-expiryPriorityTTL).UnixNano()
			s.CreditExpiry.Proof = s.CreditExpiry.proof(a, s.Credits)
		}},
		{"future query", func(s *stateAccount, a *auth.Auth) {
			s.CreditExpiry.StartedAtNS = now.Add(time.Hour).UnixNano()
			s.CreditExpiry.Proof = s.CreditExpiry.proof(a, s.Credits)
		}},
		{"ended batch", func(s *stateAccount, a *auth.Auth) {
			s.CreditExpiry.FirstAt = now.Unix()
			s.CreditExpiry.Proof = s.CreditExpiry.proof(a, s.Credits)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			restored := New("")
			defer restored.Close()
			other := a.RefreshSnapshot()
			other.FilePath = a.FilePath
			changed := s
			x := *s.CreditExpiry
			changed.CreditExpiry = &x
			tc.change(&changed, other)
			restored.applyAccountsLocked(map[string]stateAccount{a.UID: changed})
			restored.Add(other)
			e := restored.byUID[a.UID]
			if e == nil || e.creditExpiry != nil || e.creditsExpiring != 0 {
				t.Fatal("restored stale or unverifiable evidence")
			}
		})
	}
}
