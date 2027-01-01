package pool

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
)

func checkinFixture633() *auth.Auth {
	return &auth.Auth{UID: "one", EnterpriseID: "private-team", AccessToken: "private-at", RefreshToken: "private-rt", ExpiresAt: 9999999999}
}

func TestCheckinConfirmationSession633(t *testing.T) {
	p := New("")
	defer p.Close()
	a := checkinFixture633()
	p.Add(a)
	p.SetCredits(a.UID, 31)
	p.Cooldown(a.UID, CoolHard, time.Hour, "balance hold")
	p.NoteSessionDead(a.UID)
	if !p.NoteCheckinFor(a, a.AccessUnchanged(), ScopeOf(a)) {
		t.Fatal("confirmation rejected")
	}
	st, _ := p.Status(a.UID)
	if st.CheckinAt <= 0 || st.CheckinScope != ScopeOf(a).billingID() || st.Credits != 31 || !st.Cooling || st.AuthFailures != 1 {
		t.Fatal("confirmation changed balance, hold, or session policy")
	}
	a.Lock()
	a.RefreshToken = "new-rt"
	a.Unlock()
	if st, _ = p.Status(a.UID); st.CheckinAt != 0 || st.CheckinScope != "" {
		t.Fatal("in-place rotation inherited another session's confirmation")
	}
}

func TestCheckinConfirmationRestart633(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	p := New(path)
	a := checkinFixture633()
	p.Add(a)
	if !p.NoteCheckinFor(a, a.AccessUnchanged(), ScopeOf(a)) {
		p.Close()
		t.Fatal("confirmation rejected")
	}
	st, _ := p.Status(a.UID)
	p.Close()
	raw, err := os.ReadFile(path)
	if err != nil || strings.Contains(string(raw), "private-") {
		t.Fatal("missing snapshot or exposed credential or enterprise")
	}
	for _, tc := range []struct {
		name   string
		change func(*auth.Auth)
		keep   bool
	}{
		{"same session", func(a *auth.Auth) { a.Nickname = "edited" }, true},
		{"realm", func(a *auth.Auth) { a.Domain = "www.workbuddy.ai" }, false},
		{"enterprise", func(a *auth.Auth) { a.EnterpriseID = "other" }, false},
		{"access", func(a *auth.Auth) { a.AccessToken = "new-at" }, false},
		{"refresh", func(a *auth.Auth) { a.RefreshToken = "new-rt" }, false},
		{"expiry", func(a *auth.Auth) { a.ExpiresAt++ }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			copyPath := filepath.Join(t.TempDir(), "state.json")
			if err := os.WriteFile(copyPath, raw, 0600); err != nil {
				t.Fatal(err)
			}
			restarted := New(copyPath)
			defer restarted.Close()
			next := checkinFixture633()
			tc.change(next)
			restarted.Add(next)
			row, ok := restarted.Status(next.UID)
			if !ok || (row.CheckinAt > 0) != tc.keep || (row.CheckinScope != "") != tc.keep ||
				(tc.keep && (row.CheckinAt != st.CheckinAt || row.CheckinScope != st.CheckinScope)) {
				t.Fatal("wrong confirmation after restart")
			}
		})
	}
	var sf stateFile
	if err := json.Unmarshal(raw, &sf); err != nil {
		t.Fatal(err)
	}
	row := sf.Accounts[a.UID]
	row.CheckinAt--
	sf.Accounts[a.UID] = row
	modified := New("")
	defer modified.Close()
	modified.applyAccountsLocked(sf.Accounts)
	modified.Add(checkinFixture633())
	if row, _ := modified.Status(a.UID); row.CheckinAt != 0 || row.CheckinScope != "" {
		t.Fatal("accepted modified timestamp")
	}
}

func TestCheckinConfirmationGuard633(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*Pool, *auth.Auth)
	}{
		{"replacement", func(p *Pool, a *auth.Auth) { p.Add(checkinFixture633()) }},
		{"expired", func(p *Pool, a *auth.Auth) { a.ExpiresAt = 1 }},
		{"disabled", func(p *Pool, a *auth.Auth) { p.Disable(a.UID, "disabled") }},
		{"pending refresh", func(p *Pool, a *auth.Auth) { p.NoteAccessExpiry(a, a.AccessUnchanged(), 0) }},
		{"paused", func(p *Pool, a *auth.Auth) { p.PauseRefreshRateLimitedFor(a, time.Hour) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := New("")
			defer p.Close()
			a := checkinFixture633()
			p.Add(a)
			scope := ScopeOf(a)
			tc.change(p, a)
			if p.NoteCheckinFor(a, a.AccessUnchanged(), scope) {
				t.Fatal("accepted late or invalid confirmation")
			}
			if st, _ := p.Status(a.UID); st.CheckinAt != 0 || st.CheckinScope != "" {
				t.Fatal("invalid confirmation reached status")
			}
		})
	}
}
