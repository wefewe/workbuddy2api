package pool

import (
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
)

func beginTestBalance(t *testing.T, p *Pool, a *auth.Auth) BalanceQuery {
	t.Helper()
	q, ok := p.BeginBalanceFor(a)
	if !ok {
		t.Fatal("could not start balance observation")
	}
	return q
}

func TestBalanceResponseCannotClearRenewedCreditHold(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	p, _, _ := singleFixture(t, path)
	a := p.Pick("x")
	p.SetCreditsDetailed(a.UID, 20, 7)
	p.Cooldown(a.UID, CoolHard, 2*time.Hour, "余额不足")
	q := beginTestBalance(t, p, a)
	current := a.AccessUnchanged()
	// The second receipt does not extend the deadline but does supersede q.
	p.Cooldown(a.UID, CoolHard, time.Hour, "余额不足", ScopeOf(a))
	if p.ApplyBalanceFor(a, 70, 60, current, q) {
		t.Fatal("older response erased repeated exhaustion")
	}
	p.Close()
	r, _, _ := singleFixture(t, path)
	e := r.byUID[a.UID]
	if r.Pick("x") != nil || r.RetryAfter("cn", "x") < 119*time.Minute ||
		e.credits != 20 || e.creditsExpiring != 7 {
		t.Fatal("discarded response changed the persisted balance or lock")
	}
	a = r.AuthByUID(a.UID)
	if !r.ApplyBalanceFor(a, 40, 50, a.AccessUnchanged(), beginTestBalance(t, r, a)) ||
		e.credits != 40 || e.creditsExpiring != 40 || r.Pick("x") != a {
		t.Fatal("new proof could not restore the previous account")
	}
}

func TestBalanceQueryInvalidation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*Pool, *auth.Auth)
	}{
		{"new total", func(p *Pool, a *auth.Auth) { p.SetCredits(a.UID, 10) }},
		{"new buckets", func(p *Pool, a *auth.Auth) { p.SetCreditsDetailed(a.UID, 10, 2) }},
		{"confirmed same total", func(p *Pool, a *auth.Auth) { p.ReenableIfCredits(a.UID, 20) }},
		{"chat charge", func(p *Pool, a *auth.Auth) { p.NoteModelCost(a.UID, "x", 3, 20) }},
		{"fractional charge", func(p *Pool, a *auth.Auth) { p.NoteMediaCost(a.UID, "x", 0.2, 0) }},
		{"refresh risk", func(p *Pool, a *auth.Auth) { p.PauseRefreshRateLimited(a.UID, time.Hour) }},
		{"deleted and readded", func(p *Pool, a *auth.Auth) { p.SyncToDir(nil); p.Add(a) }},
		{"replaced login", func(p *Pool, a *auth.Auth) { p.Add(&auth.Auth{UID: a.UID, AccessToken: a.AccessTokenValue()}) }},
		{"new enterprise", func(p *Pool, a *auth.Auth) { p.Add(&auth.Auth{UID: a.UID, EnterpriseID: "new"}) }},
		{"new realm", func(p *Pool, a *auth.Auth) { p.Add(&auth.Auth{UID: a.UID, Domain: "www.workbuddy.ai"}) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := New("")
			a := &auth.Auth{UID: "a", AccessToken: "fixture"}
			p.Add(a)
			p.SetCreditsDetailed(a.UID, 20, 7)
			q := beginTestBalance(t, p, a)
			current := a.AccessUnchanged()
			tc.change(p, a)
			e := p.byUID[a.UID]
			credits, expiring := e.credits, e.creditsExpiring
			if p.ApplyBalanceFor(a, 70, 60, current, q) || e.credits != credits || e.creditsExpiring != expiring {
				t.Fatal("stale query changed a more recent observation")
			}
		})
	}
}

func TestUnlimitedBalanceOnlyInvalidatesEarlierEnterpriseQueries(t *testing.T) {
	p := New("")
	defer p.Close()
	a := &auth.Auth{UID: "team-user", EnterpriseID: "team", AccessToken: "fixture"}
	p.Add(a)
	p.SetCreditsDetailed(a.UID, 23, 8)
	p.Cooldown(a.UID, CoolHard, time.Hour, "余额不足")
	current := a.AccessUnchanged()
	stale := beginTestBalance(t, p, a)
	q := beginTestBalance(t, p, a)
	if !p.NoteUnlimitedFor(a, current, q) || p.NoteUnlimitedFor(a, current, q) ||
		p.ApplyBalanceFor(a, 70, 60, current, stale) {
		t.Fatal("unlimited response failed to supersede the earlier observation")
	}
	e := p.byUID[a.UID]
	if e.credits != 23 || e.creditsExpiring != 8 || !e.creditCooling(time.Now()) {
		t.Fatal("unlimited response replaced a number or cleared a credit hold")
	}
	personal := &auth.Auth{UID: "personal"}
	p.Add(personal)
	if p.NoteUnlimitedFor(personal, personal.AccessUnchanged(), beginTestBalance(t, p, personal)) {
		t.Fatal("accepted an unlimited enterprise response for a personal account")
	}
	stale = beginTestBalance(t, p, a)
	p.SetCredits(a.UID, 7)
	if p.NoteUnlimitedFor(a, current, stale) {
		t.Fatal("accepted an outdated unlimited response")
	}
}

func TestBalanceQueryOneCommitAndIndependentAccount(t *testing.T) {
	p := New("")
	a := &auth.Auth{UID: "a"}
	b := &auth.Auth{UID: "b"}
	p.Add(a)
	p.Add(b)
	p.SetCreditsDetailed(a.UID, 20, 8)
	q := beginTestBalance(t, p, a)
	untouched := beginTestBalance(t, p, b)
	// An unrelated billing identity and free calls do not supersede q.
	p.Cooldown(a.UID, CoolHard, time.Hour, "credit", ScopeOf(b))
	p.NoteModelCost(a.UID, "free", 0, 4000)
	var commits atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(n int64) {
			defer wg.Done()
			if p.ApplyBalanceFor(a, n, n-1, a.AccessUnchanged(), q) {
				commits.Add(1)
			}
		}(int64(i + 1))
	}
	wg.Wait()
	e := p.byUID[a.UID]
	if commits.Load() != 1 || e.creditsExpiring != e.credits-1 {
		t.Fatalf("commits=%d balance=%d expiring=%d", commits.Load(), e.credits, e.creditsExpiring)
	}
	if !p.ApplyBalanceFor(b, 50, 8, b.AccessUnchanged(), untouched) {
		t.Fatal("other account invalidated an independent query")
	}
}
