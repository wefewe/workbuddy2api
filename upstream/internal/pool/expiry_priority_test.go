package pool

import (
	"bytes"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
)

func testExpiryAccount(uid string) *auth.Auth {
	return &auth.Auth{UID: uid, AccessToken: "test-access-" + uid, RefreshToken: "test-refresh-" + uid}
}

func testExpiryBalance(t *testing.T, p *Pool, a *auth.Auth, at time.Time, total, soon, first int64) {
	t.Helper()
	q := beginTestBalance(t, p, a).WithExpiry(at.Unix(), first)
	if !p.ApplyBalanceFor(a, total, soon, a.AccessUnchanged(), q) {
		t.Fatal("failed to apply test balance")
	}
}

func expiryPair(t *testing.T) (*Pool, *auth.Auth, *auth.Auth, time.Time) {
	t.Helper()
	p := New("")
	t.Cleanup(p.Close)
	p.SetExpiryPolicy(7*24*time.Hour, true)
	p.SetCostExploreInterval(0)
	p.SetRandomSource(func(int64) int64 { return 0 })
	a, b := testExpiryAccount("a"), testExpiryAccount("b")
	p.Add(a)
	p.Add(b)
	p.SetCredits(a.UID, 10000)
	noon := time.Now().UTC().AddDate(0, 0, 1)
	at := time.Date(noon.Year(), noon.Month(), noon.Day(), 15, 0, 0, 0, time.UTC)
	testExpiryBalance(t, p, b, at, 100, 20, 20)
	return p, a, b, at
}

func assertExpiryPicks(t *testing.T, p *Pool, want *auth.Auth) {
	t.Helper()
	ids := p.AvailableUIDsForModelRealm("m", "cn")
	if got := p.WeightedPickAmong(ids, "m"); got != want.UID {
		t.Fatalf("sticky first bind=%q want %q", got, want.UID)
	}
	if got := p.PickExcludingForRealm(nil, "m", "cn"); got != want {
		t.Fatalf("ordinary pick did not select %q", want.UID)
	}
}

func TestExpiringFirstDayAndAmount(t *testing.T) {
	for _, tc := range []struct {
		name   string
		offset time.Duration
		qty    int64
		wantB  bool
	}{
		{"earlier UTC8 day", time.Hour, 500, true},
		{"same day more", -30 * time.Minute, 19, true},
		{"same day less", 30 * time.Minute, 21, false},
		{"same day tie uses ordinary weight", 30 * time.Minute, 20, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, a, b, at := expiryPair(t)
			testExpiryBalance(t, p, a, at.Add(tc.offset), 10000, 700, tc.qty)
			want := a
			if tc.wantB {
				want = b
			}
			assertExpiryPicks(t, p, want)
		})
	}
}

func TestExpiringFirstCanReachBeyondTopFiveButNeverStealsBinding(t *testing.T) {
	p, a, b, _ := expiryPair(t)
	for _, uid := range []string{"c", "d", "e", "f", "g"} {
		p.Add(testExpiryAccount(uid))
		p.SetCredits(uid, 10000)
	}
	if p.PickByUIDForModel(a.UID, "m") != a {
		t.Fatal("existing session displaced")
	}
	assertExpiryPicks(t, p, b)
}

func TestExpiringFirstWeightsOnlyTiedAccounts(t *testing.T) {
	p, a, b, at := expiryPair(t)
	c := testExpiryAccount("c")
	p.Add(c)
	testExpiryBalance(t, p, c, at.Add(-time.Minute), 100, 20, 20)
	testExpiryBalance(t, p, a, at.Add(time.Hour), 10000, 500, 500)
	ids := []string{a.UID, b.UID, c.UID}
	if p.WeightedPickAmong(ids, "m") != b.UID {
		t.Fatal("first draw included a later day")
	}
	p.SetRandomSource(func(n int64) int64 { return n - 1 })
	if p.WeightedPickAmong(ids, "m") != c.UID {
		t.Fatal("second tied account was excluded from the draw")
	}
	p.SetRandomSource(func(int64) int64 { return 0 })
	if got := p.Pick("m"); got != b && got != c {
		t.Fatal("ordinary draw included a later day")
	}
}

func TestExpiringFirstSkipsReservedCreditsAndOtherRealm(t *testing.T) {
	p, a, b, at := expiryPair(t)
	b.CreditReserve = 95
	testExpiryBalance(t, p, a, at, 10000, 6, 6)
	if _, n := p.expiryRank(p.byUID[b.UID], time.Now()); n != 5 {
		t.Fatalf("reserve left %d available, want 5", n)
	}
	global := testExpiryAccount("global")
	global.Domain = "www.workbuddy.ai"
	p.Add(global)
	testExpiryBalance(t, p, global, at.Add(-12*time.Hour), 2000, 500, 500)
	assertExpiryPicks(t, p, a)
}

func TestExpiringFirstHonorsExistingGuards(t *testing.T) {
	for _, tc := range []struct {
		name      string
		configure func(*Pool, *auth.Auth, *auth.Auth)
	}{
		{"off", func(p *Pool, a, b *auth.Auth) { p.SetExpiryPolicy(7*24*time.Hour, false) }},
		{"empty window", func(p *Pool, a, b *auth.Auth) { p.SetExpiryPolicy(0, true) }},
		{"single account", func(p *Pool, a, b *auth.Auth) { p.SetSingleAccount(true) }},
		{"manual stop", func(p *Pool, a, b *auth.Auth) { p.SetManualDisabled(b.UID, true, "off") }},
		{"denial", func(p *Pool, a, b *auth.Auth) { p.Disable(b.UID, "auth_rejected") }},
		{"rate limit", func(p *Pool, a, b *auth.Auth) { p.CooldownSoftRate(b.UID, time.Hour, time.Now().Add(time.Hour), "429") }},
		{"model limit", func(p *Pool, a, b *auth.Auth) {
			p.CooldownSoftForModel(b.UID, time.Hour, time.Now().Add(time.Hour), "m", "6004")
		}},
		{"in flight", func(p *Pool, a, b *auth.Auth) { p.SetMaxInFlight(1); p.Acquire(b.UID) }},
		{"pool floor", func(p *Pool, a, b *auth.Auth) { p.SetCreditFloor(101) }},
		{"credit reserve", func(p *Pool, a, b *auth.Auth) { b.CreditReserve = 100 }},
		{"gap", func(p *Pool, a, b *auth.Auth) { p.byUID[b.UID].lastUsed = time.Now().Add(time.Minute) }},
		{"cheaper observation", func(p *Pool, a, b *auth.Auth) { p.NoteMediaCost(a.UID, "m", 1, 0); p.NoteMediaCost(b.UID, "m", 2, 0) }},
		{"free tier", func(p *Pool, a, b *auth.Auth) { p.NoteMediaCost(a.UID, "m", 0, 0); p.NoteMediaCost(a.UID, "m", 0, 0) }},
		{"stale", func(p *Pool, a, b *auth.Auth) {
			p.byUID[b.UID].creditExpiry.started = time.Now().Add(-expiryPriorityTTL)
		}},
		{"future observation", func(p *Pool, a, b *auth.Auth) { p.byUID[b.UID].creditExpiry.started = time.Now().Add(time.Hour) }},
		{"missing date", func(p *Pool, a, b *auth.Auth) { p.SetCreditsDetailed(b.UID, 100, 20) }},
		{"later total", func(p *Pool, a, b *auth.Auth) { p.ReenableIfCredits(b.UID, 100) }},
		{"new token", func(p *Pool, a, b *auth.Auth) { b.Lock(); b.RefreshToken = "rotated"; b.Unlock() }},
		{"new login", func(p *Pool, a, b *auth.Auth) {
			alt := testExpiryAccount(b.UID)
			alt.AccessToken = "rotated"
			p.Add(alt)
		}},
		{"new owner", func(p *Pool, a, b *auth.Auth) { alt := testExpiryAccount(b.UID); alt.EnterpriseID = "team"; p.Add(alt) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, a, b, _ := expiryPair(t)
			tc.configure(p, a, b)
			assertExpiryPicks(t, p, a)
		})
	}
}

func TestExpiringFirstNeverOverridesFixedOrRetry(t *testing.T) {
	p, a, b, _ := expiryPair(t)
	if p.PickExcludingForRealm(map[string]bool{"other": true}, "m", "cn") != a {
		t.Fatal("priority changed a retry")
	}
	// 固定首次分配保留原先的权重。当前账号被拒绝或限流也不改用临期账号。
	p.byUID[a.UID].lastUsed = time.Time{}
	p.SetSingleAccount(true)
	if p.Pick("m") != a {
		t.Fatal("fixed primary changed")
	}
	p.CooldownSoftRate(a.UID, time.Hour, time.Now().Add(time.Hour), "429")
	if p.Pick("m") != nil || p.WeightedPickAmong([]string{b.UID}, "m") != "" {
		t.Fatal("replaced limited primary")
	}
	p.SetSingleAccount(false)
	if p.Pick("m") != b {
		t.Fatal("eligible account unavailable after leaving fixed mode")
	}
}

func TestExpiringFirstDebitsAndStaleResponses(t *testing.T) {
	p, a, b, at := expiryPair(t)
	testExpiryBalance(t, p, a, at, 10000, 19, 19)
	q := beginTestBalance(t, p, b).WithExpiry(at.Unix(), 20)
	p.NoteMediaCost(b.UID, "image", 0.4, 0)
	p.NoteModelCost(b.UID, "chat", 0.4, 1)
	p.NoteModelCost(b.UID, "chat", 0.4, 1)
	e := p.byUID[b.UID]
	if _, n := p.expiryRank(e, time.Now()); n != 18 {
		t.Fatalf("fractional charges left %d", n)
	}
	if p.ApplyBalanceFor(b, 100, 20, b.AccessUnchanged(), q) {
		t.Fatal("late response overwrote charges")
	}
	assertExpiryPicks(t, p, a)
	p.NoteModelCost(b.UID, "chat", 19, 1)
	if _, n := p.expiryRank(e, time.Now()); n != 0 {
		t.Fatal("spent batch stayed eligible")
	}
	q = beginTestBalance(t, p, b).WithExpiry(at.Unix(), 20)
	b.Lock()
	b.AccessToken = "changed"
	b.Unlock()
	if p.ApplyBalanceFor(b, 100, 20, b.AccessUnchanged(), q) {
		t.Fatal("old query crossed an in-place login")
	}
}

func TestExpiryWeightStopsAtFirstDeadline(t *testing.T) {
	p, _, b, _ := expiryPair(t)
	at := time.Now().Add(time.Hour)
	testExpiryBalance(t, p, b, at, 100, 20, 20)
	e := p.byUID[b.UID]
	p.SetExpiryPolicy(7*24*time.Hour, false)
	if p.weightOf(e, 100, at.Add(-time.Second)) <= p.weightOf(e, 100, at) || p.expiringCredits(e, at) != 0 {
		t.Fatal("weight outlived first batch")
	}
	for _, tc := range []struct {
		at           time.Time
		soon, amount int64
	}{
		{time.Now().Add(-time.Second), 20, 20}, {at, 20, 21}, {at, 20, -1}, {at, 110, 1}, {time.Now().Add(8 * 24 * time.Hour), 20, 20},
	} {
		testExpiryBalance(t, p, b, tc.at, 100, tc.soon, tc.amount)
		if p.expiringCredits(e, time.Now()) != 0 {
			t.Fatal("unverified batch affected weight")
		}
	}
}

func TestExpiredOrOldSnapshotCannotRestorePriority(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	p := New(path)
	a, b := testExpiryAccount("a"), testExpiryAccount("b")
	p.Add(a)
	p.Add(b)
	p.SetCreditsDetailed(a.UID, 55, 50)
	testExpiryBalance(t, p, b, time.Now().Add(time.Hour), 100, 80, 42)
	p.Close()
	raw, err := os.ReadFile(path)
	if err != nil || bytes.Contains(raw, []byte("test-access-")) || bytes.Contains(raw, []byte("test-refresh-")) {
		t.Fatal("bad snapshot")
	}
	p = New(path)
	defer p.Close()
	p.Add(a)
	p.Add(b)
	p.SetExpiryPolicy(7*24*time.Hour, true)
	now := time.Now()
	if p.expiringCredits(p.byUID[b.UID], now) != 0 || p.expiringCredits(p.byUID[a.UID], now) != 50 {
		t.Fatal("restored unverified deadline or lost legacy aggregate")
	}
	if _, n := p.expiryRank(p.byUID[a.UID], now); n != 0 {
		t.Fatal("legacy aggregate restored strong priority")
	}
	p.SetExpiryPolicy(0, true)
	if p.expiringCredits(p.byUID[a.UID], now) != 0 {
		t.Fatal("disabled window still weights old state")
	}
	p.SetExpiryPolicy(7*24*time.Hour, true)
	next := testExpiryAccount(a.UID)
	next.AccessToken = "fresh"
	p.Add(next)
	if _, n := p.expiryRank(p.byUID[a.UID], now); n != 0 {
		t.Fatal("an old aggregate enabled strong priority on a replacement login")
	}
}

func TestExpiringFirstConcurrentSelectionAndUpdates(t *testing.T) {
	p, _, b, at := expiryPair(t)
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 60; j++ {
				switch i % 3 {
				case 0:
					p.Pick("m")
					p.WeightedPickAmong([]string{"a", "b"}, "m")
				case 1:
					p.NoteMediaCost(b.UID, "image", 0.4, 0)
				case 2:
					if q, ok := p.BeginBalanceFor(b); ok {
						p.ApplyBalanceFor(b, 100, 20, b.AccessUnchanged(), q.WithExpiry(at.Unix(), 20))
					}
				}
			}
		}()
	}
	wg.Wait()
}
