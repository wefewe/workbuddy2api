package pool

import (
	"bytes"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
)

func signPanelFixture(a *auth.Auth, b *panelBalance) {
	values := []int64{b.StartedAtNS, *b.Credits}
	for _, row := range b.Expiries {
		values = append(values, row...)
	}
	b.Proof = sessionProof(a, "wb-balance-v1", values...)
}

func panelFixture(p *Pool, a *auth.Auth, total int64, rows ...[]int64) panelBalance {
	if rows == nil {
		rows = [][]int64{}
	}
	// Windows 的时钟精度可能导致同一时刻的两次读取相等。
	if time.Now().UnixNano() <= p.byUID[a.UID].balanceChanged {
		time.Sleep(time.Millisecond)
	}
	b := panelBalance{StartedAtNS: time.Now().UnixNano(), Credits: &total, Expiries: rows}
	signPanelFixture(a, &b)
	return b
}

func TestPanelBalancePythonFixture(t *testing.T) {
	// 固定 Python 端的编码结果，防止两端同时自测通过但互不兼容。
	a := &auth.Auth{UID: "sample-635", AccessToken: "fake-at", RefreshToken: "fake-rt",
		ExpiresAt: 2100000000, RefreshSucceededAt: 1800000000}
	const name = ".wb-balance-2f3512b5d2a3e9ce0a5a2aede7f97eab59d009c0dcca1aac7cd13a4bdd9454cd.snapshot"
	raw := []byte(`{"started_at_ns":1900000000123456700,"credits_e8":406112345678,"expiries":[[1900003600,5012345678],[1900086400,10000000000]],"proof":"fc208666d88da8dd1686268467eb2c95916431a9612da054f4b8a4a7afef892b"}`)
	var b panelBalance
	now := time.Unix(1900000001, 0)
	if panelBalanceName(a.UID) != name || json.Unmarshal(raw, &b) != nil || !b.verified(a, now) {
		t.Fatal("did not recognize Python balance")
	}
	for _, change := range []func(*auth.Auth){
		func(a *auth.Auth) { a.UID += "1" },
		func(a *auth.Auth) { a.EnterpriseID = "team" },
		func(a *auth.Auth) { a.Domain = "www.workbuddy.ai" },
		func(a *auth.Auth) { a.AccessToken = "other" },
		func(a *auth.Auth) { a.RefreshToken = "other" },
		func(a *auth.Auth) { a.RefreshSucceededAt++ },
		func(a *auth.Auth) { a.ExpiresAt++ },
	} {
		other := a.RefreshSnapshot()
		change(other)
		if b.verified(other, now) {
			t.Fatal("accepted another account or credential generation")
		}
	}
	b.Expiries[0][1]++
	if b.verified(a, now) {
		t.Fatal("accepted tampered amount")
	}
}

func TestPanelBalanceRestoresFloorAndExpiringPriority(t *testing.T) {
	p, a, b, at := expiryPair(t)
	p.SetCreditFloor(100)
	p.SetCreditsDetailed(b.UID, 89, 0)
	testExpiryBalance(t, p, a, at.Add(2*time.Hour), 969, 500, 500)
	if got := p.WeightedPickAmong([]string{a.UID, b.UID}, "m"); got != a.UID {
		t.Fatal("low balance did not initially yield to account above pool floor")
	}
	const unit = panelBalanceScale
	obs := panelFixture(p, b, 4061*unit+7,
		[]int64{at.Unix(), 20*unit + 60_000_000},
		[]int64{at.Add(time.Minute).Unix(), 50_000_000},
		[]int64{at.Add(time.Hour).Unix(), 35 * unit},
		[]int64{at.Add(8 * 24 * time.Hour).Unix(), 100 * unit})
	if !p.applyPanelBalance(b, obs) {
		t.Fatal("fresh balance rejected")
	}
	e := p.byUID[b.UID]
	if e.credits != 4061 || e.creditsExpiring != 56 {
		t.Fatalf("credits=%d expiring=%d", e.credits, e.creditsExpiring)
	}
	if day, n := p.expiryRank(e, time.Now().Add(13*time.Hour)); day != expiryDay(at.Unix()) || n != 21 {
		t.Fatalf("after check-in interval day=%d amount=%d", day, n)
	}
	assertExpiryPicks(t, p, b)
	b.CreditReserve = 4059
	if _, n := p.expiryRank(e, time.Now()); n != 2 {
		t.Fatalf("reserved credits were included in rank: %d", n)
	}
	b.CreditReserve = 0
	p.NoteMediaCost(b.UID, "image", 0.4, 0)
	if p.applyPanelBalance(b, obs) {
		t.Fatal("replayed a previously accepted balance")
	}
	if _, n := p.expiryRank(e, time.Now()); n != 20 {
		t.Fatalf("fractional debit not accounted for: %d", n)
	}
	for _, now := range []time.Time{at, e.creditExpiry.started.Add(expiryPriorityTTL)} {
		if _, n := p.expiryRank(e, now); n != 0 || p.expiringCredits(e, now) != 0 {
			t.Fatal("expired batch still counted")
		}
	}
	p.SetExpiryPolicy(0, true)
	if !p.applyPanelBalance(b, panelFixture(p, b, 120*unit, []int64{at.Unix(), 20 * unit})) || e.credits != 120 || e.creditExpiry != nil || e.creditsExpiring != 0 {
		t.Fatal("window=0 did not keep total-only synchronization")
	}
}

func TestPanelBalanceRejectsUnsafeAndStaleObservations(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*Pool, *auth.Auth, *panelBalance)
	}{
		{"expired", func(p *Pool, a *auth.Auth, b *panelBalance) {
			b.StartedAtNS -= int64(panelBalanceTTL)
			signPanelFixture(a, b)
		}},
		{"future", func(p *Pool, a *auth.Auth, b *panelBalance) {
			b.StartedAtNS += int64(time.Minute)
			signPanelFixture(a, b)
		}},
		{"bad proof", func(p *Pool, a *auth.Auth, b *panelBalance) { b.Proof = "" }},
		{"no total", func(p *Pool, a *auth.Auth, b *panelBalance) { b.Credits = nil }},
		{"negative", func(p *Pool, a *auth.Auth, b *panelBalance) { *b.Credits = -1; signPanelFixture(a, b) }},
		{"no rows", func(p *Pool, a *auth.Auth, b *panelBalance) { b.Expiries = nil; signPanelFixture(a, b) }},
		{"expired batch", func(p *Pool, a *auth.Auth, b *panelBalance) {
			b.Expiries[0][0] = time.Now().Unix()
			signPanelFixture(a, b)
		}},
		{"duplicate", func(p *Pool, a *auth.Auth, b *panelBalance) {
			b.Expiries = append(b.Expiries, b.Expiries[0])
			signPanelFixture(a, b)
		}},
		{"sum overflow", func(p *Pool, a *auth.Auth, b *panelBalance) {
			*b.Credits = math.MaxInt64
			b.Expiries = append(b.Expiries, []int64{b.Expiries[0][0] + 1, math.MaxInt64})
			signPanelFixture(a, b)
		}},
		{"extra amount", func(p *Pool, a *auth.Auth, b *panelBalance) {
			b.Expiries[0] = append(b.Expiries[0], 1)
			signPanelFixture(a, b)
		}},
		{"missing access", func(p *Pool, a *auth.Auth, b *panelBalance) { a.AccessToken = ""; signPanelFixture(a, b) }},
		{"expired access", func(p *Pool, a *auth.Auth, b *panelBalance) { a.ExpiresAt = time.Now().Unix(); signPanelFixture(a, b) }},
		{"new refresh", func(p *Pool, a *auth.Auth, b *panelBalance) { a.RefreshToken += "2" }},
		{"paused", func(p *Pool, a *auth.Auth, b *panelBalance) { p.PauseRefreshRateLimited(a.UID, time.Hour) }},
		{"access refused", func(p *Pool, a *auth.Auth, b *panelBalance) { p.NoteAccessExpiry(a, a.AccessUnchanged(), time.Hour) }},
		{"disabled", func(p *Pool, a *auth.Auth, b *panelBalance) { p.Disable(a.UID, "auth rejected") }},
		{"manual", func(p *Pool, a *auth.Auth, b *panelBalance) { p.SetManualDisabled(a.UID, true, "manual") }},
		{"new total", func(p *Pool, a *auth.Auth, b *panelBalance) { p.SetCredits(a.UID, 77) }},
		{"scheduler", func(p *Pool, a *auth.Auth, b *panelBalance) {
			testExpiryBalance(t, p, a, time.Now().Add(time.Hour), 77, 22, 22)
		}},
		{"chat", func(p *Pool, a *auth.Auth, b *panelBalance) { p.NoteModelCost(a.UID, "m", 5, 1) }},
		{"fraction", func(p *Pool, a *auth.Auth, b *panelBalance) { p.NoteMediaCost(a.UID, "image", 0.001, 0) }},
		{"credit hold", func(p *Pool, a *auth.Auth, b *panelBalance) { p.Cooldown(a.UID, CoolHard, time.Hour, "credit") }},
		{"delete re-add", func(p *Pool, a *auth.Auth, b *panelBalance) { p.SyncToDir(nil); p.Add(a) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, _, a, at := expiryPair(t)
			b := panelFixture(p, a, 500*panelBalanceScale, []int64{at.Unix(), 30 * panelBalanceScale})
			tc.change(p, a, &b)
			e := p.byUID[a.UID]
			credits, expiry, version := e.credits, e.creditExpiry, e.balanceVersion
			if p.applyPanelBalance(a, b) || e.credits != credits || e.creditExpiry != expiry || e.balanceVersion != version {
				t.Fatal("rejected observation changed current state")
			}
		})
	}
}

func TestPanelBalancePreservesWaitsAndInvalidatesOlderCheckin(t *testing.T) {
	p, _, a, at := expiryPair(t)
	p.Cooldown(a.UID, CoolHard, time.Hour, "credit")
	p.CooldownSoftRate(a.UID, time.Hour, time.Now().Add(2*time.Hour), "429")
	p.CooldownSoftForModel(a.UID, time.Hour, time.Now().Add(time.Hour), "m", "6004")
	p.SetBreaker(1, time.Hour, time.Hour)
	p.NoteError(a.UID)
	q := beginTestBalance(t, p, a)
	b := panelFixture(p, a, 500*panelBalanceScale, []int64{at.Unix(), 30 * panelBalanceScale})
	e := p.byUID[a.UID]
	until, reason, breaker := e.until, e.reason, e.breakerUntil
	if !p.applyPanelBalance(a, b) || p.ApplyBalanceFor(a, 123, 0, a.AccessUnchanged(), q) ||
		e.credits != 500 || e.until != until || e.reason != reason || e.breakerUntil != breaker ||
		!e.creditCooling(time.Now()) || e.rateLimit.active(time.Now()) == nil || len(e.modelCooldowns) == 0 {
		t.Fatal("panel synchronization cleared a wait or accepted an older check-in")
	}
}

func TestPanelBalanceConcurrentDebit(t *testing.T) {
	p, _, a, at := expiryPair(t)
	for i := 0; i < 50; i++ {
		p.SetCredits(a.UID, 100)
		b := panelFixture(p, a, 500*panelBalanceScale, []int64{at.Unix(), 30 * panelBalanceScale})
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); p.applyPanelBalance(a, b) }()
		go func() { defer wg.Done(); p.NoteMediaCost(a.UID, "video", 3, 0) }()
		wg.Wait()
		if n := p.byUID[a.UID].credits; n != 97 && n != 497 {
			t.Fatalf("lost concurrent debit: %d", n)
		}
	}
}

func TestPanelBalanceWatchedAndRestoredWithoutReplay(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(t.TempDir(), "state.json")
	writeAuthFile(t, dir, "fixture", "sample")
	p := New(state)
	t.Cleanup(p.Close)
	p.SetExpiryPolicy(7*24*time.Hour, true)
	var watch authWatch
	watch.poll(p, dir)
	a := p.AuthByUID("fixture")
	p.SetCredits(a.UID, 89)
	at := time.Now().Add(48 * time.Hour)
	obs := panelFixture(p, a, 4061*panelBalanceScale, []int64{at.Unix(), 50 * panelBalanceScale})
	path := filepath.Join(dir, panelBalanceName(a.UID))
	write := func(raw []byte) {
		t.Helper()
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		watch.poll(p, dir)
	}
	raw, err := json.Marshal(obs)
	if err != nil {
		t.Fatal(err)
	}
	write(append(raw, []byte(strings.Repeat(" ", panelBalanceMax))...))
	write([]byte("{"))
	write(append(raw, '{'))
	if p.byUID[a.UID].credits != 89 {
		t.Fatal("oversized or malformed file changed balance")
	}
	write(raw)
	if p.AuthByUID(a.UID) != a || p.byUID[a.UID].credits != 4061 {
		t.Fatal("watch failed to update existing account")
	}
	p.NoteMediaCost(a.UID, "image", 1.2, 0)
	p.NoteModelCost(a.UID, "m", 0.4, 1)
	watch.poll(p, dir)
	p.Close()
	saved, err := os.ReadFile(state)
	if err != nil || !bytes.Contains(saved, []byte("credit_expiry")) ||
		bytes.Contains(saved, []byte("tok-fixture")) || bytes.Contains(saved, []byte("ref-fixture")) ||
		bytes.Contains(saved, []byte(obs.Proof)) {
		t.Fatal("unsafe or missing expiry state")
	}
	r, stop, err := newWatched(state, dir, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	stop()
	defer r.Close()
	r.SetExpiryPolicy(7*24*time.Hour, true)
	e := r.byUID[a.UID]
	if _, n := r.expiryRank(e, time.Now()); n != 48 || e.credits != 4060 ||
		e.creditExpiry.started.UnixNano() != obs.StartedAtNS || r.applyPanelBalance(e.a, obs) {
		t.Fatalf("restored estimate lost debit, timestamp, or replay guard: amount=%d credits=%d", n, e.credits)
	}
	if _, n := r.expiryRank(e, e.creditExpiry.started.Add(expiryPriorityTTL)); n != 0 {
		t.Fatal("restoring evidence prolonged its lifetime")
	}
}

func TestPanelBalanceSymlinkIgnored(t *testing.T) {
	dir := t.TempDir()
	writeAuthFile(t, dir, "fixture", "sample")
	p := New("")
	defer p.Close()
	var w authWatch
	w.poll(p, dir)
	a := p.AuthByUID("fixture")
	b := panelFixture(p, a, 4061*panelBalanceScale)
	raw, _ := json.Marshal(b)
	target := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(target, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, panelBalanceName(a.UID))); err != nil {
		t.Skip(err)
	}
	w.poll(p, dir)
	if p.byUID[a.UID].credits != 0 {
		t.Fatal("followed a symbolic link")
	}
}

func TestPanelBalanceRechecksDiskBetweenDirectoryPolls(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "workbuddy-u1.json")
	rewriteWatchWeight(t, path, 1)
	p := New("")
	defer p.Close()
	var w authWatch
	w.poll(p, dir)
	a := p.AuthByUID("u1")
	p.SetCredits(a.UID, 89)
	raw, _ := json.Marshal(panelFixture(p, a, 4061*panelBalanceScale))
	if err := os.WriteFile(filepath.Join(dir, panelBalanceName(a.UID)), raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, path+".disabled"); err != nil {
		t.Fatal(err)
	}
	w.pollBalances(p, dir)
	if p.byUID[a.UID].credits != 89 {
		t.Fatal("accepted a receipt after the file was disabled")
	}
	if err := os.Rename(path+".disabled", path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"uid":"u1","accessToken":"rotated","realm":"cn","weight":1}`), 0600); err != nil {
		t.Fatal(err)
	}
	w.pollBalances(p, dir)
	if p.byUID[a.UID].credits != 89 {
		t.Fatal("accepted a receipt for superseded credentials")
	}
	w.poll(p, dir)
	if p.byUID[a.UID].credits != 89 {
		t.Fatal("old receipt replaced a new session's balance")
	}
}
