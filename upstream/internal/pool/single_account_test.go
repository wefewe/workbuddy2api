package pool

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
)

func singleFixture(t *testing.T, state string) (*Pool, *auth.Auth, *auth.Auth) {
	t.Helper()
	p := New(state)
	t.Cleanup(p.Close)
	a := &auth.Auth{UID: "alpha001-private", ProxyName: "local-a"}
	b := &auth.Auth{UID: "bravo002-private", ProxyName: "local-b"}
	p.SyncToDir([]*auth.Auth{a, b})
	p.SetSingleAccount(true)
	return p, a, b
}

func TestSingleAccountConcurrentFirstPick(t *testing.T) {
	p, _, _ := singleFixture(t, "")
	for _, uid := range []string{"world001-private", "world002-private"} {
		p.Add(&auth.Auth{UID: uid, Domain: "www.workbuddy.ai"})
	}
	if p.SingleStatus().CN.State != "idle" || p.SingleStatus().Global.State != "idle" {
		t.Fatal("read bound a slot")
	}
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			realm := []string{"cn", "global"}[i%2]
			m := []string{"m1", "m2", "m3"}[i%3]
			a := p.PickExcludingForRealm(nil, m, realm)
			if a == nil || a.Realm() != realm || !p.CanDispatch(a, m) {
				t.Errorf("invalid selection %s / %s", realm, m)
				return
			}
			if u := p.AvailableUIDsForModelRealm(m, realm); len(u) != 1 || u[0] != a.UID {
				t.Errorf("drifting %v", u)
			}
			if p.PickExcludingForRealm(map[string]bool{a.UID: true}, m, realm) != nil {
				t.Error("tried primary fell through")
			}
		}(i)
	}
	wg.Wait()
	s := p.SingleStatus()
	raw, _ := json.Marshal(s)
	if !s.Enabled || s.CN.State != "ready" || s.Global.State != "ready" || s.CN.UID == s.Global.UID || strings.Contains(string(raw), "private") {
		t.Fatal(string(raw))
	}
	p.SetSingleAccount(true)
	if s.CN.UID != p.SingleStatus().CN.UID {
		t.Fatal("idempotent reload reset slot")
	}
	p.SetSingleAccount(false)
	if p.SingleAccountEnabled() || len(p.AvailableUIDsForModelRealm("m", "cn")) != 2 || p.SingleStatus().CN.UID != "" {
		t.Fatal("toggle did not restore scheduling")
	}
}

func TestSingleAccountBusyStickyPauseAndRecovery(t *testing.T) {
	p, a, b := singleFixture(t, "")
	p.SetMaxInFlight(1)
	if p.Pick("m") == b {
		a, b = b, a
	}
	if p.PickByUIDForModel(b.UID, "m") != nil || p.Lease(b) != nil || p.WeightedPickAmong([]string{b.UID}, "m") != "" {
		t.Fatal("stale binding allowed")
	}
	release := p.Lease(a)
	if release == nil || p.SingleStatus().CN.State != "busy" || p.Pick("m") != nil || p.ServableForRealm("cn") {
		t.Fatal("full slot switched")
	}
	p.SetManualDisabled(a.UID, true, "maintenance")
	if p.CanDispatch(a, "m") || p.Pick("m") != nil || p.SingleStatus().CN.State != "paused" {
		t.Fatal("pause ignored")
	}
	release()
	if p.Pick("m") != b {
		t.Fatal("maintenance replacement missing")
	}
	p.SetManualDisabled(a.UID, false, "")
	if p.Pick("other") != b {
		t.Fatal("new primary displaced")
	}
	p.SetSingleAccount(false)
	if p.PickByUIDForModel(a.UID, "m") != a {
		t.Fatal("sticky not restored")
	}
}

func TestSingleAccountNoCooldownOrLoginFallback(t *testing.T) {
	p, _, _ := singleFixture(t, "")
	a := p.Pick("m")
	p.SetSoftRateMax(time.Minute)
	p.CooldownSoftRate(a.UID, time.Minute, time.Now().Add(3*time.Hour), "429 rate limit")
	if p.RetryAfter("cn", "m") < 2*time.Hour || p.Pick("m") != nil || p.PickByUIDForModel(a.UID, "m") != nil || p.Lease(a) != nil || p.ServableNow() || len(p.AvailableUIDs()) != 0 {
		t.Fatal("ignored wait or picked another identity")
	}
	if s := p.SingleStatus().CN; s.State != "cooling" || s.Until == nil {
		t.Fatal(s)
	}
	p.mu.Lock()
	p.byUID[a.UID].until = time.Now().Add(-time.Second)
	p.byUID[a.UID].rateLimit = nil // 同时结束独立保存的服务端等待窗口。
	p.mu.Unlock()
	if p.Pick("m") != a {
		t.Fatal("did not resume original")
	}
	p.Disable(a.UID, "12153 session dead")
	if p.SingleStatus().CN.State != "reauth" || p.Pick("m") != nil || p.ServableNow() {
		t.Fatal("reauth bypass")
	}
	if !p.ReviveDisabled(a.UID) || p.Pick("m") != a {
		t.Fatal("revived account missing")
	}
	p.CooldownSoftForModel(a.UID, time.Minute, time.Now().Add(time.Hour), "m", "6004 model rate limit")
	if p.Pick("m") != nil || p.Pick("unrelated") != a || p.RetryAfter("cn", "m") < time.Minute {
		t.Fatal("model limits were lost")
	}
}

func TestSingleAccountRestartAndDisable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	p, _, _ := singleFixture(t, path)
	acct := p.Pick("m")
	p.Cooldown(acct.UID, CoolSoft, time.Minute, "rate limit")
	p.Flush()
	p.Close()
	r, _, _ := singleFixture(t, path)
	if s := r.SingleStatus().CN; s.UID != acct.UID[:8] || s.State != "cooling" || r.Pick("m") != nil {
		t.Fatal("restart lost binding", s)
	}
	r.SetSingleAccount(false)
	r.Flush()
	r.Close()
	q, _, _ := singleFixture(t, path)
	if q.SingleStatus().CN.UID != "" {
		t.Fatal("saved disabled slot restored")
	}
}

func TestSingleAccountConnectionChangeGuards(t *testing.T) {
	p, a, b := singleFixture(t, "")
	if p.Pick("m") == b {
		a, b = b, a
	}
	if g := p.SingleStatus().Global; g.State != "unavailable" || g.UID != "" {
		t.Fatal("empty realm shown as active", g)
	}
	if p.ReplaceDisconnected(a, "m", []string{"local-a", "local-b"}) {
		t.Fatal("no live lease")
	}
	done := p.Lease(a)
	extra := p.Lease(a)
	if p.ReplaceDisconnected(a, "m", []string{"local-a", "local-b"}) {
		t.Fatal("other requests active")
	}
	extra()
	p.NoteAuthFailure(a.UID, "401")
	if p.ReplaceDisconnected(a, "m", []string{"local-a", "local-b"}) {
		t.Fatal("auth check pending")
	}
	p.ClearSessionDead(a.UID)
	p.Cooldown(a.UID, CoolSoft, time.Hour, "rate limit")
	if p.ReplaceDisconnected(a, "m", []string{"local-a", "local-b"}) {
		t.Fatal("cooldown ignored")
	}
	done()
}
