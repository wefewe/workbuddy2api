package pool

import (
	"path/filepath"
	"sync"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
)

func guardSample(hit, miss any) map[string]any {
	return map[string]any{"prompt_cache_hit_tokens": hit, "prompt_cache_miss_tokens": miss}
}

func TestCacheGuardSamples641(t *testing.T) {
	p := New("")
	a := &auth.Auth{UID: "shared00-a"}
	b := &auth.Auth{UID: "shared00-b"}
	p.Add(a)
	p.Add(b)
	low := guardSample(14.0, 986.0) // shown as 1%
	note := func(u map[string]any) { p.ObserveCache(p.BeginCacheObservation(a), u) }
	for i := 0; i < 5; i++ {
		note(low)
	}
	if s := p.CacheGuardStatus(); s.Policy.Enabled || len(s.Accounts) != 0 || s.Policy.Threshold != 1 || s.Policy.Consecutive != 3 {
		t.Fatalf("default guard %+v", s)
	}
	c := CacheGuardPolicy{true, 1, 2, 1000}
	p.SetCacheGuard(c)
	for _, skip := range []map[string]any{
		nil, guardSample(nil, 1000.0), guardSample(0.0, nil), guardSample(0.0, 0.0),
		guardSample(-1.0, 10000.0), guardSample(1.1, 1000.0), guardSample(0.0, true),
		guardSample(0.0, 1e17), guardSample(0.0, 999.0), guardSample(15.0, 985.0),
	} {
		note(low)
		note(skip)
		if s := p.CacheGuardStatus(); len(s.Accounts) != 0 {
			t.Fatalf("bad sample %v did not break streak %+v", skip, s)
		}
	}
	old := p.BeginCacheObservation(a)
	note(low)
	c.Consecutive = 3
	p.SetCacheGuard(c)
	p.ObserveCache(old, low)
	if len(p.CacheGuardStatus().Accounts) != 0 {
		t.Fatal("old result after policy edit")
	}
	note(low)
	p.ObserveCache(p.BeginCacheObservation(b), low)
	note(guardSample(0.0, 1000.0))
	if !p.CanDispatch(a, "") {
		t.Fatal("cross-account streak")
	}
	old = p.BeginCacheObservation(a)
	note(low)
	if p.CanDispatch(a, "") || p.PickStickyForRealm(a.UID, "m", "cn") != nil || p.Pick("") != b {
		t.Fatal("wrong account excluded")
	}
	c.Enabled = false
	p.SetCacheGuard(c)
	s := p.CacheGuardStatus()
	if len(s.Accounts) != 1 || s.Accounts[0].UID != a.UID || s.Accounts[0].Streak != 3 || s.Accounts[0].PauseID == "" {
		t.Fatalf("status after disable %+v", s)
	}
	id := s.Accounts[0].PauseID
	p.SetManualDisabled(a.UID, true, "manual")
	p.Cooldown(a.UID, CoolHard, time.Hour, "hold")
	if !p.ResumeCacheGuard(id) || p.ResumeCacheGuard(id) {
		t.Fatal("stale review")
	}
	c.Enabled = true
	p.SetCacheGuard(c)
	p.ObserveCache(old, low)
	st, _ := p.Status(a.UID)
	if !st.ManualDisabled || !st.Cooling || st.CacheGuardPaused || len(p.CacheGuardStatus().Accounts) != 0 {
		t.Fatalf("lost unrelated hold %+v", st)
	}
}

func TestCacheGuardFixedRestart641(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	p := New(path)
	a := &auth.Auth{UID: "u1", AccessToken: "a"}
	p.Add(a)
	p.SetSingleAccount(true)
	if p.Pick("") != a {
		t.Fatal("pin")
	}
	p.Add(&auth.Auth{UID: "u2"})
	policy := CacheGuardPolicy{true, 1, 2, 10}
	p.SetCacheGuard(policy)
	low := guardSample(1.0, 99.0)
	for i := 0; i < 2; i++ {
		p.ObserveCache(p.BeginCacheObservation(a), low)
	}
	if p.Pick("") != nil || p.SingleStatus().CN.State != "paused" {
		t.Fatal("fixed account switched")
	}
	p.Close()
	q := New(path)
	defer q.Close()
	q.Add(a)
	q.Add(&auth.Auth{UID: "u2"})
	q.SetSingleAccount(true)
	s := q.CacheGuardStatus()
	if s.Policy != policy || len(s.Accounts) != 1 || q.Pick("") != nil || !q.ResumeCacheGuard(s.Accounts[0].PauseID) || q.Pick("") != a {
		t.Fatalf("restart %+v", s)
	}
	var wg sync.WaitGroup
	old := q.BeginCacheObservation(a)
	for i := 0; i < 10; i++ {
		observation := q.BeginCacheObservation(a)
		wg.Add(1)
		go func() { defer wg.Done(); q.ObserveCache(observation, low) }()
	}
	wg.Wait()
	now := q.CacheGuardStatus().Accounts[0]
	if now.Streak != 2 || q.ResumeCacheGuard(s.Accounts[0].PauseID) || !q.ResumeCacheGuard(now.PauseID) {
		t.Fatalf("overlapping reviews %+v", now)
	}
	q.ObserveCache(old, low)
	q.ObserveCache(q.BeginCacheObservation(a), low)
	if q.Pick("") != a {
		t.Fatal("late request restored a reviewed pause")
	}
	other := &auth.Auth{UID: a.UID, EnterpriseID: "other", AccessToken: "other"}
	old = q.BeginCacheObservation(a)
	q.Add(other)
	q.ObserveCache(old, low)
	if len(q.CacheGuardStatus().Accounts) != 0 {
		t.Fatal("same UID, different enterprise inherited guard")
	}
}

func TestCacheGuardFailClosed641(t *testing.T) {
	p := New("")
	defer p.Close()
	a := &auth.Auth{UID: "primary", Priority: 10}
	b := &auth.Auth{UID: "backup", Priority: -20}
	p.Add(a)
	p.Add(b)
	p.SetAccountRouting("weighted_round_robin", "fail_closed")
	p.SetCacheGuard(CacheGuardPolicy{true, 1, 2, 1000})
	for i := 0; i < 2; i++ {
		p.ObserveCache(p.BeginCacheObservation(a), guardSample(10.0, 990.0))
	}
	if p.Pick("") != nil || p.PickStickyForRealm(b.UID, "m", "cn") != nil || p.CanDispatch(a, "m") {
		t.Fatal("paused primary bypassed by a fallback or sticky assignment")
	}
}
