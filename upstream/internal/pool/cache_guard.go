package pool

import (
	"crypto/rand"
	"encoding/hex"
	"time"

	"workbuddy2api/internal/auth"
)

// CacheGuardPolicy applies to this pool. It is off until an administrator opts in.
type CacheGuardPolicy struct {
	Enabled     bool `json:"enabled"`
	Threshold   int  `json:"threshold"`
	Consecutive int  `json:"consecutive"`
	MinTokens   int  `json:"min_tokens"`
}

func (c CacheGuardPolicy) Valid() bool {
	return c.Threshold >= 0 && c.Threshold <= 99 && c.Consecutive >= 2 && c.Consecutive <= 100 &&
		c.MinTokens >= 1 && c.MinTokens <= 10000000
}

func (p *Pool) restoreCacheGuardLocked(c *CacheGuardPolicy) {
	p.cacheGuard = CacheGuardPolicy{}
	if c != nil && c.Valid() {
		p.cacheGuard = *c
	}
}

func (p *Pool) cachePolicyLocked() CacheGuardPolicy {
	if p.cacheGuard.Valid() {
		return p.cacheGuard
	}
	return CacheGuardPolicy{Threshold: 1, Consecutive: 3, MinTokens: 1024}
}

// A pause is separate from manual disablement, refresh risk and cooldowns.
// The random ID identifies this particular pause; stale reviews cannot clear a new one.
type cacheGuardState struct {
	Streak  int    `json:"streak"`
	Hit     int    `json:"hit"`
	Miss    int    `json:"miss"`
	At      int64  `json:"at"`
	PauseID string `json:"pause_id,omitempty"`
}

func (e *entry) cachePaused() bool {
	return e.cacheGuard != nil && e.cacheGuard.PauseID != ""
}

type CacheGuardRow struct {
	UID      string `json:"uid"`
	Realm    string `json:"realm"`
	Nickname string `json:"nickname"`
	cacheGuardState
}

type CacheGuardStatus struct {
	Policy   CacheGuardPolicy `json:"policy"`
	Accounts []CacheGuardRow  `json:"accounts"`
}

func (p *Pool) CacheGuardStatus() CacheGuardStatus {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := CacheGuardStatus{Policy: p.cachePolicyLocked(), Accounts: []CacheGuardRow{}}
	for uid, e := range p.byUID {
		if e.cacheGuard != nil {
			out.Accounts = append(out.Accounts, CacheGuardRow{uid, e.a.NativeRealm(), e.a.Nickname, *e.cacheGuard})
		}
	}
	return out
}

func (p *Pool) SetCacheGuard(policy CacheGuardPolicy) bool {
	if !policy.Valid() {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cachePolicyLocked() != policy {
		p.cacheGuard = policy
		for _, e := range p.stateEntriesLocked() {
			e.cacheEpoch++
			if !e.cachePaused() {
				e.cacheGuard = nil
			}
		}
		p.saveLocked()
	}
	return true
}

func (p *Pool) ResumeCacheGuard(pauseID string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, e := range p.byUID {
		if e.cachePaused() && e.cacheGuard.PauseID == pauseID {
			e.cacheGuard = nil
			e.cacheEpoch++
			p.saveLocked()
			return true
		}
	}
	return false
}

// Bind the observation at dispatch. Identity changes, a policy edit or review
// invalidate in-flight observations, including requests from another enterprise.
type CacheObservation struct {
	owner *entry
	scope ReplyScope
	epoch uint64
}

func (p *Pool) BeginCacheObservation(a *auth.Auth) CacheObservation {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if a != nil && p.cacheGuard.Enabled {
		if e := p.selectedLocked(a.UID, a); e != nil && !e.cachePaused() {
			return CacheObservation{e, ScopeOf(a), e.cacheEpoch}
		}
	}
	return CacheObservation{}
}

// The JSON parser returns float64. Do not infer hit/miss from prompt_tokens or
// turn a missing, negative, fractional or unreasonable number into a zero.
func cacheToken(v any) (int, bool) {
	n, ok := v.(float64)
	if !ok || !(n >= 0 && n <= 1000000000) || float64(int(n)) != n {
		return 0, false
	}
	return int(n), true
}

// Called once, only after a successful chat. Compare the same rounded percent
// displayed in request logs. Unmeasurable or small successes break a streak.
func (p *Pool) ObserveCache(o CacheObservation, usage map[string]any) {
	if o.owner == nil {
		return
	}
	hit, h := cacheToken(usage["prompt_cache_hit_tokens"])
	miss, m := cacheToken(usage["prompt_cache_miss_tokens"])
	total := int64(hit + miss)
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.cooldownTargetLocked(o.scope.uid, []ReplyScope{o.scope})
	c := p.cacheGuard
	if e != o.owner || e.cacheEpoch != o.epoch || e.cachePaused() || !c.Enabled || !c.Valid() {
		return
	}
	if !h || !m || total < int64(c.MinTokens) || (200*int64(hit)+total)/(2*total) > int64(c.Threshold) {
		if e.cacheGuard != nil {
			e.cacheGuard = nil
			p.dirty.Store(true)
		}
		return
	}
	s := &cacheGuardState{Streak: 1, Hit: hit, Miss: miss, At: time.Now().Unix()}
	if e.cacheGuard != nil {
		s.Streak += e.cacheGuard.Streak
	}
	e.cacheGuard = s
	if s.Streak >= c.Consecutive {
		var id [16]byte
		rand.Read(id[:])
		s.PauseID = hex.EncodeToString(id[:])
		p.saveLocked()
	} else {
		p.dirty.Store(true)
	}
}
