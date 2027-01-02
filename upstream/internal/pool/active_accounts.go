package pool

import (
	"slices"
	"strings"
	"time"
)

const MaxActiveAccountLimit = 100

// ActiveAccountStatus reports membership, not current health. A waiting account
// still owns its place. Never expose the additional account IDs in /status.
type ActiveAccountStatus struct {
	Limit  int `json:"limit"`
	CN     int `json:"cn"`
	Global int `json:"global"`
}

func (p *Pool) ActiveStatus() ActiveAccountStatus {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.activeStatusLocked()
}

func (p *Pool) activeStatusLocked() ActiveAccountStatus {
	count := func(realm string) int {
		if p.singleAccount {
			if p.primaryLocked(realm) != nil || (p.primary[realm] != "" && p.heldStateLocked(realm) != "") {
				return 1
			}
			return 0
		}
		if p.activeLimit == 0 {
			return 0
		}
		return len(p.active[realm])
	}
	return ActiveAccountStatus{Limit: p.activeLimit, CN: count("cn"), Global: count("global")}
}

// SetAccountPolicy applies both options under one lock. Switching between
// policies cannot briefly expose the entire pool to concurrent requests.
func (p *Pool) SetAccountPolicy(single bool, limit int) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.setAccountPolicyLocked(single, limit)
}

func (p *Pool) setAccountPolicyLocked(single bool, limit int) bool {
	if limit < 0 || limit > MaxActiveAccountLimit || (p.policySet && p.singleAccount == single && p.activeLimit == limit) {
		return false
	}
	// No new membership until leases from a broader policy have finished.
	if (single && !p.singleAccount) || (!single && limit > 0 && (p.activeLimit == 0 || limit < p.activeLimit)) {
		for _, e := range p.byUID {
			p.drainLocked(e)
		}
	}
	p.singleAccount, p.activeLimit, p.policySet = single, limit, true
	p.alignActiveLocked()
	return true
}

// A configuration can change while the service is down. Preserve the first
// members on shrink, and carry the current single owner across mode changes.
func (p *Pool) alignActiveLocked() {
	if !p.policySet {
		return
	}
	if !p.fixedAccountsLocked() {
		if len(p.primary)+len(p.active) > 0 {
			p.primary, p.active = nil, nil
			p.dirty.Store(true)
		}
		return
	}
	for _, realm := range []string{"cn", "global"} {
		owners := p.active[realm]
		if p.singleAccount {
			if p.primary[realm] == "" && len(owners) > 0 {
				if p.primary == nil {
					p.primary = make(map[string]string)
				}
				p.primary[realm] = owners[0]
			}
			if len(owners) > 0 {
				delete(p.active, realm)
				p.dirty.Store(true)
			}
			continue
		}
		if uid := p.primary[realm]; uid != "" {
			owners = []string{uid}
			// A manually stopped single account may still have a pending
			// lease. Retire it on transition but continue to wait for it.
			if e := p.byUID[uid]; e != nil && e.manualDisabled {
				p.drainLocked(e)
				owners = nil
			}
			delete(p.primary, realm)
			p.dirty.Store(true)
		}
		if len(owners) > p.activeLimit {
			owners = owners[:p.activeLimit]
			p.dirty.Store(true)
		}
		if len(owners) > 0 {
			if p.active == nil {
				p.active = make(map[string][]string)
			}
			p.active[realm] = owners
		} else {
			delete(p.active, realm)
		}
	}
}

func (p *Pool) fixedAccountsLocked() bool { return p.singleAccount || p.activeLimit > 0 }

// FixedAccountsEnabled applies to both policies. SingleAccountEnabled still
// means the explicit single_account switch when displaying settings.
func (p *Pool) FixedAccountsEnabled() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.fixedAccountsLocked()
}

// A direct UID, sticky session, probe or lease cannot elect a new member.
func (p *Pool) boundLocked(e *entry) bool {
	realm := e.a.NativeRealm()
	if p.singleAccount {
		return p.primaryLocked(realm) == e
	}
	return p.activeLimit > 0 && p.heldStateLocked(realm) == "" && slices.Contains(p.active[realm], e.a.UID)
}

// Slots are returned only by an explicit administrative action or a verified
// directory change. Failed requests, cooldowns and corrupt files never enter here.
func (p *Pool) dropActiveLocked(uid string) bool {
	changed := false
	for realm, members := range p.active {
		if i := slices.Index(members, uid); i >= 0 {
			p.active[realm] = slices.Delete(members, i, i+1)
			if len(p.active[realm]) == 0 {
				delete(p.active, realm)
			}
			changed = true
		}
	}
	if changed {
		p.dirty.Store(true)
	}
	return changed
}

// Do not turn a partially filled roster into implicit failover. Even a limit
// on a different model, a pending login check or a quarantined file prevents
// expansion until the existing members are healthy again.
func (p *Pool) canGrowLocked(realm string, now time.Time) bool {
	members := p.active[realm]
	if p.singleAccount || p.activeLimit <= len(members) || p.heldStateLocked(realm) != "" {
		return false
	}
	for _, uid := range members {
		e := p.byUID[uid]
		if e == nil || e.a.NativeRealm() != realm || !e.healthy(now) || e.inFlight.Load() != 0 ||
			e.sessionDeadFails > 0 || e.consecutiveFails > 0 || e.fails > 0 || e.softStreak > 0 {
			return false
		}
		if e.expiredAccess != nil && e.expiredAccess.session == generationOf(e.a.RefreshSnapshot()) {
			return false
		}
		for _, mc := range e.modelCooldowns {
			if mc.active(now) {
				return false
			}
		}
	}
	return true
}

// Commit the complete set in the same critical section as the first selection.
// The first choice uses the normal weighted/expiry policy. Other seats use
// the same prefiltered candidates, with stable tie breaking across restarts.
func (p *Pool) growActiveLocked(selected *entry, candidates []*entry) {
	realm := selected.a.NativeRealm()
	if p.active == nil {
		p.active = make(map[string][]string)
	}
	members := p.active[realm]
	before := len(members)
	add := func(e *entry) {
		if len(members) < p.activeLimit && !slices.Contains(members, e.a.UID) {
			members = append(members, e.a.UID)
		}
	}
	add(selected)
	if len(members) < p.activeLimit {
		slices.SortFunc(candidates, func(a, b *entry) int {
			if d := b.a.PickPriority() - a.a.PickPriority(); d != 0 {
				return d
			}
			return strings.Compare(a.a.UID, b.a.UID)
		})
		for _, e := range candidates {
			if len(members) >= p.activeLimit {
				break
			}
			add(e)
		}
	}
	if len(members) != before {
		p.active[realm] = members
		// Persist before the first dispatch. Windows installers and containers
		// may stop without a graceful Close between periodic flushes.
		p.saveLocked()
	}
}
