package pool

import (
	"strings"
	"time"
)

// Only these terminal login errors can be resolved by a new login.
// Never infer eligibility from arbitrary upstream text or a partial code.
func isReauthReason(reason string) bool {
	switch strings.TrimSpace(reason) {
	case sessionDeadReason, "401 auth rejected", "401 token revoked", "401 token expired":
		return true
	}
	return false
}

// Unavailability reports a bounded, identity-free reason and the earliest
// known wait. Inspecting an idle pool must never establish a binding.
func (p *Pool) Unavailability(realm, model string) (reason string, wait time.Duration) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.unavailabilityLocked(p.singleRealmLocked(realm), model, time.Now())
}

func (p *Pool) unavailabilityLocked(realm, model string, now time.Time) (string, time.Duration) {
	if p.fixedAccountsLocked() {
		if held := p.heldStateLocked(realm); held != "" {
			return held, 0
		}
		if e := p.primaryLocked(realm); e != nil {
			return p.entryWaitLocked(e, model, now)
		}
	}
	reason := "empty"
	for _, uid := range p.active[realm] {
		if p.byUID[uid] == nil {
			reason = "unavailable"
			break
		}
	}
	var wait time.Duration
	var mayRecoverSooner bool
	var top int
	if p.accountFailover == "fail_closed" {
		top = p.configuredTopPriorityLocked(realm)
	}
	for _, e := range p.byUID {
		if realm != "" && e.a.NativeRealm() != realm {
			continue
		}
		if !p.permitsLocked(e) || (p.accountFailover == "fail_closed" && e.a.PickPriority() < top) {
			continue
		}
		r, d := p.entryWaitLocked(e, model, now)
		if r == "" {
			return "", 0
		}
		if reason == "empty" {
			reason = r
		} else if reason != r {
			reason = "unavailable"
		}
		if d > 0 && (wait == 0 || d < wait) {
			wait = d
		}
		if d == 0 && (r == "model_missing" || r == "busy") {
			mayRecoverSooner = true
		}
	}
	if mayRecoverSooner {
		// A lease can end at any time, and a negative model lookup can be
		// checked again. Another member's deadline is not a minimum wait.
		wait = 0
	}
	return reason, wait
}

func (p *Pool) entryWaitLocked(e *entry, model string, now time.Time) (string, time.Duration) {
	switch {
	case !e.a.RealmAllowed():
		return "unavailable", 0
	case e.manualDisabled || e.cachePaused():
		return "paused", 0
	case e.disabled:
		switch {
		case isReauthReason(e.reason):
			return "reauth", 0
		case strings.HasPrefix(e.reason, "account restricted by upstream ("),
			strings.HasPrefix(e.reason, "account banned by upstream ("):
			return "restricted", 0
		}
		return "unavailable", 0
	case e.refreshRisk != nil && e.refreshRisk.NeedsReview:
		return "paused", 0
	}

	// Constraints on one account are cumulative. Only the latest applicable
	// deadline can be returned, even if a shorter timer is also active.
	until := e.coolingUntil()
	reason := ""
	if until.After(now) {
		reason = "cooling"
		if e.creditCooling(now) {
			reason = "credit_exhausted"
		}
	}
	if e.refreshRiskActive(now) {
		reason = "paused"
	}
	if model != "" {
		if mc, ok := e.modelCooldowns[model]; ok && mc.active(now) {
			missing := mc.Reason == "11102" || strings.HasPrefix(mc.Reason, "11102 ")
			rateWait := mc.RateUntil.After(now) || mc.ResetAt.After(now)
			if reason == "" {
				reason = "model_cooling"
				// A negative model lookup is not a rate limit. A concurrent
				// 6004 reset/backoff still takes precedence over a cached 11102.
				if missing && !rateWait {
					reason = "model_missing"
				}
			}
			deadline := mc.deadline()
			if !p.fixedAccountsLocked() && missing {
				// The next request may clear a stale model lookup. The cache
				// TTL is not an upstream wait. Keep any independent 6004 wait.
				deadline = mc.ResetAt
				if mc.RateUntil.After(deadline) {
					deadline = mc.RateUntil
				}
			}
			if deadline.After(until) {
				until = deadline
			}
			if !until.After(now) {
				if p.inFlightFull(e) {
					return "busy", 0
				}
				return reason, 0
			}
		}
	}
	if reason == "" {
		if p.inFlightFull(e) {
			return "busy", 0
		}
		return "", 0
	}
	return reason, until.Sub(now)
}

// coolingUntil reports the latest account-wide timer. A pending review,
// a disabled account or a full slot has no guaranteed recovery time.
func (e *entry) coolingUntil() time.Time {
	until := e.accountUntil()
	if e.breakerUntil.After(until) {
		until = e.breakerUntil
	}
	if e.degradeUntil.After(until) {
		until = e.degradeUntil
	}
	if e.refreshRisk != nil {
		if resume := time.Unix(e.refreshRisk.Until, 0); resume.After(until) {
			until = resume
		}
	}
	return until
}
