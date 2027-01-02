package pool

import (
	"path/filepath"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
)

func TestIssue440OnlyEligibleBusySlotsAffectWait(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	p, accounts := activeFixture(t, path, 2, 2)
	p.SetMaxInFlight(1)
	if p.PickExcludingForRealm(nil, "m", "cn") == nil {
		t.Fatal("failed to establish an active set")
	}
	a, b := accounts[0], accounts[1]
	release := p.Lease(a)
	if release == nil {
		t.Fatal("missing lease")
	}
	defer release()
	now := time.Now()
	reset := now.Add(time.Hour)
	p.CooldownSoftRate(b.UID, time.Minute, reset, "429 rate limit")
	requireWait(t, p, "m", "unavailable", time.Time{})
	if p.RetryAfter("cn", "m") != 0 {
		t.Fatal("busy member inherited another account's deadline")
	}
	// A real wait on the busy member is independent of its in-flight slot.
	modelReset := now.Add(15 * time.Minute)
	p.CooldownSoftForModel(a.UID, time.Minute, modelReset, "m", "6004")
	requireWait(t, p, "m", "unavailable", modelReset)
	requireWait(t, p, "other", "unavailable", time.Time{})
	release()
	requireWait(t, p, "other", "", time.Time{})
	p.Close()

	q, restored := activeFixture(t, path, 2, 2)
	q.SetMaxInFlight(1)
	q.Add(&auth.Auth{UID: "global-only", Domain: "www.workbuddy.ai"})
	if q.PickExcludingForRealm(nil, "m", "global") == nil {
		t.Fatal("global member missing")
	}
	releaseGlobal := q.Lease(q.AuthByUID("global-only"))
	if releaseGlobal == nil {
		t.Fatal("missing global lease")
	}
	defer releaseGlobal()
	requireWait(t, q, "m", "unavailable", modelReset)
	requireWait(t, q, "other", "", time.Time{})
	if !q.ServableForRealm("cn") || q.ServableForRealm("global") ||
		q.PickExcludingForRealm(nil, "m", "cn") != nil || q.PickExcludingForRealm(nil, "other", "cn") != restored[0] {
		t.Fatal("restored model restriction or realm isolation lost")
	}
	q.SetManualDisabled(a.UID, true, "")
	requireWait(t, q, "m", "cooling", reset)
}
