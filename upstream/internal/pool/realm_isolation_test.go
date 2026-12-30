package pool

import (
	"path/filepath"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
)

func TestRealmIsolationDisablesDispatchWithoutMutatingAccount(t *testing.T) {
	auth.SetGlobalEnabled(true)
	t.Cleanup(func() { auth.SetGlobalEnabled(true) })
	for _, single := range []bool{false, true} {
		p := New("")
		p.SetSingleAccount(single)
		g := &auth.Auth{UID: "g", Domain: "www.workbuddy.ai", AccessToken: "old", RefreshToken: "rt"}
		p.Add(g)
		if p.PickExcludingForRealm(nil, "m", "global") != g || !p.TaskCurrent(g) {
			t.Fatal("international account not initially available")
		}
		query, ok := p.BeginBalanceFor(g)
		if !ok {
			t.Fatal("initial balance query rejected")
		}
		unchanged := g.AccessUnchanged()
		auth.SetGlobalEnabled(false)
		if g.Realm() != "cn" || g.NativeRealm() != "global" || g.RealmAllowed() {
			t.Fatal("disabled routing should preserve native identity")
		}
		for _, realm := range []string{"", "cn", "global"} {
			if p.PickExcludingForRealm(nil, "", realm) != nil || p.PickExcludingForRealm(nil, "m", realm) != nil ||
				len(p.AvailableUIDsForRealm(realm)) != 0 || len(p.AvailableUIDsForModelRealm("m", realm)) != 0 ||
				p.ServableForRealm(realm) {
				t.Fatalf("single=%t unavailable account entered %q candidates", single, realm)
			}
		}
		if p.PickByUIDForModel("g", "m") != nil || p.Acquire("g") || p.Lease(g) != nil ||
			p.CanDispatch(g, "m") || p.TaskCurrent(g) || p.ApplyBalanceFor(g, 42, 0, unchanged, query) {
			t.Fatal("disabled realm allowed a lease, dispatch or task result")
		}
		if _, ok := p.BeginBalanceFor(g); ok {
			t.Fatal("disabled realm started a balance query")
		}
		if total, _, _, _, _ := p.CountsDetailedForRealm("cn"); total != 0 {
			t.Fatal("international account counted as domestic")
		}
		if total, healthy, cooling, disabled, full := p.CountsDetailedForRealm("global"); total != 1 || healthy != 0 || cooling != 0 || disabled != 1 || full != 0 {
			t.Fatalf("incorrect region counts %d/%d/%d/%d/%d", total, healthy, cooling, disabled, full)
		}
		if st, ok := p.Status("g"); !ok || st.Realm != "global" || !st.RealmUnavailable || st.Disabled || st.ManualDisabled || st.Cooling {
			t.Fatalf("disabled region changed account state: %+v", st)
		}
		if single && p.SingleStatus().Global.State != "unavailable" {
			t.Fatal("inactive international primary reported ready")
		}
		if reason, wait := p.Unavailability("global", "m"); reason != "unavailable" || wait != 0 {
			t.Fatalf("unavailable reason=%q wait=%v", reason, wait)
		}
		cn := &auth.Auth{UID: "cn", AccessToken: "other"}
		p.SyncToDir([]*auth.Auth{g, cn})
		if p.Pick("m") != cn || !p.TaskCurrent(cn) || !p.ServableForRealm("cn") {
			t.Fatal("inactive region blocked domestic accounts")
		}
		auth.SetGlobalEnabled(true)
		if single && p.SingleStatus().Global.UID != "g" {
			t.Fatal("configuration toggle lost international primary")
		}
		if p.PickExcludingForRealm(nil, "m", "global") != g || !p.TaskCurrent(g) || !p.CanDispatch(g, "m") {
			t.Fatal("reenabling region did not restore dispatch")
		}
		if st, _ := p.Status("g"); st.RealmUnavailable || st.Realm != "global" {
			t.Fatalf("stale region state: %+v", st)
		}
	}
}

func TestRealmIsolationPreservesExistingProtection(t *testing.T) {
	auth.SetGlobalEnabled(true)
	t.Cleanup(func() { auth.SetGlobalEnabled(true) })
	p := New("")
	for _, uid := range []string{"manual", "auto", "risk", "rate", "model", "breaker"} {
		p.Add(&auth.Auth{UID: uid, Domain: "www.workbuddy.ai"})
	}
	p.SetManualDisabled("manual", true, "operator")
	p.Disable("auto", "401 token revoked")
	p.PauseRefreshRateLimited("risk", time.Hour)
	p.CooldownSoftRate("rate", time.Hour, time.Now().Add(time.Hour), "429 rate limit")
	p.BlockModelBackoff("model", "m", "11102 model unavailable")
	p.SetBreaker(1, time.Hour, time.Hour)
	p.NoteError("breaker")
	auth.SetGlobalEnabled(false)
	if p.Pick("m") != nil || p.ClearModelBlocksForRealm("m", "global") != 0 {
		t.Fatal("closed region was probed through fallback or had its cached model state cleared")
	}
	auth.SetGlobalEnabled(true)
	manual, _ := p.Status("manual")
	auto, _ := p.Status("auto")
	rate, _ := p.Status("rate")
	breaker, _ := p.Status("breaker")
	if !manual.ManualDisabled || manual.ManualReason != "operator" || !auto.Disabled || auto.DisabledReason != "401 token revoked" ||
		!p.RiskPaused("risk") || !rate.Cooling || !breaker.Cooling || p.PickByUIDForModel("model", "m") != nil {
		t.Fatal("region switch cleared an unrelated protection")
	}
	if p.PickByUIDForModel("model", "other") == nil {
		t.Fatal("model-specific hold incorrectly blocked another model after reenabling")
	}
}

func TestRealmIsolationPreservesPrimaryAndWaitThroughRestart(t *testing.T) {
	auth.SetGlobalEnabled(true)
	t.Cleanup(func() { auth.SetGlobalEnabled(true) })
	state := filepath.Join(t.TempDir(), "state.json")
	g := &auth.Auth{UID: "first", Domain: "www.workbuddy.ai", AccessToken: "one"}
	other := &auth.Auth{UID: "other", Domain: "www.workbuddy.ai", AccessToken: "two"}
	p := New(state)
	p.SetSingleAccount(true)
	p.Add(g)
	if p.PickExcludingForRealm(nil, "", "global") != g {
		p.Close()
		t.Fatal("could not establish primary")
	}
	p.Add(other)
	p.PauseRefreshRateLimited(g.UID, time.Hour)
	p.Close()
	auth.SetGlobalEnabled(false)
	p = New(state)
	p.SetSingleAccount(true)
	p.SyncToDir([]*auth.Auth{g, other})
	p.SetCredits(other.UID, 15)
	p.Close()
	auth.SetGlobalEnabled(true)
	p = New(state)
	defer p.Close()
	p.SetSingleAccount(true)
	p.SyncToDir([]*auth.Auth{g, other})
	if !p.RiskPaused(g.UID) || p.SingleStatus().Global.UID != g.UID || p.Pick("m") != nil {
		t.Fatal("temporarily disabling a region erased a persisted pause or released its primary")
	}
	p.ClearRefreshRisk(g.UID)
	if p.Pick("m") != g {
		t.Fatal("recovered region selected a different account")
	}
}
