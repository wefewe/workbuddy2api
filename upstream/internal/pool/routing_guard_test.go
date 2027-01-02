package pool

import (
	"testing"
	"time"

	"workbuddy2api/internal/auth"
)

func TestRoutingHonorsActiveRoster(t *testing.T) {
	for _, strategy := range []string{"round_robin", "priority_fill", "weighted_round_robin"} {
		t.Run(strategy, func(t *testing.T) {
			p := New("")
			defer p.Close()
			p.SetAccountPolicy(false, 2)
			p.SetAccountRouting(strategy, "tier_fallback")
			a := &auth.Auth{UID: "first", Priority: 8}
			b := &auth.Auth{UID: "second", Priority: 7}
			p.Add(a)
			p.Add(b)
			got := p.PickExcludingForRealm(nil, "m", "cn")
			if got != a || p.ActiveStatus().CN != 2 {
				t.Fatalf("first selection must commit both seats, got %p, roster %+v", got, p.ActiveStatus())
			}
			release := p.Lease(got)
			if release == nil || !p.CanDispatch(got, "m") {
				t.Fatal("selected account did not acquire its seat")
			}
			release()
			p.Add(&auth.Auth{UID: "standby", Priority: 99})
			if p.PickByUIDForModelRealm(a.UID, "m", "cn") != a {
				t.Fatal("a standby displaced an active sticky account")
			}
			p.CooldownSoftForModel(a.UID, time.Minute, time.Time{}, "m", "6004 model rate limit")
			if p.PickExcludingForRealm(nil, "m", "cn") != b {
				t.Fatal("must only dispatch to another current member")
			}
		})
	}
}

func TestFailClosedReportsAndBindsOnlyConfiguredTier(t *testing.T) {
	p := New("")
	defer p.Close()
	p.SetAccountRouting("round_robin", "fail_closed")
	p.Add(&auth.Auth{UID: "primary", Priority: 9})
	p.Add(&auth.Auth{UID: "backup"})
	p.CooldownSoftForModel("primary", time.Minute, time.Time{}, "m", "6004 model rate limit")
	if p.PickExcludingForRealm(nil, "m", "cn") != nil {
		t.Fatal("fail_closed leaked a backup")
	}
	if reason, wait := p.Unavailability("cn", "m"); reason != "model_cooling" || wait <= 0 {
		t.Errorf("wrong cause or missing wait %q %s", reason, wait)
	}
	if got := p.AvailableUIDsForModelRealm("m", "cn"); len(got) > 0 {
		t.Errorf("lower tier exposed to session fallback %q", got)
	}
}

func TestFailClosedRechecksDuringPreflight(t *testing.T) {
	p := New("")
	defer p.Close()
	p.Add(&auth.Auth{UID: "primary", Priority: 8})
	secondary := &auth.Auth{UID: "backup"}
	p.Add(secondary)
	p.CooldownSoftRate("primary", time.Minute, time.Time{}, "429 rate limit")
	if p.Pick("m") != secondary || !p.CanDispatch(secondary, "m") {
		t.Fatal("fixture did not select secondary")
	}
	p.SetDispatchPolicy(false, 0, "round_robin", "fail_closed")
	if p.CanDispatch(secondary, "m") || p.ServableNow() || p.ServableForRealm("cn") {
		t.Fatal("secondary still routable after fail_closed reload")
	}
}

func TestAccountRateCannotBeLostToConcurrentLocalCooldown(t *testing.T) {
	for _, before := range []bool{true, false} {
		p := New("")
		a := &auth.Auth{UID: "limited"}
		p.Add(a)
		local := func() { p.Cooldown(a.UID, CoolSoft, time.Hour, "upstream 404") }
		if before {
			local()
		}
		p.CooldownSoftRate(a.UID, time.Minute, time.Time{}, "429 rate limit")
		if !before {
			local()
		}
		if p.CanDispatch(a, "m") || p.Pick("m") != nil {
			t.Errorf("service 429 lost to local cooldown (local first=%v)", before)
		}
		p.Close()
	}
}

func TestBackoffCapDoesNotShortenServerWait(t *testing.T) {
	p := New("")
	defer p.Close()
	p.SetSoftRateMax(time.Minute)
	p.Add(&auth.Auth{UID: "limited"})
	p.CooldownSoftForModel("limited", time.Hour, time.Time{}, "m", "6004 model rate limit")
	mc := p.byUID["limited"].modelCooldowns["m"]
	if d := time.Until(mc.Until); d <= 0 || d > time.Minute {
		t.Fatalf("first local wait outside cap: %s", d)
	}
	reset := time.Now().Add(time.Hour)
	p.CooldownSoftForModel("limited", time.Minute, reset, "m", "6004 model rate limit")
	mc = p.byUID["limited"].modelCooldowns["m"]
	if !mc.rateActive(reset.Add(-time.Second)) || !mc.active(reset.Add(-time.Second)) {
		t.Fatal("server deadline must survive the local wait cap")
	}
}

func TestInterruptedChargeDoesNotClearModelLimit(t *testing.T) {
	p := New("")
	defer p.Close()
	p.Add(&auth.Auth{UID: "limited"})
	p.SetCredits("limited", 100)
	p.CooldownSoftForModel("limited", time.Minute, time.Time{}, "m", "6004 model rate limit")
	p.NoteInterruptedCost("limited", "m", 2)
	e := p.byUID["limited"]
	if e.credits != 98 || e.modelCooldowns["m"].RateStreak != 1 || len(e.modelCost) != 0 {
		t.Fatal("an interrupted stream must debit once without success or cost samples")
	}
	p.NoteModelSuccess("limited", "m")
	if e.modelCooldowns["m"].RateStreak != 0 || !e.modelCooldowns["m"].active(time.Now()) {
		t.Fatal("concurrent success may reset the counter only")
	}
}

func TestMixedModelCooldownRetainsReset(t *testing.T) {
	p := New("")
	defer p.Close()
	p.Add(&auth.Auth{UID: "limited"})
	p.BlockModelBackoff("limited", "m", "11102 model not available")
	reset := time.Now().Add(15 * time.Minute)
	p.CooldownSoftForModel("limited", time.Minute, reset, "m", "6004 model rate limit")
	p.CooldownSoftForModel("limited", time.Minute, time.Time{}, "m", "6004 model rate limit")
	mc := p.byUID["limited"].modelCooldowns["m"]
	if mc.RateStreak != 0 || mc.RateBackoff {
		t.Errorf("concurrent response started local backoff despite reset: %+v", mc)
	}
	p.BlockModelClear("limited", "m")
	if p.Pick("m") != nil || p.Pick("different") == nil {
		t.Fatal("reset must affect precisely the limited model")
	}
}
