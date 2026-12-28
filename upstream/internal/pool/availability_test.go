package pool

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
)

func requireWait(t *testing.T, p *Pool, model, reason string, until time.Time) {
	t.Helper()
	got, wait := p.Unavailability("cn", model)
	if got != reason {
		t.Fatalf("model %q: reason %q, want %q", model, got, reason)
	}
	if until.IsZero() {
		if wait != 0 {
			t.Fatalf("model %q: unexpected wait %v", model, wait)
		}
		return
	}
	if delta := wait - time.Until(until); wait <= 0 || delta < -time.Second || delta > time.Second {
		t.Fatalf("model %q: wait %v, want until %v", model, wait, until)
	}
}

func TestUnavailabilityBeforePinAndForMixedAccounts(t *testing.T) {
	p := New("")
	p.SetSingleAccount(true)
	requireWait(t, p, "x", "empty", time.Time{})
	p.Add(&auth.Auth{UID: "a"})
	p.Add(&auth.Auth{UID: "b"})
	now := time.Now()
	p.CooldownSoftRate("a", time.Minute, now.Add(time.Hour), "rate")
	requireWait(t, p, "x", "", time.Time{})
	p.CooldownSoftForModel("b", time.Minute, now.Add(10*time.Minute), "x", "6004")
	requireWait(t, p, "x", "unavailable", now.Add(10*time.Minute))
	if wait := p.RetryAfter("cn", "x"); wait < 9*time.Minute || wait > 10*time.Minute {
		t.Fatalf("wait while unbound %v", wait)
	}
	requireWait(t, p, "other", "", time.Time{})
	p.SetManualDisabled("b", true, "private text")
	requireWait(t, p, "x", "unavailable", now.Add(time.Hour))
	if s := p.SingleStatus().CN; s.UID != "" || s.Until == nil {
		t.Fatalf("inspection pinned an account or lost known deadline: %+v", s)
	}
	p.SetSingleAccount(false)
	requireWait(t, p, "x", "unavailable", now.Add(time.Hour))
	if p.RetryAfter("cn", "x") != 0 {
		t.Fatal("legacy RetryAfter must stay disabled outside fixed mode")
	}
}

func TestBreakerAttributionAcrossOverlappingHolds(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	p, _, _ := singleFixture(t, path)
	a := p.Pick("x")
	p.SetBreaker(1, time.Hour, time.Hour)
	p.NoteError(a.UID)
	st, _ := p.Status(a.UID)
	end := st.BreakerUntil
	if !st.Cooling || st.CoolKind != "breaker" || st.Reason != "upstream circuit breaker open" ||
		!st.Until.IsZero() || st.CoolRemaining < 3598 || st.CoolRemaining > 3600 {
		t.Fatalf("pure breaker attributed to an account cooldown: %+v", st)
	}
	if s := p.SingleStatus().CN; s.State != "cooling" || s.Reason != "cooling" || s.Until == nil || !s.Until.Equal(end) {
		t.Fatalf("inconsistent fixed-account breaker: %+v", s)
	}
	if p.ServableNow() || p.ServableForRealm("cn") || p.Pick("x") != nil {
		t.Fatal("breaker reported as available")
	}
	p.CooldownSoftForModel(a.UID, time.Minute, end.Add(time.Hour), "x", "6004")
	p.Cooldown(a.UID, CoolHard, 15*time.Minute, "余额不足")
	st, _ = p.Status(a.UID)
	if st.CoolKind != "hard_credit" || st.Reason != "余额不足" || len(st.RateLimitedModels) != 1 ||
		st.CoolRemaining < 3598 || p.ServableNow() || p.SingleStatus().CN.Reason != "credit_exhausted" {
		t.Fatalf("credit or model constraint lost: %+v", st)
	}
	requireWait(t, p, "x", "credit_exhausted", end.Add(time.Hour))
	p.ReenableIfCredits(a.UID, 100)
	p.Close()

	q, _, _ := singleFixture(t, path)
	st, _ = q.Status(a.UID)
	if st.CoolKind != "breaker" || st.Reason != breakerReason || len(st.RateLimitedModels) != 1 ||
		q.SingleStatus().CN.Reason != "cooling" || q.ServableForRealm("cn") {
		t.Fatalf("balance recovery misreported a remaining breaker: %+v", st)
	}
	requireWait(t, q, "x", "cooling", end.Add(time.Hour))
	requireWait(t, q, "other", "cooling", end)
	q.NoteSuccess(a.UID)
	requireWait(t, q, "x", "model_cooling", end.Add(time.Hour))
	if !q.ServableNow() || !q.ServableForRealm("cn") || q.SingleStatus().CN.State != "ready" ||
		q.Pick("x") != nil || q.Pick("other") == nil {
		t.Fatal("remaining model wait should block that model only")
	}
}

func TestBreakerAttributionPreservesSpecificReasons(t *testing.T) {
	p := New("")
	p.Add(&auth.Auth{UID: "a"})
	p.SetBreaker(1, time.Hour, time.Hour)
	p.NoteError("a")
	p.SetDegrade(1, time.Minute, time.Hour)
	p.NoteFailures("a")
	if st, _ := p.Status("a"); st.CoolKind != "breaker" || st.Reason != breakerReason {
		t.Fatalf("shorter degrade hid longer breaker: %+v", st)
	}
	p.CooldownSoftRate("a", time.Minute, time.Now().Add(2*time.Hour), "429")
	if st, _ := p.Status("a"); st.CoolKind != "soft_rate" || st.Reason != "429" {
		t.Fatalf("rate-limited account misreported: %+v", st)
	}
	p.Disable("a", "401 token expired")
	if st, _ := p.Status("a"); st.CoolKind == "hard_credit" || st.Reason != "401 token expired" ||
		st.CoolRemaining != 0 || p.ServableNow() {
		t.Fatalf("disabled account misreported: %+v", st)
	}
}

func TestDisabledReasonsAndTimersRetainedAcrossReauth(t *testing.T) {
	for _, tc := range []struct{ reason, state, safe string }{
		{"401 token revoked", "reauth", "reauth"},
		{"401 token expired", "reauth", "reauth"},
		{"401 auth rejected", "reauth", "reauth"},
		{"12153 session dead", "reauth", "reauth"},
		{"account restricted by upstream (policy restriction)", "unavailable", "restricted"},
		{"other 12153: private diagnostics", "unavailable", "unavailable"},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "state.json")
			p, _, _ := singleFixture(t, path)
			a := p.Pick("x")
			now := time.Now()
			p.CooldownSoftForModel(a.UID, time.Minute, now.Add(3*time.Hour), "x", "6004")
			p.CooldownSoftRate(a.UID, time.Minute, now.Add(time.Hour), "429")
			p.Disable(a.UID, tc.reason)
			p.CooldownSoftRate(a.UID, time.Minute, now.Add(2*time.Hour), "late 429")
			p.Cooldown(a.UID, CoolSoft, time.Minute, "stale failure")
			p.Close()

			q, _, _ := singleFixture(t, path)
			requireWait(t, q, "x", tc.safe, time.Time{})
			if st := q.SingleStatus().CN; st.State != tc.state || st.Reason != tc.safe || st.Until != nil {
				t.Fatalf("incorrect public state: %+v", st)
			}
			if st, _ := q.Status(a.UID); st.DisabledReason != tc.reason || st.Reason != tc.reason || !st.Disabled {
				t.Fatalf("lost disable reason: %+v", st)
			}
			if tc.safe == "reauth" {
				q.ReviveDisabled(a.UID)
				requireWait(t, q, "x", "cooling", now.Add(3*time.Hour))
				requireWait(t, q, "other", "cooling", now.Add(2*time.Hour))
			}
		})
	}
}

func TestConcurrentModelBlocksNeverShortenReset(t *testing.T) {
	p, _, _ := singleFixture(t, "")
	a := p.Pick("x")
	reset := time.Now().Add(12 * time.Hour)
	p.CooldownSoftForModel(a.UID, time.Minute, reset, "x", "6004")
	p.BlockModelBackoff(a.UID, "x", "11102 model not available")
	requireWait(t, p, "x", "model_cooling", reset)
	p.BlockModelClear(a.UID, "x")
	requireWait(t, p, "x", "model_cooling", reset)
	p.BlockModelBackoff(a.UID, "y", "11102 model not available")
	p.CooldownSoftForModel(a.UID, time.Minute, reset, "y", "6004")
	p.ClearModelBlocks("y")
	requireWait(t, p, "y", "model_cooling", reset)
	requireWait(t, p, "other", "", time.Time{})
	if p.Pick("x") != nil || p.Pick("y") != nil {
		t.Fatal("negative-cache recovery cleared the upstream reset")
	}
}

func TestClearModelBlocksForRealmPreservesOtherRealmsAndLimits(t *testing.T) {
	p := New("")
	p.Add(&auth.Auth{UID: "cn"})
	p.Add(&auth.Auth{UID: "global", Domain: "www.workbuddy.ai"})
	p.BlockModelBackoff("cn", "x", "11102 model not available")
	p.BlockModelBackoff("global", "x", "11102 model not available")
	p.BlockModelBackoff("cn", "other", "11102 model not available")
	reset := time.Now().Add(time.Hour)
	p.CooldownSoftForModel("cn", time.Minute, reset, "x", "6004")
	if n := p.ClearModelBlocksForRealm("x", "cn"); n != 1 {
		t.Fatalf("cleared %d, want cn only", n)
	}
	requireWait(t, p, "x", "model_cooling", reset)
	if n := p.ClearModelBlocksForRealm("x", "cn"); n != 0 {
		t.Fatal("rate limit cleared as a model block")
	}
	if n := p.ClearModelBlocks("x"); n != 1 {
		t.Fatalf("global block cleared by a cn request, remaining %d", n)
	}
	if n := p.ClearModelBlocksForRealm("other", "cn"); n != 1 {
		t.Fatal("unrelated model cleared")
	}
}

func TestModelCooldownCannotExemptBlockedAccounts(t *testing.T) {
	p := New("")
	p.Add(&auth.Auth{UID: "a"})
	now := time.Now()
	p.CooldownSoftForModel("a", time.Minute, now.Add(time.Hour), "x", "6004")
	if !p.ServableNow() || !p.ServableForRealm("cn") {
		t.Fatal("a different model remains available")
	}
	p.Cooldown("a", CoolHard, 30*time.Minute, "credit")
	if p.ServableNow() || p.ServableForRealm("cn") || p.Pick("other") != nil {
		t.Fatal("model-specific cooldown hid a credit block")
	}
	p.ReenableIfCredits("a", 100)
	p.CooldownSoftRate("a", time.Minute, now.Add(10*time.Minute), "429")
	p.Cooldown("a", CoolSoft, 0, "clear local backoff")
	p.ReenableIfCredits("a", 100)
	requireWait(t, p, "other", "cooling", now.Add(10*time.Minute))
	if p.ServableNow() || p.Pick("other") != nil || p.Pick("x") != nil {
		t.Fatal("explicit service cooldown is still in force")
	}
}

func TestExpiredWaitRecordsDoNotBlock(t *testing.T) {
	p, _, _ := singleFixture(t, "")
	a := p.Pick("x")
	past := time.Now().Add(-time.Hour)
	p.mu.Lock()
	e := p.byUID[a.UID]
	e.rateLimit = &accountRateLimit{Until: past, Reason: "expired"}
	e.refreshRisk = &RefreshRiskState{Until: past.Unix()}
	e.modelCooldowns = map[string]modelCooldown{"x": {Until: past, ResetAt: past}}
	e.until, e.breakerUntil, e.degradeUntil = past, past, past
	p.mu.Unlock()
	requireWait(t, p, "x", "", time.Time{})
	if p.RetryAfter("cn", "x") != 0 || p.Pick("x") != a || p.SingleStatus().CN.State != "ready" {
		t.Fatal("expired hold blocked a healthy primary")
	}
}

func TestLegacyExplicitWaitSurvivesBalanceCheck(t *testing.T) {
	for _, reason := range []string{"429 rate limit", "429 rate limit (retry-after)", "waf 403 block (retry-after)"} {
		p := New("")
		p.SetSingleAccount(true)
		reset := time.Now().Add(time.Hour)
		p.applyAccountsLocked(map[string]stateAccount{
			"a": {CoolKind: CoolSoft, Until: reset, Reason: reason},
		})
		p.Add(&auth.Auth{UID: "a"})
		p.ReenableIfCredits("a", 100)
		requireWait(t, p, "x", "cooling", reset)
		if p.Pick("x") != nil {
			t.Fatalf("legacy limit cleared: %q", reason)
		}
	}
}

func TestRestoredModelBlockKeepsLongerDeadline(t *testing.T) {
	p := New("")
	reset := time.Now().Add(20 * time.Hour)
	p.applyAccountsLocked(map[string]stateAccount{
		"a": {ModelCooldowns: map[string]stateModelCooldown{
			"x": {Until: reset, Reason: "11102 model not available"},
		}},
	})
	p.Add(&auth.Auth{UID: "a"})
	p.BlockModelBackoff("a", "x", "11102 model not available")
	requireWait(t, p, "x", "model_missing", time.Time{})
	// Fixed mode does not clear the block on a new request. The persisted
	// deadline must still be intact.
	p.SetSingleAccount(true)
	requireWait(t, p, "x", "model_missing", reset)
}

func TestOrdinaryModelCacheWaitRetainsOnlyEffectiveDeadlines(t *testing.T) {
	p := New("")
	p.Add(&auth.Auth{UID: "a"})
	now := time.Now()
	p.BlockModelBackoff("a", "x", "11102 model not available")
	requireWait(t, p, "x", "model_missing", time.Time{})
	p.Add(&auth.Auth{UID: "b"})
	p.CooldownSoftForModel("b", time.Minute, now.Add(time.Minute), "x", "6004")
	// Neither model absence nor rate limiting applies to the whole pool.
	requireWait(t, p, "x", "unavailable", time.Time{})
	p.CooldownSoftForModel("a", time.Minute, now.Add(10*time.Second), "x", "6004")
	requireWait(t, p, "x", "model_cooling", now.Add(10*time.Second))
	p.CooldownSoftRate("a", time.Minute, now.Add(20*time.Second), "429")
	requireWait(t, p, "x", "unavailable", now.Add(20*time.Second))
	p.BlockModelBackoff("b", "x", "11158 model not allowed for account type")
	p.BlockModelBackoff("b", "x", "11102 model not available")
	p.SetManualDisabled("a", true, "")
	requireWait(t, p, "x", "unavailable", now.Add(2*modelBlockBaseTTL))
}

func TestModelMissingReasonIsScopedToModelAndRealm(t *testing.T) {
	for _, fixed := range []bool{false, true} {
		p := New("")
		p.SetSingleAccount(fixed)
		p.Add(&auth.Auth{UID: "cn"})
		p.Add(&auth.Auth{UID: "intl", Domain: "www.workbuddy.ai"})
		p.BlockModelBackoff("cn", "x", "11102 model not available")
		reason, wait := p.Unavailability("cn", "x")
		if reason != "model_missing" || (wait > 0) != fixed {
			t.Fatalf("fixed=%t reason=%q wait=%v", fixed, reason, wait)
		}
		requireWait(t, p, "other", "", time.Time{})
		if reason, _ := p.Unavailability("global", "x"); reason != "" {
			t.Fatalf("wrong realm: %q", reason)
		}
		reset := time.Now().Add(time.Hour)
		p.CooldownSoftForModel("cn", time.Minute, reset, "x", "6004")
		requireWait(t, p, "x", "model_cooling", reset)
		p.SetManualDisabled("cn", true, "")
		requireWait(t, p, "x", "paused", time.Time{})
	}
}

func TestWaitIncludesAllLiveDeadlinesAndRefreshPause(t *testing.T) {
	p, _, _ := singleFixture(t, "")
	a := p.Pick("x")
	now := time.Now()
	p.CooldownSoftRate(a.UID, time.Minute, now.Add(time.Minute), "429")
	p.SetBreaker(1, 2*time.Minute, time.Hour)
	p.NoteError(a.UID)
	p.SetDegrade(1, 3*time.Minute, time.Hour)
	p.NoteFailures(a.UID)
	requireWait(t, p, "x", "cooling", now.Add(3*time.Minute))
	p.PauseRefreshRateLimited(a.UID, time.Hour)
	if s := p.SingleStatus().CN; s.State != "paused" || s.Until == nil || s.Until.Sub(now) < 59*time.Minute {
		t.Fatalf("temporary refresh pause: %+v", s)
	}
	p.CooldownSoftForModel(a.UID, time.Minute, now.Add(3*time.Hour), "x", "6004")
	requireWait(t, p, "x", "paused", now.Add(3*time.Hour))
	if wait := p.RetryAfter("cn", "x"); wait < 179*time.Minute {
		t.Fatalf("model wait lost: %v", wait)
	}
	p.mu.Lock()
	p.byUID[a.UID].refreshRisk.NeedsReview = true
	p.mu.Unlock()
	requireWait(t, p, "x", "paused", time.Time{})
	if s := p.SingleStatus().CN; s.State != "paused" || s.Until != nil || p.RetryAfter("cn", "x") != 0 {
		t.Fatalf("manual review cannot promise a deadline: %+v", s)
	}
}

func TestModelWaitAfterModeChangeAndReload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	p := New(path)
	p.Add(&auth.Auth{UID: "a"})
	p.SetSoftRateMax(time.Minute)
	reset := time.Now().Add(3 * time.Hour)
	p.CooldownSoftForModel("a", time.Minute, reset, "x", "6004")
	p.SetSingleAccount(true)
	if p.Pick("other") == nil {
		t.Fatal("unrelated model blocked")
	}
	requireWait(t, p, "x", "model_cooling", reset)
	p.mu.Lock()
	mc := p.byUID["a"].modelCooldowns["x"]
	mc.Until = time.Now().Add(-time.Minute)
	p.byUID["a"].modelCooldowns["x"] = mc
	p.mu.Unlock()
	p.Close()

	q := New(path)
	defer q.Close()
	q.Add(&auth.Auth{UID: "a"})
	q.SetSingleAccount(true)
	requireWait(t, q, "x", "model_cooling", reset)
	requireWait(t, q, "other", "", time.Time{})
	if q.Pick("x") != nil || q.RetryAfter("cn", "x") < 179*time.Minute {
		t.Fatal("capped timer lost the later reset after reload")
	}
}

func TestUnavailabilityIncludesInFlightAndReleasedManualPin(t *testing.T) {
	p, _, _ := singleFixture(t, "")
	p.SetMaxInFlight(1)
	a := p.Pick("x")
	release := p.Lease(a)
	requireWait(t, p, "x", "busy", time.Time{})
	p.SetManualDisabled(a.UID, true, "")
	requireWait(t, p, "x", "paused", time.Time{})
	release()
	requireWait(t, p, "x", "", time.Time{})
	if s := p.SingleStatus().CN; s.UID != "" || s.State != "idle" {
		t.Fatalf("retired binding still presented as active: %+v", s)
	}
}

func TestOrdinaryDispatchRechecksServiceAndOperatorHolds(t *testing.T) {
	for _, tc := range []struct {
		name    string
		change  func(*Pool)
		allowed bool
	}{
		{"operator", func(p *Pool) { p.SetManualDisabled("a", true, "maintenance") }, false},
		{"disabled", func(p *Pool) { p.Disable("a", "401 token revoked") }, false},
		{"refresh", func(p *Pool) { p.PauseRefreshRateLimited("a", time.Hour) }, false},
		{"credit", func(p *Pool) { p.Cooldown("a", CoolHard, time.Hour, "credit") }, false},
		{"short credit", func(p *Pool) {
			p.SetCreditExhausted(time.Hour)
			p.CooldownUntilTomorrow4AM("a", "credit")
		}, false},
		{"service", func(p *Pool) { p.CooldownSoftRate("a", time.Minute, time.Now().Add(time.Hour), "429") }, false},
		{"model", func(p *Pool) { p.CooldownSoftForModel("a", time.Minute, time.Now().Add(time.Hour), "x", "6004") }, false},
		{"different model", func(p *Pool) { p.CooldownSoftForModel("a", time.Minute, time.Now().Add(time.Hour), "y", "6004") }, true},
		{"local backoff", func(p *Pool) { p.Cooldown("a", CoolSoft, time.Minute, "local") }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := New("")
			p.SetMaxInFlight(1)
			p.Add(&auth.Auth{UID: "a"})
			a := p.Pick("x")
			release := p.Lease(a)
			if release == nil || !p.CanDispatch(a, "x") {
				t.Fatal("initial lease invalid")
			}
			defer release()
			tc.change(p)
			if got := p.CanDispatch(a, "x"); got != tc.allowed {
				t.Fatalf("dispatch=%t, want %t", got, tc.allowed)
			}
			release()
			if got := p.Pick("x") != nil; got != tc.allowed {
				t.Fatalf("fallback=%t, want %t", got, tc.allowed)
			}
		})
	}
}

func TestExplicitWaitTakesPrecedenceOverBusy(t *testing.T) {
	for _, fixed := range []bool{false, true} {
		p := New("")
		p.SetMaxInFlight(1)
		p.SetSingleAccount(fixed)
		p.Add(&auth.Auth{UID: "a"})
		a := p.Pick("x")
		release := p.Lease(a)
		if release == nil {
			t.Fatal("initial lease invalid")
		}
		requireWait(t, p, "x", "busy", time.Time{})
		reset := time.Now().Add(time.Hour)
		p.CooldownSoftForModel("a", time.Minute, reset, "x", "6004")
		requireWait(t, p, "x", "model_cooling", reset)
		requireWait(t, p, "y", "busy", time.Time{})
		p.CooldownSoftRate("a", time.Minute, reset, "429")
		requireWait(t, p, "x", "cooling", reset)
		requireWait(t, p, "y", "cooling", reset)
		if fixed && p.RetryAfter("cn", "x") < 59*time.Minute {
			t.Fatal("busy slot hid Retry-After")
		}
		release()
	}
}

func TestReplyScopeGuardsCreditRateAndModelChanges(t *testing.T) {
	for _, tc := range []struct{ name, domain, enterprise string }{
		{"changed realm", "www.workbuddy.ai", "first"},
		{"changed enterprise", "", "second"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := New("")
			a := &auth.Auth{UID: "a", EnterpriseID: "first"}
			p.Add(a)
			scope := ScopeOf(a)
			p.SyncToDir(nil)
			b := &auth.Auth{UID: "a", Domain: tc.domain, EnterpriseID: tc.enterprise}
			p.SyncToDir([]*auth.Auth{b})
			p.BlockModelBackoff("a", "existing", "11102 model not available")

			until := time.Now().Add(time.Hour)
			p.Cooldown("a", CoolHard, time.Hour, "credit", scope)
			p.CooldownUntilTomorrow4AM("a", "credit", scope)
			p.SetCreditExhausted(time.Hour)
			p.CooldownUntilTomorrow4AM("a", "credit", scope)
			p.CooldownSoftRate("a", time.Minute, until, "429", scope)
			p.CooldownSoftForModel("a", time.Minute, until, "x", "6004", scope)
			p.CooldownSoftForModel("a", time.Minute, time.Time{}, "", "429", scope)
			p.BlockModelBackoff("a", "other", "11102 model not available", scope)
			p.BlockModelClear("a", "existing", scope)
			st, _ := p.Status("a")
			if st.Cooling || st.SoftStreak != 0 || len(st.RateLimitedModels) != 1 ||
				st.RateLimitedModels[0].Model != "existing" || !p.CanDispatch(b, "x") {
				t.Fatalf("earlier identity changed replacement state: %+v", st)
			}
			// Credential renewal within the same realm and enterprise must
			// not invalidate an account-level rate response.
			fresh := &auth.Auth{UID: "a", Domain: tc.domain, EnterpriseID: tc.enterprise, AccessToken: "new"}
			current := ScopeOf(b)
			p.SyncToDir([]*auth.Auth{fresh})
			p.CooldownSoftRate("a", time.Minute, until, "429", current)
			if p.CanDispatch(fresh, "x") {
				t.Fatal("same-identity renewal lost account-level limit")
			}
		})
	}
}

func TestReauthRetainsCreditUntilProofOrExpiry(t *testing.T) {
	for _, tc := range []struct {
		name                               string
		short, restart, fixed, creditFirst bool
	}{
		{"hard after restart", false, true, false, true},
		{"hard without restart", false, false, true, true},
		{"short after restart", true, true, true, true},
		{"short without restart", true, false, false, true},
		{"late hard response", false, true, false, false},
		{"late short response", true, false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			filename := filepath.Join(dir, "workbuddy-main.json")
			rewriteWatchWeight(t, filename, 1)
			path := filepath.Join(t.TempDir(), "state.json")
			open := func() *Pool {
				p := New(path)
				t.Cleanup(p.Close)
				p.SetSingleAccount(tc.fixed)
				if _, ok := p.reloadAuthDir(dir); !ok {
					t.Fatal("auth directory unavailable")
				}
				return p
			}
			p := open()
			a := p.Pick("x")
			if a == nil || a.UID != "u1" {
				t.Fatal("missing fixture account")
			}
			credit := func() {
				if tc.short {
					p.SetCreditExhausted(time.Hour)
					p.CooldownUntilTomorrow4AM(a.UID, "credit")
				} else {
					p.Cooldown(a.UID, CoolHard, time.Hour, "credit")
				}
			}
			modelReset := time.Now().Add(2 * time.Hour)
			p.CooldownSoftForModel(a.UID, time.Minute, modelReset, "x", "6004")
			if tc.creditFirst {
				credit()
			}
			p.Disable(a.UID, "401 token revoked")
			if !tc.creditFirst {
				credit()
			}
			requireWait(t, p, "other", "reauth", time.Time{})
			before, _ := p.Status(a.UID)
			if tc.restart {
				p.Close()
				p = open()
			}
			rewriteWatchWeight(t, filename, 2)
			if changed, ok := p.ReviveSession(a.UID); !changed || !ok {
				t.Fatalf("revive changed=%t ok=%t", changed, ok)
			}
			p.ReenableIfCredits(a.UID, 0)
			after, _ := p.Status(a.UID)
			if after.Disabled || !after.Cooling || after.Reason == "" || !after.Until.Equal(before.Until) ||
				after.Until.Before(time.Now().Add(59*time.Minute)) || p.Pick("other") != nil ||
				p.CanDispatch(p.AuthByUID(a.UID), "other") || p.ServableNow() {
				t.Fatalf("revival lost credit hold: %+v", after)
			}
			requireWait(t, p, "other", "credit_exhausted", before.Until)
			if tc.restart {
				p.ReenableIfCredits(a.UID, 50)
			} else {
				p.mu.Lock()
				p.byUID[a.UID].until = time.Now().Add(-time.Second)
				p.mu.Unlock()
			}
			requireWait(t, p, "other", "", time.Time{})
			requireWait(t, p, "x", "model_cooling", modelReset)
			if p.Pick("other") == nil || p.Pick("x") != nil {
				t.Fatal("independent model wait lost")
			}
		})
	}
}

func TestFailedFlushRetriedWithoutFurtherMutation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	p, _, _ := singleFixture(t, path)
	a := p.Pick("x")
	reset := time.Now().Add(time.Hour)
	p.CooldownSoftRate(a.UID, time.Minute, reset, "rate")
	if err := os.Mkdir(path+".tmp", 0700); err != nil {
		t.Fatal(err)
	}
	p.Flush()
	if !p.dirty.Load() {
		t.Fatal("failed flush discarded pending changes")
	}
	if err := os.Remove(path + ".tmp"); err != nil {
		t.Fatal(err)
	}
	p.Close()
	q, _, _ := singleFixture(t, path)
	requireWait(t, q, "x", "cooling", reset)
	if q.Pick("x") != nil || q.SingleStatus().CN.UID != a.UID[:8] {
		t.Fatal("fixed binding or limit lost after a failed write")
	}
}

func TestConcurrentRateAndCreditRepliesSurviveReload(t *testing.T) {
	for _, short := range []bool{false, true} {
		path := filepath.Join(t.TempDir(), "state.json")
		p, _, _ := singleFixture(t, path)
		a := p.Pick("x")
		if short {
			p.SetCreditExhausted(5 * time.Minute)
		}
		now := time.Now()
		var wg sync.WaitGroup
		for i := 1; i <= 8; i++ {
			reset := now.Add(time.Duration(i) * time.Hour)
			wg.Add(1)
			go func() {
				defer wg.Done()
				p.CooldownSoftForModel(a.UID, time.Minute, reset.Add(time.Hour), "x", "6004")
				p.CooldownSoftRate(a.UID, time.Minute, reset, "rate")
				p.CooldownUntilTomorrow4AM(a.UID, "credit exhausted")
			}()
		}
		wg.Wait()
		p.CooldownSoftRate(a.UID, time.Minute, now.Add(-time.Hour), "stale")
		p.CooldownSoftForModel(a.UID, time.Minute, now.Add(-time.Hour), "x", "stale")
		p.CooldownSoftForModel(a.UID, time.Minute, time.Time{}, "x", "no timer")
		p.Cooldown(a.UID, CoolSoft, time.Minute, "late unrelated response")
		if reason, _ := p.Unavailability("cn", "other"); reason != "credit_exhausted" {
			t.Fatalf("short=%t: credit reason lost to concurrent response: %s", short, reason)
		}
		p.Close()
		q, _, _ := singleFixture(t, path)
		q.ReenableIfCredits(a.UID, 500)
		requireWait(t, q, "x", "cooling", now.Add(9*time.Hour))
		requireWait(t, q, "other", "cooling", now.Add(8*time.Hour))
		if s, _ := q.Status(a.UID); !s.Cooling || s.Credits != 500 || s.Reason != "rate" || q.Pick("x") != nil {
			t.Fatalf("short=%t: revived too soon: %+v", short, s)
		}
	}
}
