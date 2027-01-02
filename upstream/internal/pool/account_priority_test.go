package pool

import (
	"testing"
	"time"

	"workbuddy2api/internal/auth"
)

func TestPickPrefersHighestPriorityTier(t *testing.T) {
	withNoPickGap(t)
	p := New("")
	defer p.Close()
	p.Add(&auth.Auth{UID: "primary-a", Priority: 0})
	p.Add(&auth.Auth{UID: "primary-b", Priority: 0})
	p.Add(&auth.Auth{UID: "backup", Priority: -20})
	p.SetCredits("primary-a", 500)
	p.SetCredits("primary-b", 500)
	p.SetCredits("backup", 5000) // 下层即使余额更高也不能越过首选层
	for i := 0; i < 200; i++ {
		got := p.Pick("")
		if got == nil || got.Priority != 0 || got.UID == "backup" {
			t.Fatalf("pick %d returned %+v, want primary tier only", i, got)
		}
	}
}

func TestPickFallsDownToLowerPriorityWhenTopUnavailable(t *testing.T) {
	withNoPickGap(t)
	p := New("")
	defer p.Close()
	p.Add(&auth.Auth{UID: "primary", Priority: 10})
	p.Add(&auth.Auth{UID: "backup1", Priority: -20})
	p.Add(&auth.Auth{UID: "backup2", Priority: -30})
	p.Cooldown("primary", CoolSoft, time.Hour, "test")
	seen := map[string]bool{}
	for i := 0; i < 100; i++ {
		got := p.Pick("")
		if got == nil || got.UID == "primary" {
			t.Fatalf("primary must be skipped while cooling, got %+v", got)
		}
		if got.Priority != -20 {
			t.Fatalf("expected -20 layer, got priority %d (%s)", got.Priority, got.UID)
		}
		seen[got.UID] = true
	}
	if !seen["backup1"] {
		t.Fatal("backup1 never selected")
	}
}

func TestPickPriorityAndWeightLayerSemantics(t *testing.T) {
	withNoPickGap(t)
	p := New("")
	defer p.Close()
	p.Add(&auth.Auth{UID: "heavy", Priority: 0, Weight: 9})
	p.Add(&auth.Auth{UID: "light", Priority: 0})
	p.Add(&auth.Auth{UID: "low", Priority: -20, Weight: 100})
	const rounds = 2000
	counts := map[string]int{}
	for i := 0; i < rounds; i++ {
		got := p.Pick("")
		if got == nil {
			t.Fatal("nil pick")
		}
		counts[got.UID]++
	}
	if counts["low"] != 0 {
		t.Fatalf("lower priority tier must not receive traffic while top available: %v", counts)
	}
	if share := float64(counts["heavy"]) / rounds; share < 0.8 {
		t.Fatalf("weight multiplier in top layer not effective: %v", counts)
	}
}

func TestPickByUIDForModelMovesStickyToHigherPriority(t *testing.T) {
	withNoPickGap(t)
	p := New("")
	defer p.Close()
	p.Add(&auth.Auth{UID: "sticky", Priority: -20})
	p.Add(&auth.Auth{UID: "top", Priority: 10})
	if got := p.PickByUIDForModel("sticky", ""); got != nil {
		t.Fatalf("sticky in lower priority layer must yield to available higher layer: %+v", got)
	}
	p.Cooldown("top", CoolSoft, time.Hour, "test")
	if got := p.PickByUIDForModel("sticky", ""); got == nil || got.UID != "sticky" {
		t.Fatalf("sticky should be available again when higher layer unavailable: %+v", got)
	}
}

func TestWeightedPickAmongRespectsHighestPriorityLayer(t *testing.T) {
	p := New("")
	defer p.Close()
	p.Add(&auth.Auth{UID: "primary", Priority: 10})
	p.Add(&auth.Auth{UID: "backup", Priority: -30})
	p.SetRandomSource(newDeterministicSource())
	for i := 0; i < 50; i++ {
		if got := p.WeightedPickAmong([]string{"primary", "backup"}, ""); got != "primary" {
			t.Fatalf("WeightedPickAmong picked %q, want primary", got)
		}
	}
	p.Cooldown("primary", CoolSoft, time.Hour, "test")
	if got := p.WeightedPickAmong([]string{"primary", "backup"}, ""); got != "backup" {
		t.Fatalf("WeightedPickAmong should fall back to backup, got %q", got)
	}
}

func TestPickAllCoolingFallbackPrefersHigherPriorityTier(t *testing.T) {
	withNoPickGap(t)
	p := New("")
	defer p.Close()
	p.Add(&auth.Auth{UID: "low", Priority: -30})
	p.Add(&auth.Auth{UID: "high", Priority: 10})
	p.Cooldown("low", CoolSoft, time.Minute, "test")
	p.Cooldown("high", CoolSoft, 2*time.Minute, "test")
	got := p.Pick("")
	if got == nil || got.UID != "high" {
		t.Fatalf("all-cooling fallback should prefer highest priority layer even if later expiry: %+v", got)
	}
}

func TestFailClosedDoesNotFallDownPriority(t *testing.T) {
	withNoPickGap(t)
	p := New("")
	defer p.Close()
	p.SetAccountRouting("weighted_round_robin", "fail_closed")
	p.Add(&auth.Auth{UID: "primary", Priority: 10})
	p.Add(&auth.Auth{UID: "backup", Priority: -20})
	p.Cooldown("primary", CoolSoft, time.Hour, "test")
	if got := p.Pick(""); got != nil {
		t.Fatalf("fail_closed must not fall back to lower tier, got %+v", got)
	}
	if got := p.PickByUIDForModel("backup", ""); got != nil {
		t.Fatalf("fail_closed sticky must not bind lower tier while top unavailable, got %+v", got)
	}
	p.mu.Lock()
	p.byUID["primary"].until = time.Time{}
	p.byUID["primary"].breakerUntil = time.Time{}
	p.mu.Unlock()
	if got := p.Pick(""); got == nil || got.UID != "primary" {
		t.Fatalf("expected primary after recovery, got %+v", got)
	}
}

func TestRoundRobinAndPriorityFillStrategies(t *testing.T) {
	withNoPickGap(t)
	p := New("")
	defer p.Close()
	p.Add(&auth.Auth{UID: "a", Priority: 0, Weight: 1})
	p.Add(&auth.Auth{UID: "b", Priority: 0, Weight: 1})
	p.Add(&auth.Auth{UID: "c", Priority: 0, Weight: 5})
	p.SetAccountRouting("round_robin", "tier_fallback")
	// exact sequence check (fresh pool avoids state leak from warm-up)
	p2 := New("")
	defer p2.Close()
	p2.SetAccountRouting("round_robin", "tier_fallback")
	p2.Add(&auth.Auth{UID: "a", Priority: 0, Weight: 1})
	p2.Add(&auth.Auth{UID: "b", Priority: 0, Weight: 1})
	p2.Add(&auth.Auth{UID: "c", Priority: 0, Weight: 5})
	seen := []string{}
	for i := 0; i < 6; i++ {
		seen = append(seen, p2.Pick("").UID)
	}
	want := []string{"a", "b", "c", "a", "b", "c"}
	for i := range want {
		if seen[i] != want[i] {
			t.Fatalf("round robin sequence=%v want %v", seen, want)
		}
	}
	p2.SetAccountRouting("priority_fill", "tier_fallback")
	for i := 0; i < 5; i++ {
		got := p2.Pick("")
		if got == nil || got.UID != "c" {
			t.Fatalf("priority_fill should pick highest-weight account c, got %+v", got)
		}
	}
}

func TestPickByUIDForModelRealmScopesPriorityToRealm(t *testing.T) {
	p := New("")
	defer p.Close()
	p.Add(&auth.Auth{UID: "cn-sticky", Domain: "www.codebuddy.cn", Priority: 0})
	p.Add(&auth.Auth{UID: "global-top", Domain: "www.workbuddy.ai", Priority: 10})
	if got := p.PickByUIDForModelRealm("cn-sticky", "", "cn"); got == nil {
		t.Fatal("cn sticky must not be moved by higher-priority global account when realm=cn")
	}
	if got := p.PickByUIDForModelRealm("cn-sticky", "", "global"); got != nil {
		t.Fatal("cn sticky must not be returned for global realm")
	}
	if got := p.PickByUIDForModelRealm("cn-sticky", "", ""); got != nil {
		t.Fatal("merge realm (empty) should yield to higher-priority available account")
	}
}

func TestWeightedPickAmongHonorsStrategyAndFailClosed(t *testing.T) {
	p := New("")
	defer p.Close()
	p.Add(&auth.Auth{UID: "a", Priority: 0, Weight: 1})
	p.Add(&auth.Auth{UID: "b", Priority: 0, Weight: 1})
	p.Add(&auth.Auth{UID: "c", Priority: 0, Weight: 5})
	p.SetAccountRouting("round_robin", "tier_fallback")
	if got := p.WeightedPickAmong([]string{"a", "b", "c"}, ""); got == "" {
		t.Fatal("empty pick")
	}
	seen := map[string]bool{}
	for i := 0; i < 6; i++ {
		seen[p.WeightedPickAmong([]string{"a", "b", "c"}, "")] = true
	}
	if len(seen) != 3 {
		t.Fatalf("round_robin sticky bind should traverse all candidates, got %v", seen)
	}
	p.SetAccountRouting("priority_fill", "tier_fallback")
	for i := 0; i < 5; i++ {
		if got := p.WeightedPickAmong([]string{"a", "b", "c"}, ""); got != "c" {
			t.Fatalf("priority_fill sticky should pick heaviest c, got %q", got)
		}
	}
	p.SetAccountRouting("weighted_round_robin", "fail_closed")
	p.Add(&auth.Auth{UID: "top", Priority: 10})
	if got := p.WeightedPickAmong([]string{"a", "b", "c"}, ""); got != "" {
		t.Fatalf("fail_closed sticky must not bind when top tier candidates absent, got %q", got)
	}
}

// TestPickPriorityTierPrecedesCostTier 高优先级层内成本更高时，也不得被
// 低优先级层的“免费/未知”账号越过；fail_closed 同样以配置最高层判定。
func TestPickPriorityTierPrecedesCostTier(t *testing.T) {
	withNoPickGap(t)
	p := New("")
	defer p.Close()
	p.SetCostExploreInterval(0)
	p.SetRandomSource(func(n int64) int64 { return 0 })
	p.Add(&auth.Auth{UID: "top-paid", Priority: 10})
	p.Add(&auth.Auth{UID: "low-free", Priority: 0})
	p.SetCredits("top-paid", 1)
	p.SetCredits("low-free", 1_000_000)
	p.NoteModelCost("top-paid", "hy4-preview", 2.9, modelCostMinTokens)
	noteFreeTier(p, "low-free", "hy4-preview")
	for i := 0; i < 30; i++ {
		got := p.PickExcludingForRealm(nil, "hy4-preview", "")
		if got == nil || got.UID != "top-paid" {
			t.Fatalf("round %d picked %+v, want top-paid (priority layer precedes cost tier)", i, got)
		}
	}

	// fail_closed：最高配置层账号健康可用时不得因成本层过滤返回 nil。
	p.SetAccountRouting("weighted_round_robin", "fail_closed")
	if got := p.PickExcludingForRealm(nil, "hy4-preview", ""); got == nil || got.UID != "top-paid" {
		t.Fatalf("fail_closed must use top-priority account, got %+v", got)
	}
	p.Cooldown("top-paid", CoolSoft, time.Hour, "test")
	if got := p.PickExcludingForRealm(nil, "hy4-preview", ""); got != nil {
		t.Fatalf("fail_closed must refuse lower tier while top unavailable, got %+v", got)
	}
}
