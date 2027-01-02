package pool

import (
	"strings"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
)

// TestCooldownSoftForModelWithoutResetStaysModelScoped 无重置时间的 6004 只锁模型：
// 不写账号级 until，其它模型仍可选；模型级退避从基数起、冷却中不翻倍。
func TestCooldownSoftForModelWithoutResetStaysModelScoped(t *testing.T) {
	withNoPickGap(t)
	p := New("")
	defer p.Close()
	p.SetSoftRateMax(time.Hour)
	p.Add(&auth.Auth{UID: "u1"})
	p.SetCredits("u1", 1000)
	p.CooldownSoftForModel("u1", 60*time.Second, time.Time{}, "glm-5.3", "6004 model rate limit")
	st, _ := p.Status("u1")
	if st.Cooling || !st.Until.IsZero() || st.CoolKind != "" || st.SoftStreak != 0 {
		t.Fatalf("model-level no-reset 6004 must not cool account: %+v", st)
	}
	if len(st.RateLimitedModels) != 1 || st.RateLimitedModels[0].Model != "glm-5.3" {
		t.Fatalf("model ledger missing: %+v", st.RateLimitedModels)
	}
	if d := st.RateLimitedModels[0].Until.Sub(time.Now()); d < 55*time.Second || d > 61*time.Second {
		t.Fatalf("first model backoff=%v want ~60s", d)
	}
	if got := p.PickExcludingForRealm(nil, "other-model", ""); got == nil || got.UID != "u1" {
		t.Fatalf("other model must stay available, got %+v", got)
	}
	if got := p.PickExcludingForRealm(nil, "glm-5.3", ""); got != nil {
		t.Fatalf("limited model must be skipped, got %+v", got)
	}
	// 冷却中再次 6004：不推进、不延长。
	before := st.RateLimitedModels[0].Until
	p.CooldownSoftForModel("u1", 60*time.Second, time.Time{}, "glm-5.3", "6004 model rate limit")
	p.mu.RLock()
	mc := p.byUID["u1"].modelCooldowns["glm-5.3"]
	p.mu.RUnlock()
	if !mc.Until.Equal(before) || mc.RateStreak != 1 {
		t.Fatalf("cooldown probe changed deadline/streak: %+v", mc)
	}
	// 到期后再命中：模型级退避翻倍到 120s。
	p.mu.Lock()
	mc.Until = time.Now().Add(-time.Second)
	p.byUID["u1"].modelCooldowns["glm-5.3"] = mc
	p.mu.Unlock()
	p.CooldownSoftForModel("u1", 60*time.Second, time.Time{}, "glm-5.3", "6004 model rate limit")
	p.mu.RLock()
	mc = p.byUID["u1"].modelCooldowns["glm-5.3"]
	p.mu.RUnlock()
	if d := time.Until(mc.Until); d < 110*time.Second || d > 121*time.Second || mc.RateStreak != 2 {
		t.Fatalf("second model backoff=%v streak=%d want ~120s/2", d, mc.RateStreak)
	}
}

// TestCooldownSoftForModelNoResetPersistStreak 模型级无 reset 退避计数持久化，重启不回退基数。
func TestCooldownSoftForModelNoResetPersistStreak(t *testing.T) {
	dir := t.TempDir()
	fp := dir + "/state.json"
	p := New(fp)
	p.Add(&auth.Auth{UID: "u1"})
	p.SetSoftRateMax(time.Hour)
	p.CooldownSoftForModel("u1", time.Minute, time.Time{}, "glm-5.3", "6004 model rate limit")
	p.Flush()
	p2 := New(fp)
	p2.Add(&auth.Auth{UID: "u1"})
	p2.mu.RLock()
	mc := p2.byUID["u1"].modelCooldowns["glm-5.3"]
	p2.mu.RUnlock()
	if mc.RateStreak != 1 {
		t.Fatalf("restored model rate_streak=%d want 1", mc.RateStreak)
	}
}

// TestBlockModelBackoffPreserves6004Deadline 6004 与 11102 并发/先后到达：
// 11102 不得缩短 6004 截止，清除 11102 后 6004 冷却仍生效。
func TestBlockModelBackoffPreserves6004Deadline(t *testing.T) {
	p := New("")
	defer p.Close()
	p.Add(&auth.Auth{UID: "u1"})
	// 6004 无 reset：有界退避 60s。
	p.CooldownSoftForModel("u1", time.Minute, time.Time{}, "glm-5.3", "6004 model rate limit")
	p.mu.RLock()
	rateUntil := p.byUID["u1"].modelCooldowns["glm-5.3"].Until
	p.mu.RUnlock()
	// 并发 11102 到达：不得缩短 6004 截止。
	p.BlockModelBackoff("u1", "glm-5.3", "11102 model not available")
	p.mu.RLock()
	mc := p.byUID["u1"].modelCooldowns["glm-5.3"]
	p.mu.RUnlock()
	if mc.Until.Before(rateUntil) {
		t.Fatalf("11102 shortened 6004 deadline: %v -> %v", rateUntil, mc.Until)
	}
	// 随后 11102 成功恢复清除：6004 冷却仍需保留到 rateUntil。
	p.BlockModelClear("u1", "glm-5.3")
	p.mu.RLock()
	mc2, ok := p.byUID["u1"].modelCooldowns["glm-5.3"]
	p.mu.RUnlock()
	if !ok || mc2.Until.Before(rateUntil) || mc2.Reason != "6004 model rate limit" {
		t.Fatalf("clear 11102 lost 6004 cooldown: ok=%v mc=%+v", ok, mc2)
	}
	p.mu.Lock()
	p.byUID["u1"].modelCooldowns["glm-5.3"] = modelCooldown{}
	p.mu.Unlock()
}

// TestModelBackoffStreakSurvivesPickPrune 无 reset 6004 退避过期后经 pick prune
// 仍保留 RateStreak，下一次 6004 继续指数（而不是永远 60s）。
func TestModelBackoffStreakSurvivesPickPrune(t *testing.T) {
	withNoPickGap(t)
	p := New("")
	defer p.Close()
	p.SetSoftRateMax(time.Hour)
	p.Add(&auth.Auth{UID: "u1"})
	p.CooldownSoftForModel("u1", time.Minute, time.Time{}, "glm-5.3", "6004 model rate limit")
	// 模拟冷却到期后正常请求触发 prune。
	p.mu.Lock()
	mc := p.byUID["u1"].modelCooldowns["glm-5.3"]
	mc.Until = time.Now().Add(-time.Second)
	p.byUID["u1"].modelCooldowns["glm-5.3"] = mc
	p.mu.Unlock()
	_ = p.PickExcludingForRealm(nil, "other", "")
	p.mu.RLock()
	kept := p.byUID["u1"].modelCooldowns["glm-5.3"]
	p.mu.RUnlock()
	if kept.RateStreak != 1 {
		t.Fatalf("prune lost rate streak: %+v", kept)
	}
	p.CooldownSoftForModel("u1", time.Minute, time.Time{}, "glm-5.3", "6004 model rate limit")
	p.mu.RLock()
	mc2 := p.byUID["u1"].modelCooldowns["glm-5.3"]
	p.mu.RUnlock()
	if d := time.Until(mc2.Until); d < 110*time.Second || d > 121*time.Second || mc2.RateStreak != 2 {
		t.Fatalf("second episode backoff=%v streak=%d want ~120s/2", d, mc2.RateStreak)
	}
}

// TestModelBackoffRecordedDuringActiveBlockAndRestoredByClear 无 reset 6004 在已有
// 活跃 11102 负缓存时不得被丢弃：保留 11102 语义同时记录 RateUntil/RateBackoff/
// RateStreak；清除负缓存后 6004 冷却仍按 RateUntil 生效，重复 11102 不抹掉退避信息。
func TestModelBackoffRecordedDuringActiveBlockAndRestoredByClear(t *testing.T) {
	p := New("")
	defer p.Close()
	p.SetSoftRateMax(time.Hour)
	p.Add(&auth.Auth{UID: "u1"})
	p.BlockModelBackoff("u1", "glm-5.3", "11102 model not available")
	p.CooldownSoftForModel("u1", 60*time.Second, time.Time{}, "glm-5.3", "6004 model rate limit")
	p.mu.RLock()
	mc := p.byUID["u1"].modelCooldowns["glm-5.3"]
	p.mu.RUnlock()
	if mc.RateStreak != 1 || !mc.RateBackoff || mc.RateUntil.IsZero() {
		t.Fatalf("no-reset 6004 was dropped during active 11102 block: %+v", mc)
	}
	if !mc.RateUntil.After(time.Now()) {
		t.Fatalf("RateUntil not in future: %+v", mc)
	}
	// 再次 11102：必须保留 6004 退避元数据。
	p.BlockModelBackoff("u1", "glm-5.3", "11102 model not available")
	p.mu.RLock()
	mc = p.byUID["u1"].modelCooldowns["glm-5.3"]
	p.mu.RUnlock()
	if mc.RateStreak != 1 || !mc.RateBackoff || mc.RateUntil.IsZero() {
		t.Fatalf("second 11102 cleared mixed 6004 metadata: %+v", mc)
	}
	rateUntil := mc.RateUntil
	p.BlockModelClear("u1", "glm-5.3")
	p.mu.RLock()
	mc2, ok := p.byUID["u1"].modelCooldowns["glm-5.3"]
	p.mu.RUnlock()
	if !ok || mc2.Until.Before(rateUntil) || !strings.HasPrefix(mc2.Reason, "6004") || mc2.RateStreak != 1 {
		t.Fatalf("clear 11102 lost mixed 6004 backoff: ok=%v mc=%+v", ok, mc2)
	}
	if got := p.PickExcludingForRealm(nil, "glm-5.3", ""); got != nil {
		t.Fatalf("model must remain cooling after clearing 11102, got %+v", got)
	}
}

// TestNoteModelCostShortChatResetsBackoffStreak 短聊天成功也必须清 RateStreak/过期墓碑。
func TestNoteModelCostShortChatResetsBackoffStreak(t *testing.T) {
	p := New("")
	defer p.Close()
	p.Add(&auth.Auth{UID: "u1"})
	p.CooldownSoftForModel("u1", time.Minute, time.Time{}, "glm-5.3", "6004 model rate limit")
	p.mu.Lock()
	mc := p.byUID["u1"].modelCooldowns["glm-5.3"]
	mc.Until = time.Now().Add(-time.Second) // 过期墓碑
	p.byUID["u1"].modelCooldowns["glm-5.3"] = mc
	p.mu.Unlock()
	p.NoteModelCost("u1", "glm-5.3", 1, 10) // tokens < modelCostMinTokens
	p.mu.RLock()
	_, exists := p.byUID["u1"].modelCooldowns["glm-5.3"]
	p.mu.RUnlock()
	if exists {
		t.Fatal("short successful chat must clear expired model backoff tombstone")
	}
	// 活跃冷却中的短成功只清 streak，不抹掉剩余冷却。
	p.CooldownSoftForModel("u1", time.Minute, time.Time{}, "glm-5.3", "6004 model rate limit")
	p.NoteModelCost("u1", "glm-5.3", 1, 10)
	p.mu.RLock()
	active := p.byUID["u1"].modelCooldowns["glm-5.3"]
	p.mu.RUnlock()
	if active.RateStreak != 0 || !active.active(time.Now()) {
		t.Fatalf("short success should reset streak but keep active deadline: %+v", active)
	}
}

// TestResetAtDuringActiveBlockUpdatesDeadlineAndClearsBackoff 活跃 11102 负缓存
// 叠加权威 resetAt 6004 时，6004 生效；清除 11102 后 6004 仍保留到 ResetAt。
func TestResetAtDuringActiveBlockUpdatesDeadlineAndClearsBackoff(t *testing.T) {
	p := New("")
	defer p.Close()
	p.SetSoftRateMax(time.Hour)
	p.Add(&auth.Auth{UID: "u1"})
	p.BlockModelBackoff("u1", "glm-5.3", "11102 model not available")
	reset := time.Now().Add(3 * time.Hour)
	p.CooldownSoftForModel("u1", time.Minute, reset, "glm-5.3", "6004 model rate limit")
	p.mu.RLock()
	mc := p.byUID["u1"].modelCooldowns["glm-5.3"]
	p.mu.RUnlock()
	if !mc.ResetAt.Equal(reset) || mc.RateBackoff || mc.RateStreak != 0 {
		t.Fatalf("resetAt mixed entry not normalized: %+v", mc)
	}
	if mc.Until.Before(time.Now().Add(50 * time.Minute)) {
		t.Fatalf("Until must be raised to capped reset deadline: %+v", mc)
	}
	p.BlockModelClear("u1", "glm-5.3")
	p.mu.RLock()
	mc2, ok := p.byUID["u1"].modelCooldowns["glm-5.3"]
	p.mu.RUnlock()
	if !ok || !mc2.ResetAt.Equal(reset) || mc2.Until.Before(time.Now().Add(50*time.Minute)) {
		t.Fatalf("clearing 11102 lost 6004 resetAt deadline: ok=%v mc=%+v", ok, mc2)
	}
}

func TestModelBackoffAuthoritativeResetAndAvailability(t *testing.T) {
	p := New("")
	defer p.Close()
	p.SetSoftRateMax(time.Hour)
	p.Add(&auth.Auth{UID: "u1"})
	p.BlockModelBackoff("u1", "m", "11102 model not available")
	p.CooldownSoftForModel("u1", 10*time.Minute, time.Time{}, "m", "6004 model rate limit")
	p.CooldownSoftForModel("u1", 10*time.Minute, time.Now().Add(5*time.Minute), "m", "6004 model rate limit")
	mc := p.byUID["u1"].modelCooldowns["m"]
	if mc.ResetAt.IsZero() || time.Until(mc.ResetAt) > 6*time.Minute || time.Until(mc.ResetAt) < 4*time.Minute {
		t.Fatalf("resetAt = %v, want ~5m", mc.ResetAt)
	}
	if time.Until(mc.Until) > 6*time.Minute {
		t.Fatalf("Until = %v, stale backoff overrides authoritative ResetAt", mc.Until)
	}
	if deadline := mc.deadline(); time.Until(deadline) > 6*time.Minute {
		t.Fatalf("deadline = %v, want resetAt ~5m", deadline)
	}
	// mixed 11102 + backoff reports model_cooling (not model_missing with 0 wait)
	p2 := New("")
	defer p2.Close()
	p2.Add(&auth.Auth{UID: "u2"})
	p2.BlockModelBackoff("u2", "m", "11102 model not available")
	p2.CooldownSoftForModel("u2", 10*time.Minute, time.Time{}, "m", "6004 model rate limit")
	reason, wait := p2.Unavailability("cn", "m")
	if reason != "model_cooling" || wait <= 0 {
		t.Fatalf("Unavailability = (%q, %v), want (model_cooling, >0)", reason, wait)
	}
}

func TestModelBackoffSuccessWithoutUsageClearsStreak(t *testing.T) {
	p := New("")
	defer p.Close()
	p.SetSoftRateMax(time.Hour)
	p.Add(&auth.Auth{UID: "u1"})
	p.CooldownSoftForModel("u1", time.Minute, time.Time{}, "m", "6004 model rate limit")
	// Force expired active backoff state to observe streak reset path.
	mc := p.byUID["u1"].modelCooldowns["m"]
	mc.Until = time.Now().Add(-time.Second)
	p.byUID["u1"].modelCooldowns["m"] = mc
	// success without usage/tokens must clear streak
	p.NoteModelCost("u1", "m", 0, 0)
	p.CooldownSoftForModel("u1", time.Minute, time.Time{}, "m", "6004 model rate limit")
	mc = p.byUID["u1"].modelCooldowns["m"]
	if time.Until(mc.Until) > 2*time.Minute {
		t.Fatalf("streak not cleared: Until=%v, want ~1m", mc.Until)
	}
}
