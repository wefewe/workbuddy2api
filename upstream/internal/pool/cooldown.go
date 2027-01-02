// 冷却与熔断：Cooldown（固定时长账号级冷却）、CooldownSoftRate（账号级软冷却，对齐
// 上游重置时间或有界退避）、CooldownSoftForModel（模型级软冷却，对齐重置墙钟）、
// 软冷却封顶、熔断失败累计、签到解冻（ReenableIfCredits/reviveCoolingLocked）。
package pool

import (
	"strings"
	"time"
)

// SetCredits 只更新账号余额总量，不动快过架子集（creditsExpiring）——
// 上游未回报分桶时的兼容入口，语义与 SetCreditsDetailed 的区别已由
// expiring_test.go:TestSetCreditsLeavesExpiringUnchanged 锚定。
// DeptestOnly: 全库仅测试引用（pool 的 cost/expiring/inflight_global/race_stress/
// bench 与 server 的 handler_test 等）；生产写余额全走 SetCreditsDetailed
// （scheduler.go 签到时调用），本入口无生产调用方。保留是因为它是「总量更新」
// 与「总量+分桶更新」的语义对照锚点（删掉则 expiring 的向后兼容行为失去断言）。
func (p *Pool) SetCredits(uid string, credits int64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if e, ok := p.byUID[uid]; ok {
		e.credits = credits
		e.zeroBalance = nil
		e.balanceChangedLocked()
		p.dirty.Store(true)
	}
}

// SetCreditsDetailed 更新账号余额总量 + 快过架子集（签到时调用，供优先消耗快过期积分）。
// expiring 会被钳到 [0, credits]：上游分桶异常时不污染权重。
func (p *Pool) SetCreditsDetailed(uid string, credits, expiring int64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if e, ok := p.byUID[uid]; ok {
		if expiring < 0 {
			expiring = 0
		}
		if expiring > credits {
			expiring = credits
		}
		e.credits = credits
		e.creditsExpiring = expiring
		e.creditExpiry = nil
		e.zeroBalance = nil
		e.balanceChangedLocked()
		p.dirty.Store(true)
	}
}

// Cooldown 冷却账号至 now+d（即时冷却：CoolSoft 429 / CoolHard 余额耗尽）。
//
// 重构后本入口是「固定时长的账号级冷却」，不再做两件旧事：
//   - 不再喂熔断器失败计数：熔断器只对「反复失败」（NoteError，5xx）退避。
//     软限流/余额耗尽各有权威恢复时刻（重置墙钟 / 04:00 签到），再并入"连续失败"
//     会让用户正常重试越堆越厚。熔断语义由 NoteError 唯一驱动（与 until 正交保持）。
//   - 不再做 softStreak 指数堆加：固定 d 即最终时长。CoolSoft 的精确对齐请用
//     CooldownSoftUntil（有界、对齐上游重置时间）。
func (p *Pool) Cooldown(uid string, kind CoolKind, d time.Duration, reason string, scope ...ReplyScope) {
	p.setCooldown(uid, kind, d, reason, kind == CoolHard || reason == "余额不足", scope...)
}

func (p *Pool) setCooldown(uid string, kind CoolKind, d time.Duration, reason string, credit bool, scope ...ReplyScope) {
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.cooldownTargetLocked(uid, scope)
	if e == nil || (d <= 0 && p.byUID[uid] == nil) || (e.disabled && (!credit || !isReauthReason(e.reason))) {
		return
	}
	now := time.Now()
	until := now.Add(d)
	if credit {
		// 即使较短的新余额耗尽回执不延长原窗口，它也让此前发出的查询失效。
		e.balanceChangedLocked()
		p.dirty.Store(true)
	}
	if e.creditCooling(now) {
		if !credit || (e.coolKind == CoolHard && kind != CoolHard) || !until.After(e.until) {
			return
		}
	} else if !credit && !until.After(e.until) && (d != 0 || e.rateLimit.active(now) != nil) {
		// A zero duration may retire a local backoff only.
		return
	}
	e.until, e.coolKind = until, kind
	if !e.disabled {
		e.reason = reason
	}
	e.creditWait = credit && kind == CoolSoft
	e.pruneExpiredModelCooldowns(now)
	p.dirty.Store(true)
}

// CooldownSoftForModel 429 的**模型级**软冷却入口（issue #31）：把该模型的冷却截止
// 精确对齐到上游重置墙钟（不做指数堆加、不做 softStreak 计数）。
//
//   - resetAt 非零（带解析时间）→ modelCooldowns[model].Until = min(resetAt,
//     now+softRateMax)，ResetAt 记录上游原始墙钟（台账 ResetAt）。不写 until
//     （全账号级冷却不受模型级限流污染），切模型即可用（模型豁免）。
//   - resetAt 零值（无时间文案）→ 有界退避：base 起按 softStreak 翻倍、封顶
//     softRateMax，且**在软冷却中**（until 未到期）时不推进/不延长（兜底探测不再把
//     冷却越堆越厚）。不记录模型（不豁免）。
//
// 与旧实现的差异：有上游重置时间时绝对不做指数堆加（旧实现 softStreak 计数含
// 死逻辑，纯属库房麻痹）；无重置时间时，「冷却中兜底探测再 429」不再 softStreak++
// 翻倍——这正是用户「全池被推到 2h 封顶」的元凶。
func (p *Pool) CooldownSoftForModel(uid string, base time.Duration, resetAt time.Time, model, reason string, scope ...ReplyScope) {
	if model == "" {
		// 没有模型维度时只能按账号级处理（兼容旧调用 / 搜索等无模型请求）。
		p.CooldownSoftRate(uid, base, resetAt, reason, scope...)
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.cooldownTargetLocked(uid, scope)
	now := time.Now()
	if e == nil {
		return
	}
	if resetAt.IsZero() {
		// 无解析时间（6004 仅文案/字段缺失）：仍然只锁该模型，按模型级有界
		// 退避（base 起按 RateStreak 翻倍、封顶 softRateMax）；绝不写账号级
		// until，否则账号其它模型会被连带冷却，违背 6004 的模型豁免语义。
		p.cooldownSoftModelBackoffLocked(e, base, model, reason, now)
		return
	}
	if !resetAt.After(now) {
		return
	}
	if e.modelCooldowns == nil {
		e.modelCooldowns = map[string]modelCooldown{}
	}
	// Keep both limits if an older model-block response and a newer
	// rate-limit response complete in either order.
	mc := e.modelCooldowns[model]
	if !resetAt.After(mc.ResetAt) {
		return
	}
	capped := p.cappedSoftUntilLocked(now, resetAt)
	if mc.blockActive(now) {
		// 活跃 11102/11158 负缓存叠加权威 resetAt：保留负缓存 Reason/Hits 与
		// 可清除语义（BlockModelClear 必须能清掉 11102），把 6004 权威时刻记在
		// ResetAt；Until 只做展示/共享截止提升，原无 reset 退避元数据被权威
		// 时刻取代。否则 11102 恢复后会被误当成 6004 或产生虚假退避。
		if mc.Until.Before(capped) {
			mc.Until = capped
		}
		if mc.RateBackoff && mc.ResetAt.IsZero() && mc.Until.After(capped) {
			mc.Until = capped
		}
		mc.ResetAt = resetAt
		mc.RateBackoff = false
		mc.RateStreak = 0
		mc.RateUntil = time.Time{}
	} else {
		mc = modelCooldown{Until: capped, Reason: reason, ResetAt: resetAt, RateStreak: 0}
	}
	e.modelCooldowns[model] = mc
	p.dirty.Store(true)
}

// cooldownSoftModelBackoffLocked 模型级无重置时间的有界指数退避（调用方持 p.mu）。
// 规则与账号级 CooldownSoftRate 对齐：只在进入一次新的模型冷却时 streak+1，
// 冷却中的再次 429 不推进、不延长；成功/显式重置时间会清零 RateStreak。
func (p *Pool) cooldownSoftModelBackoffLocked(e *entry, base time.Duration, model, reason string, now time.Time) {
	if e.modelCooldowns == nil {
		e.modelCooldowns = map[string]modelCooldown{}
	}
	mc := e.modelCooldowns[model]
	if mc.rateActive(now) {
		return // 兜底探测/并发重试不得把模型冷却越堆越厚。
	}
	// 活跃的 11102/11158 负缓存不是 6004 冷却：不能把无 reset 的 6004 整条丢掉，
	// 否则负缓存先到期时 6004 约束会消失。把 6004 期限单独记在 RateUntil/
	// RateBackoff/RateStreak（保留负缓存的 Reason/Hits），并让 Until 覆盖两者。
	if mc.active(now) {
		streak := mc.RateStreak + 1
		if streak < 1 {
			streak = 1
		}
		until := now.Add(p.softDurationLocked(base, streak))
		if mc.RateUntil.After(until) {
			until = mc.RateUntil
		}
		mc.RateUntil = until
		mc.RateBackoff = true
		mc.RateStreak = streak
		if mc.Until.Before(until) {
			mc.Until = until
		}
		e.modelCooldowns[model] = mc
		p.dirty.Store(true)
		return
	}
	streak := mc.RateStreak + 1
	if streak < 1 {
		streak = 1
	}
	until := now.Add(p.softDurationLocked(base, streak))
	e.modelCooldowns[model] = modelCooldown{
		Until:       until,
		Reason:      reason,
		RateStreak:  streak,
		RateBackoff: true,
	}
	p.dirty.Store(true)
}

// BlockModelBackoff 11102「该后端无此模型」的 (账号, 模型) 负缓存入口（handler.applyErrorPolicy
// 调用）。复用 modelCooldowns 机制（不新建平行状态）：写 modelCooldowns[model]，Until 为指数退避
// TTL，选号侧 healthyForModel 自动对该账号避开该模型。
//
// 语义与 6004 正交：6004 是「模型被限流、对齐重置墙钟」，本入口是「官方确定该后端无此模型、
// 重试无意义，只能换模型/换账号」。退避按 reference model_blocks.py 口径（吸收语义、不抄实现）：
//   - 首次命中 TTL = modelBlockBaseTTL（6h）；
//   - 半开到期后允许放行重试；再次命中 Hits++ → TTL = base × 2^min(hits-1, modelBlockShift)；
//   - 封顶 modelBlockMaxTTL（24h，最多一天再试一次）；
//   - 该模型请求成功即由 BlockModelClear 清除（注意：6004 的 NoteSuccess 不清 modelCooldowns，
//     故清理必须由 handler 在成功且 model 命中 11102 条目时显式调用，见 BlockModelClear）。
//
// 如果同模型已有 6004，则同时保留 ResetAt。清除负缓存时不得清除该期限。
func (p *Pool) BlockModelBackoff(uid, model, reason string, scope ...ReplyScope) {
	if uid == "" || model == "" {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.cooldownTargetLocked(uid, scope)
	if e == nil {
		return
	}
	now := time.Now()
	hits := 0
	if e.modelCooldowns != nil {
		hits = e.modelCooldowns[model].Hits
	}
	hits++
	ttl := modelBlockBaseTTL
	if d := ttl * (1 << uint(min(hits-1, modelBlockShift))); d < modelBlockMaxTTL {
		ttl = d
	} else {
		ttl = modelBlockMaxTTL
	}
	if e.modelCooldowns == nil {
		e.modelCooldowns = map[string]modelCooldown{}
	}
	mc := e.modelCooldowns[model]
	until := now.Add(ttl)
	// Existing 11102/11158 negative-cache entries keep their block semantics.
	// A 6004 rate-limit entry is a different constraint: 11102 must not shorten
	// its deadline, and clearing 11102 later must not delete the 6004 cooldown.
	// In that mixed case only lengthen the deadline and leave the 6004 reason/
	// rate-backoff metadata untouched (Hits remains 0).
	active := mc.active(now)
	if active && strings.HasPrefix(mc.Reason, "6004") {
		// Preserve the 6004 deadline separately so BlockModelClear(11102) restores it.
		if mc.RateUntil.IsZero() {
			mc.RateUntil = mc.deadline()
		}
		if mc.Until.After(until) {
			until = mc.Until
		}
		mc.Until, mc.Reason, mc.Hits = until, reason, hits
		e.modelCooldowns[model] = mc
		p.dirty.Store(true)
		return
	}
	// 仅无 reset 的 6004 退避才带入 RateBackoff/RateStreak；权威 ResetAt 条目
	// 不携带旧退避元数据（RateUntil 只用于无 reset 混合场景的 6004 截止恢复）。
	rateMixed := active && mc.ResetAt.IsZero() && (mc.RateUntil.After(now) ||
		(mc.RateBackoff && mc.RateStreak > 0 && !mc.RateUntil.IsZero() && now.Sub(mc.RateUntil) <= time.Hour))
	if active && mc.blockActive(now) {
		if mc.Until.After(until) {
			until = mc.Until
		}
		if mc.RateUntil.After(until) {
			until = mc.RateUntil
		}
		if strings.HasPrefix(mc.Reason, "11158") {
			reason = mc.Reason
		}
	}
	mc.Until, mc.Reason, mc.Hits = until, reason, hits
	if !rateMixed {
		mc.RateBackoff = false
		mc.RateStreak = 0
		if mc.ResetAt.IsZero() {
			mc.RateUntil = time.Time{}
		}
	}
	if mc.ResetAt.IsZero() && !rateMixed {
		mc.RateUntil = time.Time{}
	}
	e.modelCooldowns[model] = mc
	p.dirty.Store(true)
}

// BlockModelClear 清除 (账号, 模型) 的 11102 负缓存条目（该模型实测又通了）。半开探测或正常
// 请求对该模型成功后调用（handler 成功路径）。只清 11102 条目、不碰 6004 独立冷却表——
// 6004 有自身上游重置墙钟语义，成功不该抹掉（见 NoteSuccess 注释）。reason 前缀判定区分两者：
// 11102 条目的 reason 恒以 "11102" 开头（见上游 BlockModelReason）。
func (p *Pool) BlockModelClear(uid, model string, scope ...ReplyScope) {
	if uid == "" || model == "" {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	e, ok := p.byUID[uid]
	if !ok || !scopeMatches(e, scope) || len(e.modelCooldowns) == 0 {
		return
	}
	mc, exists := e.modelCooldowns[model]
	if !exists || !strings.HasPrefix(mc.Reason, "11102") {
		return
	}
	clearModelBlock(e, model, mc, time.Now())
	if len(e.modelCooldowns) == 0 {
		e.modelCooldowns = nil
	}
	p.dirty.Store(true)
}

// ClearModelBlocks 清掉**所有账号**上该模型的 11102 负缓存，返回清理条数。
//
// 背景：上游 11102 有时是瞬时故障（模型注册表抖动 / 灰度切换）。一次抖动会让每个
// 被选中的账号各写一条 6h 起的指数退避负缓存，全池写满后对外就是「一整天 503
// no_healthy_account」，而模型其实早已恢复（实测 20/20 账号直连均 200）。
//
// 选号侧发现「该模型 0 个可用账号」时调用本方法自愈：清一次、重试一次。
// 只清 reason 以 "11102" 开头的条目，不碰 6004 的独立冷却表。
func (p *Pool) ClearModelBlocks(model string) int {
	return p.ClearModelBlocksForRealm(model, "")
}

// ClearModelBlocksForRealm 只清除本次请求所属版本的 11102 负缓存。
// 未指定版本时沿用全池语义。检查原始版本，防止关闭国际版时将其缓存误当成国内版。
func (p *Pool) ClearModelBlocksForRealm(model, realm string) int {
	if model == "" {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for _, e := range p.byUID {
		if len(e.modelCooldowns) == 0 || !e.a.RealmAllowed() || (realm != "" && e.a.NativeRealm() != realm) {
			continue
		}
		mc, ok := e.modelCooldowns[model]
		if !ok || !strings.HasPrefix(mc.Reason, "11102") {
			continue
		}
		clearModelBlock(e, model, mc, time.Now())
		if len(e.modelCooldowns) == 0 {
			e.modelCooldowns = nil
		}
		n++
	}
	if n > 0 {
		p.dirty.Store(true)
	}
	return n
}

// CooldownSoftRate 429/限流文案的**账号级**软冷却入口（handler.applyErrorPolicy 调用）。
//
// 语义：
//   - resetAt 非零时单独保存权威恢复时间，即使在途的余额响应覆盖当前冷却，
//     账号仍须等待服务端限流结束。
//   - resetAt 零值且**不在冷却中**（首次/恢复后的新限流）→ 有界退避：按 softStreak
//     指数退避并封顶 softRateMax（默认 2h，并经 softDurationLocked 统一封顶）。
//     softStreak 只在真正进入一次新冷却时计数，由 NoteSuccess/reviveCoolingLocked
//     清零（既有恢复语义）。
//   - resetAt 零值且**已在软冷却中**（兜底探测再次撞 429）→ 不推进 streak、不延长
//     until：用户重试/并发兜底探测不得把冷却越堆越厚——这正是旧实现「越重试越冷、
//     全池被推到 2h 封顶」的元凶（每次探测都 softStreak++ 指数翻倍）。
func (p *Pool) CooldownSoftRate(uid string, base time.Duration, resetAt time.Time, reason string, scope ...ReplyScope) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if e := p.cooldownTargetLocked(uid, scope); e != nil {
		p.cooldownSoftRateLocked(e, base, resetAt, reason)
	}
}

func (p *Pool) cooldownSoftRateLocked(e *entry, base time.Duration, resetAt time.Time, reason string) {
	now := time.Now()
	until := resetAt
	if !resetAt.After(now) {
		// A late/stale timestamp never shortens an existing wait.
		if e.serviceRateLimited(now) || (!serviceRateReason(reason) && now.Before(e.until) && !e.creditCooling(now)) {
			return
		}
		until = now.Add(p.softDurationLocked(base, e.softStreak+1))
		e.softStreak++
	}
	if !until.After(now) {
		return
	}
	if e.rateLimit != nil && !until.After(e.rateLimit.Until) {
		return
	}
	// A concurrent local 404 or a balance update may replace e.until, but may
	// never remove the independent service hold, even without a reset clock.
	if resetAt.After(now) || serviceRateReason(reason) || p.fixedAccountsLocked() || e.creditCooling(now) || e.disabled {
		e.rateLimit = &accountRateLimit{Until: until, Reason: reason}
	}
	if !e.disabled && !e.creditCooling(now) && until.After(e.until) {
		e.until, e.coolKind, e.reason = until, CoolSoft, reason
		e.creditWait = false
	}
	e.pruneExpiredModelCooldowns(now)
	p.dirty.Store(true)
}

// A service rate limit is independent of balance recovery and re-login.
// Instances are immutable so the persisted snapshot can safely share it.
type accountRateLimit struct {
	Until  time.Time `json:"until"`
	Reason string    `json:"reason,omitempty"`
}

func (r *accountRateLimit) active(now time.Time) *accountRateLimit {
	if r != nil && now.Before(r.Until) {
		return r
	}
	return nil
}

func (s stateAccount) activeRateLimit(now time.Time) *accountRateLimit {
	if s.RateLimit != nil {
		return s.RateLimit.active(now)
	}
	// Older snapshots only saved the terminal time and a fixed reason.
	// Do not infer service deadlines from free-form text or expired timers.
	if s.Disabled || s.CoolKind != CoolSoft || !s.Until.After(now) {
		return nil
	}
	switch s.Reason {
	case "429 rate limit (retry-after)", "waf 403 block (retry-after)":
		return &accountRateLimit{Until: s.Until, Reason: s.Reason}
	case "429 rate limit":
		if s.SoftStreak == 0 {
			return &accountRateLimit{Until: s.Until, Reason: s.Reason}
		}
	}
	return nil
}

func (e *entry) accountUntil() time.Time {
	if e.rateLimit != nil && e.rateLimit.Until.After(e.until) {
		return e.rateLimit.Until
	}
	return e.until
}

func (e *entry) creditCooling(now time.Time) bool {
	return now.Before(e.until) && (e.coolKind == CoolHard || e.creditWait || e.reason == "余额不足")
}

func (mc modelCooldown) blockActive(now time.Time) bool {
	return mc.Until.After(now) && (mc.Hits > 0 ||
		strings.HasPrefix(mc.Reason, "11102") || strings.HasPrefix(mc.Reason, "11158"))
}

func clearModelBlock(e *entry, model string, mc modelCooldown, now time.Time) {
	if mc.RateUntil.After(now) {
		e.modelCooldowns[model] = modelCooldown{
			Until: mc.RateUntil, ResetAt: mc.ResetAt, Reason: "6004 model rate limit",
			RateStreak: mc.RateStreak, RateBackoff: mc.RateBackoff,
		}
		return
	}
	if mc.ResetAt.After(now) {
		e.modelCooldowns[model] = modelCooldown{
			Until: mc.ResetAt, ResetAt: mc.ResetAt, Reason: "6004 model rate limit",
			RateStreak: mc.RateStreak,
		}
		return
	}
	// 无 reset 6004 的退避墓碑：保留 RateStreak 到距截止 1h，供下一次 6004 续指数。
	if mc.RateBackoff && mc.RateStreak > 0 && !mc.RateUntil.IsZero() && now.Sub(mc.RateUntil) <= time.Hour {
		e.modelCooldowns[model] = modelCooldown{
			Until: mc.RateUntil, RateStreak: mc.RateStreak, RateBackoff: true,
		}
		return
	}
	delete(e.modelCooldowns, model)
}

// cappedSoftUntilLocked 把上游重置墙钟截断到 softRateMax（now+softRateMax 与 resetAt
// 取较早者）。resetAt 已过期（时钟偏移/文案过期）时日长短钳到时间零点附近，立即恢复。
// 调用方必须已持有 p.mu。
func (p *Pool) cappedSoftUntilLocked(now, resetAt time.Time) time.Time {
	cap := now.Add(p.softRateMaxOr())
	if !p.fixedAccountsLocked() && resetAt.After(cap) {
		return cap
	}
	if resetAt.After(now) {
		return resetAt
	}
	return now.Add(time.Millisecond)
}

// softRateMaxOr 返回生效的 softRateMax（未注入时按默认 2h），供封顶计算。
// 调用方必须已持有 p.mu。
func (p *Pool) softRateMaxOr() time.Duration {
	if p.softRateMax > 0 {
		return p.softRateMax
	}
	return defaultSoftRateMax
}

// softDurationLocked 按连续软冷却次数把基数 d 指数放大：d << (streak-1)，封顶 softRateMax。
// 包括第一次等待在内，先按上限检查，再移位以免溢出成较小的正值。
// 左移位数受 softStreakShiftMax 限制，避免 streak 极大时移位溢出。
// 调用方必须已持有 p.mu。
func (p *Pool) softDurationLocked(d time.Duration, streak int) time.Duration {
	cap := p.softRateMaxOr()
	shift := min(max(streak, 1)-1, softStreakShiftMax)
	if d <= 0 || d > cap>>shift {
		return cap
	}
	return d << shift
}

// recordBreakerFailureLocked 累计一次熔断失败；达到阈值则按指数退避熔断。
// 熔断与冷却（until）解耦：冷却按错误类别给固定时长，熔断则对"反复失败"逐次加长封禁。
// 调用方必须已持有 p.mu。
func (p *Pool) recordBreakerFailureLocked(e *entry) {
	e.fails++
	if e.fails < p.breakerThreshold {
		return
	}
	d := p.breakerCooldown
	for i := 0; i < e.retryCount; i++ {
		d *= 2
		if d >= p.breakerCooldownMax {
			d = p.breakerCooldownMax
			break
		}
	}
	// 触发熔断：重置失败计数供下一轮重新累计；retryCount 递增放大退避指数。
	e.fails = 0
	e.retryCount++
	e.breakerUntil = time.Now().Add(d)
}

// CooldownUntilTomorrow4AM 冷却到下一个 04:00（本地时区）。
// 用于 ErrHardCredit 场景：积分耗尽账号等签到任务（09:00/21:00）恢复。
//
// 配了 cooldown.credit_exhausted（分钟级时长）时不走这里：改用 **软冷却** 只退出
// 那一段，到期即回到候选池（P0：#78「不要等薅完积分冷却一整天」）。软冷却的时长
// 就是配置值、不做指数堆加（见 Cooldown 的说明），所以它**不会**被连续触发拉长。
func (p *Pool) CooldownUntilTomorrow4AM(uid string, reason string, scope ...ReplyScope) {
	p.mu.RLock()
	short := p.creditExhausted
	p.mu.RUnlock()
	if short > 0 {
		p.setCooldown(uid, CoolSoft, short, reason, true, scope...)
		return
	}
	now := time.Now()
	p.Cooldown(uid, CoolHard, nextDay4AM(now).Sub(now), reason, scope...)
}

// nextDay4AM 返回 now 之后最近的一个 04:00（与 now 同一时区）。
// now 在当天 04:00 之前（凌晨 00:00~04:00）时返回当天 04:00——此时签到尚未执行，
// 该窗内触发的硬冷却等当天签到即可恢复；返回次日会白冷约一天。
// 04:00 整及之后返回次日 04:00。
// time.Date 对日溢出自动进位（月末→下月 1 号、年末→下年 1 号），天然覆盖跨日/跨月/跨年。
func nextDay4AM(now time.Time) time.Time {
	if now.Hour() < 4 {
		return time.Date(now.Year(), now.Month(), now.Day(), 4, 0, 0, 0, now.Location())
	}
	return time.Date(now.Year(), now.Month(), now.Day()+1, 4, 0, 0, 0, now.Location())
}

// ReenableIfCredits 签到后解冻：仅当 remain > 0 且账号非禁用时，清冷却（余额恢复）。
// 注意：不碰熔断器——熔断到期（breakerUntil 过期）或下次 chat 成功（NoteSuccess）才恢复。
// reviveCoolingLocked 已迁至 transition.go（状态机迁移唯一权威实现）。
