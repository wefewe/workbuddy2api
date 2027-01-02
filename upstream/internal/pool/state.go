// 账号状态演进与查询：禁用/12153 连续计数判定、成功与错误入账、复活解冻，
// 以及状态查询（Status/AvailableUIDs/PickByUIDForModel/CountsDetailed/ServableNow/List）。
package pool

import (
	"crypto/hmac"
	"log"
	"sort"
	"time"

	"workbuddy2api/internal/auth"
	"workbuddy2api/internal/logfmt"
)

// Disable 永久禁用（session 死亡 / 账号级授权封禁），需人工重登后手工恢复或文件替换。
// 经 disableLocked 设置自动禁用。认证失败和明确的等待时间分别维护，见 transition.go。
func (p *Pool) Disable(uid, reason string, scope ...ReplyScope) {
	p.disable(uid, reason, nil, scope)
}

// DisableFor 只接受本次请求所用凭据的结果。重登后旧会话迟到的失败不作用于新会话。
func (p *Pool) DisableFor(a *auth.Auth, reason string, guard ...func() bool) {
	if a != nil && !supersededOnDisk(a, reason) {
		p.disable(a.UID, reason, a, nil, guard...)
	}
}

func (p *Pool) disable(uid, reason string, selected *auth.Auth, scope []ReplyScope, guard ...func() bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if e := p.selectedLocked(uid, selected, guard...); scopeMatches(e, scope) {
		// 同一批并发回复中，保留明确的账号限制和凭据撤销原因。
		if e.disabled && isReauthReason(reason) && (!isReauthReason(e.reason) || e.reason == "401 token revoked") {
			return
		}
		p.disableLocked(e, reason)
	}
}

// NoteSessionDead 记录一次 ErrSessionDead（12153）——**不立即禁用**。
// 旧行为一次 12153 即 Disable，但 12153 会被临时性触发（网络抖动/上游闪断/refresh
// 竞态），一次失败就永久杀号会误杀健康账号（P0-1 侦察：13 个 disabled 号全部 refresh
// 成功，是历史误判的受害者）。改为连续 sessionDeadThreshold 次才禁用：
// 计数 +1，达到阈值 → Disable（reason=12153 session dead）并清计数；
// refresh 成功 / 任意成功 / 手工复活 → ClearSessionDead 清计数。
// 返回 true 表示本次已达阈值并完成禁用。
// 已禁用账号不再累计，避免晚到的普通 401 改写明确的撤销或限制原因。
func (p *Pool) NoteSessionDead(uid string) bool {
	return p.NoteAuthFailure(uid, sessionDeadReason)
}

// NoteAuthFailure 记录一次**账号级授权失败**——12153 session 失效（ErrSessionDead）
// 与「无 12153 的纯 401」（ErrAuthRejected）共用同一套连续计数：
// 计数 +1，达到 sessionDeadThreshold → Disable（reason 由调用方给出）并清计数。
//
// 为什么两类共用一套计数：两者表达的是同一件事（凭证被上游拒绝），只是上游的
// 响应形态不同 —— 有业务码 12153 时能直接定性，没有时（APISIX 网关 401 页 / 空体）
// 只能靠连续命中来区分「偶发抖动」与「真失效」。共用计数意味着同一账号先撞 2 次
// 12153 再撞 1 次纯 401 也会被判死，这正是期望行为（凭证状态不会自己好转）。
func (p *Pool) NoteAuthFailure(uid, reason string) bool {
	return p.noteAuthFailure(uid, reason, nil)
}

// NoteAuthFailureFor 失败计数只归属当前凭据。
func (p *Pool) NoteAuthFailureFor(a *auth.Auth, reason string, guard ...func() bool) bool {
	return a != nil && !supersededOnDisk(a, reason) && p.noteAuthFailure(a.UID, reason, a, guard...)
}

func (p *Pool) noteAuthFailure(uid, reason string, selected *auth.Auth, guard ...func() bool) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	// 另一进程已完成续期，本地可能在下一次目录扫描前已原地采用它。
	// 先分隔新旧会话，再复核本次回执，防止旧结果跟着新计数一起入账。
	var observed auth.SessionObservation
	if e := p.selectedLocked(uid, selected); e != nil {
		observed = e.a.ObserveSession()
		p.observeRefreshLocked(e, observed, time.Now())
	}
	e := p.selectedLocked(uid, selected, guard...)
	if e == nil || e.disabled {
		return false
	}
	if reason == sessionDeadReason && selected != nil && e.expiredAccess != nil &&
		!e.expiredAccess.renewed && e.expiredAccess.session == generationOf(selected.RefreshSnapshot()) {
		e.expiredAccess.refused = true
	}
	e.sessionDeadFails++
	if e.sessionDeadFails < sessionDeadThreshold {
		e.failedSession = &observed
		p.dirty.Store(true)
		return false
	}
	e.resetSessionFailures()
	p.disableLocked(e, reason)
	return true
}

// 清零时一并释放对应的临时代次信息，不能跨账号或登录沿用。
func (e *entry) resetSessionFailures() {
	e.sessionDeadFails = 0
	e.failedSession = nil
}

// ClearSessionDead 清连续 12153 计数——账号被证明未死的任何时刻调用：
// refresh 成功（RunKeepaliveNow）、chat 成功（NoteSuccess）、手工复活（ReviveDisabled）。
func (p *Pool) ClearSessionDead(uid string) {
	p.clearSessionDead(uid, nil)
}

// ClearSessionDeadFor 旧任务的成功不应冲掉新会话的失败计数。
func (p *Pool) ClearSessionDeadFor(a *auth.Auth, guard ...func() bool) {
	if a != nil {
		p.clearSessionDead(a.UID, a, guard...)
	}
}

func (p *Pool) clearSessionDead(uid string, selected *auth.Auth, guard ...func() bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if e := p.selectedLocked(uid, selected, guard...); e != nil && e.sessionDeadFails != 0 {
		e.resetSessionFailures()
		p.dirty.Store(true)
	}
}

// ReviveDisabled 人工/端点复活入口：清除 disabled + reason + 连续 12153 计数，
// 账号回到池子（若无其他冷却/熔断则立即可选，健康检查自然接管）。
// **不改** Disabled 在选号/状态端点的既有语义：disabled 号依然不参与选号，
// 直到被本方法复活。不存在的 uid 为空操作。
// 注意：不动 manualDisabled —— 自动禁用与手动停用是独立的两位，本方法只解系统判定，
// 运维意图要由 SetManualDisabled(uid,false) 单独解除（否则一次 revive 会悄悄
// 把运维明确摘除的号放回选号池）。返回 true 表示本次确实清除了自动禁用。
func (p *Pool) ReviveDisabled(uid string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	e, ok := p.byUID[uid]
	if !ok || !e.disabled {
		return false
	}
	e.disabled = false
	e.reason = ""
	e.resetSessionFailures()
	p.dirty.Store(true)
	return true
}

// SetManualDisabled 运维手动停用/恢复（issue #138/#118）：置位时只摘除选号流量，
// 账号仍在池里——签到、token 保活、排程任务照常执行，凭证与积分是活的。
// 与自动禁用（Disabled）互相独立：本方法不清 disabled，也不清冷却/熔断维度；
// 恢复时同理只清 manualDisabled。两位都清空后账号自然回到选号池。
// 幂等：重复置位/清除不报错，重复操作只更新原因文案。
// 返回 (found, changed)：uid 不存在 → (false,false)；状态无变化 → (true,false)。
func (p *Pool) SetManualDisabled(uid string, disabled bool, reason string) (found, changed bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	e, ok := p.byUID[uid]
	if !ok {
		return false, false
	}
	if e.manualDisabled == disabled && (!disabled || e.manualReason == reason) {
		return true, false
	}
	p.setManualDisabledLocked(e, disabled, reason)
	if disabled && p.dropActiveLocked(uid) {
		p.drainLocked(e)
	}
	return true, true
}

// ManualDisabledState 读单个账号的手动停用态（供端点回显）。uid 不存在时 ok=false。
func (p *Pool) ManualDisabledState(uid string) (disabled bool, reason string, ok bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	e, found := p.byUID[uid]
	if !found {
		return false, "", false
	}
	return e.manualDisabled, e.manualReason, true
}

// ReenableIfCredits 签到后更新余额。余额为正且账号可用时清除余额相关等待，
// 仍有效的服务端限流、模型冷却、熔断和手动停用不受影响。
func (p *Pool) ReenableIfCredits(uid string, remain int64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if e, ok := p.byUID[uid]; ok {
		p.applyCreditBalanceLocked(e, remain)
	}
}

// TaskCurrent checks the scheduled task's credential and protection state in
// one snapshot. Manual stops affect dispatch only, not scheduled maintenance.
func (p *Pool) TaskCurrent(a *auth.Auth) bool {
	if a == nil {
		return false
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	e := p.selectedLocked(a.UID, a)
	return e != nil && a.RealmAllowed() && !e.disabled && !e.refreshRiskActive(time.Now())
}

// NoteCheckinFor 只记录明确的签到确认，不修改余额、冷却或认证失败计数。
// 在同一把池锁内复核请求使用的账号、计费归属和凭据，丢弃旧会话的回执。
func (p *Pool) NoteCheckinFor(a *auth.Auth, current func() bool, scope ReplyScope) bool {
	if a == nil || current == nil {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	e := p.selectedLocked(a.UID, a, current)
	if e == nil || e.disabled || e.refreshRiskActive(now) || a.SkipTasks || !a.RealmAllowed() ||
		!scope.Matches(a) || e.billingID != scope.billingID() {
		return false
	}
	before := a.RefreshSnapshot()
	proof := sessionProof(before, "wb-checkin-v1", now.Unix())
	if proof == "" || (before.ExpiresAt > 0 && before.ExpiresAt <= now.Unix()) ||
		p.pendingAccessLocked(a, before) != nil || !current() {
		return false
	}
	e.checkinAt, e.checkinProof = now.Unix(), proof
	p.dirty.Store(true)
	return true
}

// 重启、重登或原地换发后，不能把上一代凭据的签到回执展示给新会话。
func (e *entry) checkinCurrent(a *auth.Auth, now time.Time) bool {
	return e.checkinAt > 0 && e.checkinAt <= now.Unix() && e.checkinProof != "" &&
		hmac.Equal([]byte(e.checkinProof), []byte(sessionProof(a, "wb-checkin-v1", e.checkinAt)))
}

// BalanceQuery 绑定查询发出时的账号对象、登录、计费归属和余额版本。
// 重启后不会有旧进程的在途请求，重建的 entry 也不会与旧查询匹配。
type BalanceQuery struct {
	entry                   *entry
	account                 *auth.Auth
	scope                   ReplyScope
	version                 uint64
	started                 time.Time
	session                 func() bool
	detailed                bool
	firstAt, firstDayAmount int64
}

func (p *Pool) BeginBalanceFor(a *auth.Auth) (BalanceQuery, bool) {
	if a == nil {
		return BalanceQuery{}, false
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	e := p.selectedLocked(a.UID, a)
	if e == nil || !a.RealmAllowed() || e.disabled || e.refreshRiskActive(time.Now()) {
		return BalanceQuery{}, false
	}
	return BalanceQuery{entry: e, account: a, scope: ScopeOf(a), version: e.balanceVersion,
		started: time.Now(), session: a.AccessUnchanged()}, true
}

// 调用方持有 p.mu，只有同一会话、计费归属和版本的查询可以确认余额。
func (p *Pool) balanceTargetLocked(a *auth.Auth, current func() bool, query BalanceQuery) *entry {
	if a == nil || query.account != a || current == nil || query.session == nil {
		return nil
	}
	e := p.selectedLocked(a.UID, a, current, query.session)
	if e == nil || e != query.entry || e.balanceVersion != query.version || !query.scope.Matches(a) || !a.RealmAllowed() ||
		e.disabled || e.refreshRiskActive(time.Now()) {
		return nil
	}
	return e
}

// NoteUnlimitedFor 企业不限额没有可回填的数值。仅使更早的查询失效，
// 不改写已有积分和分桶，也不解除独立的余额不足或服务端冷却。
func (p *Pool) NoteUnlimitedFor(a *auth.Auth, current func() bool, query BalanceQuery) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.balanceTargetLocked(a, current, query)
	if e == nil || query.scope.enterprise == "" {
		return false
	}
	e.zeroBalance = nil
	e.balanceChangedLocked()
	p.dirty.Store(true)
	return true
}

// ApplyBalanceFor 在同一把锁内复核会话及余额版本，再一起更新余额、分桶和余额保护。
func (p *Pool) ApplyBalanceFor(a *auth.Auth, remain, expiring int64, current func() bool, query BalanceQuery) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.balanceTargetLocked(a, current, query)
	if e == nil {
		return false
	}
	p.applyCreditBalanceLocked(e, remain)
	p.updateExpiryLocked(e, expiring, query)
	return true
}

func (p *Pool) applyCreditBalanceLocked(e *entry, remain int64) {
	e.balanceChangedLocked()
	if remain > 0 && !e.disabled {
		p.reviveCoolingLocked(e, remain)
	} else {
		e.credits = remain
	}
	e.confirmZero()
	p.dirty.Store(true)
}

// NoteError 记录一次错误：喂入唯一的连续失败计数器 fails + 累计错误 errTotal
// （仅状态展示；原成功率 EMA 已删，此处不再喂）。达到 breakerThreshold 触发熔断
// （指数退避），连续失败语义整体并入熔断器（不再有独立的 err 冷却）。
func (p *Pool) NoteError(uid string, scope ...ReplyScope) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if e := p.byUID[uid]; scopeMatches(e, scope) {
		e.errTotal++
		e.lastErr = time.Now()
		p.recordBreakerFailureLocked(e)
		p.dirty.Store(true)
	}
}

// ModelCost 读取账号在某模型上的每千 token 单价诊断值（CostPer1k）与是否存在
// 有效观测。DeptestOnly: 生产只写不读（NoteModelCost 有调用），读取侧仅
// handler_cost_test / global_e2e_test 断言账本内容（账本内容现经 state.json
// 持久化，但 /status 透出走 statusOf 的只读遍历，不经本方法）。跨包
// （internal/server）测试引用，迁 export_test.go 不可行（对包外不可见）。
// 无观测或观测过期（modelCostTTL）时 ok=false。
func (p *Pool) ModelCost(uid, model string) (per1k float64, ok bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	e, exists := p.byUID[uid]
	if !exists {
		return 0, false
	}
	mc, ok := e.modelCostOf(model, time.Now())
	if !ok {
		return 0, false
	}
	return mc.per1k(), true
}

// NoteModelCost 记录一次实测扣费观测，累加该 (账号, 模型) 的成本账本，并顺带
// 扣减账号余额（credits/creditsExpiring，见下方「P1-A」段）。credit 为上游
// usage.credit（本次真实扣费=消耗量），tokens 为本次请求的 token 总数
// （prompt+completion）。tokens<=0 时不记录：无法折算。
//
// issue #491 起改用累计量（TotalCredit/TotalRequests/TotalTokens），不再 EMA：
//   - 选号口径是 per-req（每次请求平均扣费）：credit 主要是固定底价，几乎不随
//     token 增长；per1k 实际度量「账号平均接到多长的请求」，跨账号可差 1300 倍。
//   - tokens < modelCostMinTokens 的请求**不更新账本**（只扣余额）：短探测的
//     per-token 折算没有统计意义，且旧 EMA 会让一次探测污染账本很久。
//   - 累计量保留全部有效观测，后续修正不会被历史 EMA 权重放大。
//
// 账本持久化到 state.json（stateAccount.ModelCosts，P1-anti-monopoly）：重启后
// 成本知识保留，限免/夜间免费的跨重启窗口不再重新付学费探测；落盘/恢复均按
// modelCostTTL 惰性过滤——陈旧价格（时段性优惠）不跨 TTL 复活。
// 限免结束事件：此前已累计确认为免费（tier 0）且本次 credit>0 时打一条明确日志
// （运维据此知道"免费午餐结束了"），判定在写入口做、只看覆盖前值。
func (p *Pool) NoteModelCost(uid, model string, credit float64, tokens int, scope ...ReplyScope) {
	p.noteModelCost(uid, model, credit, tokens, chatCost, scope...)
}

// NoteModelSuccess 成功响应没有费用样本时也重置连续退避计数，保留未到期的限流。
func (p *Pool) NoteModelSuccess(uid, model string, scope ...ReplyScope) {
	if uid == "" || model == "" {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	e, ok := p.byUID[uid]
	if !ok || !scopeMatches(e, scope) || len(e.modelCooldowns) == 0 {
		return
	}
	p.resetModelRateStreakLocked(e, model, time.Now())
}

func (p *Pool) resetModelRateStreakLocked(e *entry, model string, now time.Time) {
	mc, exists := e.modelCooldowns[model]
	if !exists {
		return
	}
	if mc.active(now) {
		if mc.RateBackoff && mc.RateStreak > 0 {
			mc.RateStreak = 0
			e.modelCooldowns[model] = mc
			p.dirty.Store(true)
		}
		return
	}
	if mc.RateBackoff || mc.RateStreak > 0 {
		delete(e.modelCooldowns, model)
		if len(e.modelCooldowns) == 0 {
			e.modelCooldowns = nil
		}
		p.dirty.Store(true)
	}
}

// NoteMediaCost 记录图片/视频的每次实扣。媒体可能没有文本 token（或只有少量
// output_image_tokens），不能套用聊天请求的 2000-token 观测门槛；credit 仍按
// 上游回执扣减账号余额，并写入同一份 ModelCosts 台账。
func (p *Pool) NoteMediaCost(uid, model string, credit float64, tokens int, scope ...ReplyScope) {
	p.noteModelCost(uid, model, credit, tokens, mediaCost, scope...)
}

// NoteInterruptedCost 流中断前已返回实扣时仍扣余额，不算成功或有效的模型单价样本。
func (p *Pool) NoteInterruptedCost(uid, model string, credit float64, scope ...ReplyScope) {
	if credit > 0 {
		p.noteModelCost(uid, model, credit, 0, interruptedCost, scope...)
	}
}

type costSample uint8

const (
	chatCost costSample = iota
	mediaCost
	interruptedCost
)

func (p *Pool) noteModelCost(uid, model string, credit float64, tokens int, sample costSample, scope ...ReplyScope) {
	if uid == "" || model == "" {
		return
	}
	if sample == chatCost && tokens <= 0 {
		// 无 token 的成功请求仍是真实成功：至少清掉该模型无 reset 6004 退避计数。
		p.NoteModelSuccess(uid, model, scope...)
		return
	}
	if tokens < 0 {
		tokens = 0
	}
	if credit < 0 {
		credit = 0 // 防御：上游异常负扣费按 0 处理，不污染累计量
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	e, ok := p.byUID[uid]
	if !ok || !scopeMatches(e, scope) {
		return
	}
	// P1-A credits 签到外回写：credit 是本次请求的**消耗量**（上游 usage.credit，
	// handler 侧 stats.Credit()/usageCreditTotal），不是剩余余额。顺手扣减 credits
	// 与 creditsExpiring，让三因子里的两个余额因子随消耗实时收敛——旧口径只在
	// 签到（每天 09:00/21:00 两次）刷新，两次签到之间（最长 12h）高消耗号持续
	// 高权重直到打空撞 402；global 账号不签到，credits 曾是终身冻结。
	// 签到仍定期覆盖（ReenableIfCredits/SetCreditsDetailed 以 authoritative 余额
	// 重置），扣减只是两次签到之间的内插估计；credit=0（免费请求）不动余额。
	//
	// 余额扣减与成本观测门槛无关：短请求也是真实消费，必须扣余额；只是不记账。
	if credit > 0 {
		e.debitExpiry(credit)
		e.balanceChangedLocked()
		d := int64(credit + 0.5) // 四舍五入，与测试口径一致（2.5 → 3）
		if d > e.credits {
			d = e.credits // 钳 0：扣穿（对账延迟/消费早于记账）不产生负余额
		}
		e.credits -= d
		if d > 0 && e.credits == 0 {
			e.confirmZero()
		}
		if e.creditsExpiring > 0 {
			if d > e.creditsExpiring {
				d = e.creditsExpiring
			}
			e.creditsExpiring -= d
		}
	}
	if sample == interruptedCost {
		p.dirty.Store(true)
		return
	}
	// 成功与成本账本的最小样本长度无关。
	now := time.Now()
	p.resetModelRateStreakLocked(e, model, now)
	if sample == chatCost && tokens < modelCostMinTokens {
		// 观测门槛（issue #491）：短聊天请求只扣余额，不更新成本账本（不创建条目、
		// 不刷新 LastSeen），否则 max_tokens=5 探测会污染排序。
		if credit > 0 {
			p.dirty.Store(true)
		}
		return
	}
	if e.modelCost == nil {
		e.modelCost = make(map[string]modelCostEntry)
	}
	prev, seen := e.modelCost[model]
	mc := modelCostEntry{
		LastSeen:      now,
		Samples:       prev.Samples + 1,
		TotalCredit:   prev.TotalCredit + credit,
		TotalRequests: prev.TotalRequests + 1,
		TotalTokens:   prev.TotalTokens + int64(tokens),
	}
	// 诊断值由累计量现算；迁移条目（TotalRequests==0）在首笔新观测后即被新
	// 累计量取代，旧 EMA 不再参与任何决策。
	mc.CostPer1k = mc.per1k()
	// 限免结束事件（判定在写入口，只看覆盖前值）：此前已累计确认免费（两笔以上
	// credit=0）且本次实测收费——账号在该模型上的免费窗口结束，下一轮选号即降
	// tier 2。打一条日志让运维看得见「免费午餐结束」这一关键状态迁移。
	if seen && prev.knownFree() && credit > 0 {
		log.Printf("[pool] model %s on uid %s: free tier ended, now %.3f credits/1k (%.3f credits/req)",
			model, logfmt.UID8(uid), mc.per1k(), mc.costPerReq())
	}
	e.modelCost[model] = mc
	p.dirty.Store(true) // 账本已持久化（P1-anti-monopoly）：写入口统一置脏
}

// NoteSuccess 成功请求累加成功计数、刷新 lastSuccess，并清空连续失败与熔断运行态。
// 二进制模型：清 fails + retryCount + breakerUntil；不碰 until/coolKind（那些是即时冷却，各自到期）。
// 额外清 softStreak：成功是账号已恢复的最强证据，连续软限流计数就此归零、退避回到基数。
// 同样清 sessionDeadFails：成功证明 session 未死（与 ClearSessionDead 语义一致）。
// 连败降权（issue #114）同样按「成功是恢复的最强证据」清零：consecutiveFails 归零、
// degradeUntil 清空——成功即回池，不等降权到期（与 NoteSuccess 清 breakerUntil 同口径）。
// **不碰 modelCooldowns**：6004 模型级 limit 每模型独立计时，其他模型成功不得抹掉
// 本模型的冷却截止（这正是"每模型独立"的语义）。模型级冷却只由到期/复活/账号级
// 冷却（Cooldown/reviveCoolingLocked）清除。
func (p *Pool) NoteSuccess(uid string) {
	p.noteSuccess(uid, nil)
}

// NoteSuccessFor 与 DisableFor 同一代凭据才更新成功数和连续失败计数。
func (p *Pool) NoteSuccessFor(a *auth.Auth, guard ...func() bool) {
	if a != nil {
		p.noteSuccess(a.UID, a, guard...)
	}
}

func (p *Pool) noteSuccess(uid string, selected *auth.Auth, guard ...func() bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if e := p.selectedLocked(uid, selected, guard...); e != nil {
		if e.expiredAccess != nil && e.expiredAccess.renewed && selected != nil {
			e.expiredAccess = nil
		}
		e.successCount++
		e.lastSuccess = time.Now()
		e.fails = 0
		e.retryCount = 0
		e.breakerUntil = time.Time{}
		e.softStreak = 0
		e.resetSessionFailures()
		e.consecutiveFails = 0
		e.degradeUntil = time.Time{}
		p.dirty.Store(true)
	}
}

// Status 查询单账号状态。
func (p *Pool) Status(uid string) (Status, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	e, ok := p.byUID[uid]
	if !ok {
		return Status{}, false
	}
	return p.statusOf(uid, e, time.Now()), true
}

// AuthByUID 返回账号的完整凭证（给调度器/运维接口用）。
func (p *Pool) AuthByUID(uid string) *auth.Auth {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if e, ok := p.byUID[uid]; ok {
		return e.a
	}
	return nil
}

// AvailableUIDs 返回当前 healthy 且未占满在途名额的账号 UID 列表（按 UID 排序，稳定输出）。
// 供会话粘性路由（internal/session）做快路径命中校验 + 双段分配；无可用返回空切片。
func (p *Pool) AvailableUIDs() []string {
	return p.availableUIDsLocked("", func(e *entry, now time.Time) bool { return e.healthy(now) })
}

// AvailableUIDsForModel 同 AvailableUIDs，但把健康口径换成 healthyForModel：
// 在该模型上被 6004 限流的账号不列入，而在**其他模型**被限流的账号照常列入
// （issue #31 模型豁免）。
// DeptestOnly: 仅 cost_test.go 引用；生产经 wiring.go 走
// AvailableUIDsForModelRealm（带 realm 维度）。保留作 ForModelRealm 的
// realm=="" 退化语义锚点测试。
// 供会话粘性按模型分配与命中校验；model 为空时等价于 AvailableUIDs。
func (p *Pool) AvailableUIDsForModel(model string) []string {
	return p.availableUIDsLocked("",
		func(e *entry, now time.Time) bool { return e.healthyForModel(now, model) })
}

// availableUIDsLocked 是 AvailableUIDs 四变体（AvailableUIDs/ForModel/ForRealm/
// ForModelRealm）共用的遍历实现：realm 过滤（""=全池）+ 可替换健康口径（healthy /
// healthyForModel）+ 在途占满过滤，输出按 UID 排序（稳定）。调用方必须不持锁。
func (p *Pool) availableUIDsLocked(realm string, health func(e *entry, now time.Time) bool) []string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	now := time.Now()
	uids := make([]string, 0, len(p.byUID))
	top := auth.MinPriority
	if p.accountFailover == "fail_closed" {
		top = p.configuredTopPriorityLocked(realm)
	}
	for uid, e := range p.byUID {
		if realm != "" && e.a.NativeRealm() != realm {
			continue
		}
		if e.a.PickPriority() < top || !p.permitsLocked(e) || !health(e, now) {
			continue
		}
		if p.inFlightFull(e) {
			continue
		}
		uids = append(uids, uid)
	}
	sort.Strings(uids)
	return uids
}

// PickByUIDForModel 若 uid 当前 healthy（含模型级 6004 豁免口径）且未占满在途名额，
// 返回其凭证（记录 lastUsed 防撞号）；否则返回 nil。供会话粘性路由命中校验与直取使用。
// 绑定号在当前模型被 6004 限流时返回 nil，让调用方（handler）解绑并回落普通轮换——
// 这是粘性能"换得动"的关键：绑定只记 uid，若只按账号级 healthy 校验，
// 被模型级限额的号（账号整体仍健康）会被持续选中直到轮换次数耗尽。
func (p *Pool) PickByUIDForModel(uid, model string) *auth.Auth {
	return p.pickByUIDForModel(uid, model, "", false)
}

// PickStickyForRealm validates the request's realm before updating a binding.
// Only a real request for an existing member may refill vacant seats.
func (p *Pool) PickStickyForRealm(uid, model, realm string) *auth.Auth {
	return p.pickByUIDForModel(uid, model, realm, true)
}

// PickByUIDForModelRealm 同 PickByUIDForModel，但按请求生效 realm 比较优先级：
// realm 非空只比较同 realm 可用账号；realm==""（跨域 merge 合池）比较所有可用账号。
// 显式 cn:/global: 前缀或单域选号时用对应 realm，避免被另一域更高优先级误解绑。
func (p *Pool) PickByUIDForModelRealm(uid, model, realm string) *auth.Auth {
	p.mu.Lock()
	defer p.mu.Unlock()
	e, ok := p.byUID[uid]
	if !ok {
		return nil
	}
	if realm != "" && e.a.NativeRealm() != realm {
		return nil
	}
	return p.pickByUIDForModelLocked(e, model, realm, true, time.Now())
}

func (p *Pool) pickByUIDForModel(uid, model, realm string, sticky bool) *auth.Auth {
	p.mu.Lock()
	defer p.mu.Unlock()
	e, ok := p.byUID[uid]
	if !ok {
		return nil
	}
	if sticky {
		realm = p.singleRealmLocked(realm)
		if realm != "" && e.a.NativeRealm() != realm {
			return nil
		}
	}
	return p.pickByUIDForModelLocked(e, model, realm, sticky, time.Now())
}

func (p *Pool) pickByUIDForModelLocked(e *entry, model, realm string, sticky bool, now time.Time) *auth.Auth {
	if sticky {
		realm = p.singleRealmLocked(realm)
		if realm != "" && e.a.NativeRealm() != realm {
			return nil
		}
	}
	if (p.fixedAccountsLocked() && !p.boundLocked(e)) || !e.healthyForModel(now, model) {
		return nil
	}
	if p.inFlightFull(e) {
		return nil
	}
	// 保底积分（issue #364）：粘性号跌破阈值时也要让位，否则「一直用同一个号」
	// 会把保底直接吃穿。返回 nil 后 handler 会解绑并重新选号。
	if !p.singleAccount && !p.creditFloorOKLocked(e) {
		return nil
	}
	// 账号路由分层：粘性账号若不在当前最高可用 priority 层（对当前请求模型和
	// realm 可用的最高层），视为不可用并解绑，让会话转移到更高优先层的账号；
	// 若粘性账号所在层是最高可用层之一则保留亲和性。单账号模式不分层（固定主号）。
	if !p.singleAccount {
		best := e.a.PickPriority()
		for _, other := range p.byUID {
			if other == e || (realm != "" && other.a.NativeRealm() != realm) {
				continue
			}
			if !p.permitsLocked(other) || !other.healthyForModel(now, model) || p.inFlightFull(other) ||
				!p.creditFloorOKLocked(other) {
				continue
			}
			if other.a.PickPriority() > best {
				best = other.a.PickPriority()
			}
		}
		if e.a.PickPriority() < best {
			return nil
		}
		// fail_closed：粘性号必须仍在同 realm 的最高配置层，否则不降级到低层。
		if p.accountFailover == "fail_closed" {
			top := p.configuredTopPriorityLocked(realm)
			if e.a.PickPriority() < top {
				return nil
			}
		}
	}
	if sticky && p.canGrowLocked(e.a.NativeRealm(), now) {
		// The bound account already passed the credit floor, so lower-balance
		// candidates would also be excluded by the ordinary picker.
		var candidates []*entry
		for _, other := range p.byUID {
			if other.a.NativeRealm() == e.a.NativeRealm() && other.healthyForModel(now, model) &&
				!p.inFlightFull(other) && p.creditFloorOKLocked(other) {
				candidates = append(candidates, other)
			}
		}
		p.growActiveLocked(e, candidates)
	}
	e.lastUsed = now
	// 粘性路径同样推进 usedSeq/pickSeq：粘性重度使用的账号在 LRU 兜底
	// （pick 按 usedSeq 选最旧）眼中不再是"最旧"，与 pick 的严格全序语义对齐
	// （entry.usedSeq 注释声明「每次被选中时取 pickSeq 自增值」，粘性命中也是选中）。
	p.pickSeq++
	e.usedSeq = p.pickSeq
	return e.a
}

// CountsDetailed 返回 total/healthy/cooling/disabled/inFlightFull 五类计数。
// cooling 含常规冷却（until）与熔断期（breakerUntil）。
// 注意：healthy 口径不含 inFlight 维度（是状态机权威判定，只看 disabled/until/breakerUntil）；
// inFlightFull 是 healthy 的子集——healthy 里已达在途上限的账号数，供 /status 透出满载度。
// 与 ServableNow 的区别见该函数注释。
func (p *Pool) CountsDetailed() (total, healthy, cooling, disabled, inFlightFull int) {
	return p.countsDetailedForRealm("")
}

// CountsDetailedForRealm 同 CountsDetailed，但仅统计 NativeRealm()==realm 的账号；
// realm=="" 退化为全池（现状语义，走同一遍历 helper 避免重复代码）。
// 双 realm 共存时供 /status 按域分组暴露 CN/global 各自可用性。
func (p *Pool) CountsDetailedForRealm(realm string) (total, healthy, cooling, disabled, inFlightFull int) {
	return p.countsDetailedForRealm(realm)
}

// countsDetailedForRealm 是两函数共用的遍历实现；realm=="" 不加谓词。
func (p *Pool) countsDetailedForRealm(realm string) (total, healthy, cooling, disabled, inFlightFull int) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	now := time.Now()
	for _, e := range p.byUID {
		if realm != "" && e.a.NativeRealm() != realm {
			continue
		}
		total++
		switch {
		// 按原生版本分组。版本开关只影响当前可调度性，不改变或持久化账号停用状态。
		case e.disabled || e.manualDisabled || !e.a.RealmAllowed():
			disabled++
		case !e.healthy(now):
			cooling++
		default:
			healthy++
			if p.inFlightFull(e) {
				inFlightFull++
			}
		}
	}
	return total, healthy, cooling, disabled, inFlightFull
}

// ServableNow 报告池当前是否可服务：存在至少一个（对任意模型）healthy 且未占满在途名额的账号。
// 与 CountsDetailed 的 healthy 口径不同：healthy 只看 disabled/until/breakerUntil（状态机权威判定），
// 不看 inFlight；ServableNow 额外叠加在途维度，与 chat 的真实可达性（Pick 会跳过 inFlightFull 账号）对齐。
// 专供 /healthz 用，避免"全账号 healthy 但都占满"时探活误报 200 而 chat 返回 503 的口径裂缝。
// 模型级冷却不影响 healthy，但不能抵消同时生效的账号级冷却。
func (p *Pool) ServableNow() bool {
	return p.servableLocked("")
}

// ServableForRealm 报告某 realm 是否可服务：存在至少一个该 realm 的 healthy 且未占满在途名额的账号。
// 与 ServableNow 同口径，仅叠加 NativeRealm()==realm 谓词。
// realm=="" 退化为 ServableNow（现状语义）。供 /healthz 按 realm 暴露 CN/global 各自可达性。
func (p *Pool) ServableForRealm(realm string) bool {
	return p.servableLocked(realm)
}

// servableLocked 是 ServableNow / ServableForRealm 共用的遍历实现：
// 存在至少一个版本匹配、未占满在途名额且健康的可选账号即 true。
// realm=="" 不加 realm 谓词（全池）。调用方必须不持锁。
func (p *Pool) servableLocked(realm string) bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	now := time.Now()
	// /healthz covers both realms. A healthy secondary in one realm cannot
	// make an unavailable primary there routable under fail_closed.
	var tops map[string]int
	if p.accountFailover == "fail_closed" {
		tops = map[string]int{
			"cn":     p.configuredTopPriorityLocked("cn"),
			"global": p.configuredTopPriorityLocked("global"),
		}
	}
	for _, e := range p.byUID {
		native := e.a.NativeRealm()
		if realm != "" && native != realm {
			continue
		}
		if p.inFlightFull(e) || (tops != nil && e.a.PickPriority() < tops[native]) {
			continue
		}
		if p.permitsLocked(e) && e.healthy(now) {
			return true
		}
	}
	return false
}

// StatusCounts 与 CountsDetailed 同口径。满载属于健康账号的子集，固定接单名额不改变健康分类。
type StatusCounts struct {
	Total        int `json:"total"`
	Healthy      int `json:"healthy"`
	Cooling      int `json:"cooling"`
	Disabled     int `json:"disabled"`
	InFlightFull int `json:"in_flight_full"`
}

func (c *StatusCounts) add(row *Status, limit int) {
	c.Total++
	switch {
	case row.Disabled || row.ManualDisabled || row.RealmUnavailable:
		c.Disabled++
	case row.Cooling:
		c.Cooling++
	default:
		c.Healthy++
		if limit > 0 && row.InFlight >= limit {
			c.InFlightFull++
		}
	}
}

type StatusSnapshot struct {
	Accounts []Status
	Counts   StatusCounts
	CN       StatusCounts
	Global   StatusCounts
	Single   SingleAccountStatus
	Active   ActiveAccountStatus
}

// StatusSnapshot 一次读锁下从同一批行汇总，避免目录热加载把总数、分版计数和名单切到不同批次。
func (p *Pool) StatusSnapshot() StatusSnapshot {
	p.mu.RLock()
	defer p.mu.RUnlock()
	now := time.Now()
	s := StatusSnapshot{Single: p.singleStatusLocked(now), Active: p.activeStatusLocked()}
	s.Accounts = p.listLocked(now, &s)
	return s
}

// List 返回所有账号状态（按 UID 排序，稳定输出）。
func (p *Pool) List() []Status {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.listLocked(time.Now(), nil)
}

func (p *Pool) listLocked(now time.Time, summary *StatusSnapshot) []Status {
	uids := make([]string, 0, len(p.byUID))
	for uid := range p.byUID {
		uids = append(uids, uid)
	}
	sort.Strings(uids)
	out := make([]Status, 0, len(uids))
	for _, uid := range uids {
		e := p.byUID[uid]
		row := p.statusOf(uid, e, now)
		out = append(out, row)
		if summary != nil {
			limit := p.inFlightLimit(e)
			summary.Counts.add(&row, limit)
			switch row.Realm {
			case "cn":
				summary.CN.add(&row, limit)
			case "global":
				summary.Global.add(&row, limit)
			}
		}
	}
	return out
}

func (p *Pool) statusOf(uid string, e *entry, now time.Time) Status {
	// 只取池内此刻已加载的会话。目录可能已有更新，持久化的回滚水位也可能属于上次登录。
	timing := e.observeSession(e.a)
	failures, _ := e.failuresAfterRefresh(timing, now)
	// reason 过期清理：非 disabled 账号若 until 已过期/零值，reason 清空（与落盘
	// 清理 cooledReasonLocked 同口径）。disabled 账号的 reason 是禁用原因，保留。
	kind, reason := cooledReasonLocked(e, now)
	until := e.coolingUntil()
	st := Status{
		RefreshRisk:        e.refreshRiskStatus(now),
		RefreshSucceededAt: timing.SucceededAt,
		UID:                uid,
		// 限额台账（issue #36）：仅「带解析时间 6004 的模型级软冷却」仍在生效时非空，
		// 每模型一行（modelCooldowns 内未到期的条目），多模型同时限流全部展示。
		// 到期判据 = 该模型的独立冷却 until 未过；条件满足才输出，随到期自然消失，
		// 普通软冷却（无模型级表）/硬冷却不产生台账（零回归）。
		RateLimitedModels: p.rateLimitedModelsLocked(e, now),
		// 成本台账（P1-anti-monopoly）：每模型一行（modelCost 内 TTL 未过期的
		// 条目），运维据此自查「为什么总选它」；只读遍历零风险，过期即消失。
		ModelCosts:       p.modelCostsStatusLocked(e, now),
		Realm:            e.a.NativeRealm(),
		RealmUnavailable: !e.a.RealmAllowed(),
		Nickname:         e.a.Nickname,
		Priority:         e.a.PickPriority(),
		Credits:          e.credits,
		CreditReserve:    e.a.CreditReserve,
		// Cooling 口径含连败降权（degradeUntil）：降权期账号不可选，运维在 /status
		// 应看到它处于非健康态（CoolRemaining 取三截止最远者，与 healthy 或门同口径）。
		Cooling:          now.Before(until) || e.refreshRiskActive(now) || e.cachePaused(),
		CacheGuardPaused: e.cachePaused(),
		Reason:           reason,
		Disabled:         e.disabled,
		AuthFailures:     failures,
		ManualDisabled:   e.manualDisabled,
		SuccessCount:     e.successCount,
		ErrTotal:         e.errTotal,
		LastSuccessTime:  e.lastSuccess,
		LastErrTime:      e.lastErr,
		ConsecutiveFails: e.consecutiveFails,
		DegradeUntil:     e.degradeUntil,
		Until:            e.accountUntil(),
		SoftStreak:       e.softStreak,
		InFlight:         int(e.inFlight.Load()),
		BreakerFails:     e.fails,
		BreakerUntil:     e.breakerUntil,
	}
	if e.checkinCurrent(e.a, now) {
		st.CheckinAt, st.CheckinScope = e.checkinAt, e.billingID
	}
	if st.Disabled {
		// 禁用账号透出禁用原因（运维看不到为什么死）。
		st.DisabledReason = e.reason
	}
	if st.ManualDisabled {
		// 手动停用原因。与 DisabledReason 分开两个字段：叠加态下运维要能同时看到
		//「我为什么摘它」和「系统为什么判它坏」，合并成一个字段会互相覆盖。
		st.ManualReason = e.manualReason
	}
	if st.Cooling {
		// 冷却剩余秒数（向上取整，避免 0 显示为已到期）。口径与 Cooling 判定一致：
		// 取 until / breakerUntil / degradeUntil 中更远的截止（发现 5——熔断冷却的号
		// 原实现只算 until，显示"冷却中却 0 秒恢复"；BreakerUntil 虽单独透出，两口径
		// 不一致误导排查）。全部过期不会进入本分支（Cooling=false）。
		if remain := until.Sub(now); remain > 0 && !e.disabled && !e.manualDisabled && !e.cachePaused() &&
			(e.refreshRisk == nil || !e.refreshRisk.NeedsReview) {
			st.CoolRemaining = int64((remain-1)/time.Second) + 1
		}
		// CoolHard 是枚举零值。只有账号级冷却仍生效时才能读取 kind，
		// 否则纯熔断和连败降权都会被误报为余额不足。禁用原因独立保留。
		if !e.disabled {
			switch {
			case now.Before(st.Until):
				st.CoolKind = kind.String()
			case now.Before(e.breakerUntil) && !e.degradeUntil.After(e.breakerUntil):
				st.CoolKind, st.Reason = "breaker", breakerReason
			case now.Before(e.degradeUntil):
				st.CoolKind, st.Reason = "degrade", degradeReason
			}
		}
	}
	if !e.disabled && e.refreshRiskActive(now) {
		st.CoolKind = "refresh_risk"
		st.Reason = "token refresh HTTP 429; bounded account backoff"
		if e.refreshRisk.NeedsReview {
			st.Reason = "token refresh repeated HTTP 429; manual review required"
		}
	}
	return st
}

// rateLimitedModelsLocked 构建单账号的限额台账行，从 modelCooldowns 遍历输出——
// 每模型一行（含该模型的独立 until + 上游原始 resetAt），多模型同时 6004 全部展示。
// 有效期判据 = 该模型的独立冷却尚未到期（ResetAt 或 Until 任一在未来）；随到期自然消失（与 /status 观感一致）。
// 无模型级冷却（普通软冷却/硬冷却）→ nil（零回归）。调用方必须已持有 p.mu。
func (p *Pool) rateLimitedModelsLocked(e *entry, now time.Time) []RateLimitedModel {
	if len(e.modelCooldowns) == 0 {
		return nil
	}
	// 先排序模型名，保证 /status 输出稳定（map 遍历无序）。
	models := make([]string, 0, len(e.modelCooldowns))
	for m := range e.modelCooldowns {
		models = append(models, m)
	}
	sort.Strings(models)
	rows := make([]RateLimitedModel, 0, len(models))
	for _, m := range models {
		mc := e.modelCooldowns[m]
		if mc.active(now) {
			until := mc.effectiveUntil(now)
			if p.fixedAccountsLocked() {
				until = mc.deadline()
			}
			row := RateLimitedModel{
				Model:  m,
				Until:  until,
				Reason: mc.Reason,
			}
			// 上游「将在 … 重置」的原始墙钟：无论是否被 soft_rate_max 截断都透出——
			// 未截断时 Until==ResetAt（两者同值），截断时 ResetAt 是真实恢复时刻，
			// 台账据此始终可见上游权威时点（omitempty 仅在无 ResetAt 的旧数据上省略）。
			if !mc.ResetAt.IsZero() {
				row.ResetAt = mc.ResetAt
			}
			rows = append(rows, row)
		}
	}
	if len(rows) == 0 {
		return nil
	}
	return rows
}

// modelCostsStatusLocked 构建单账号的成本台账行，从 modelCost 遍历输出——
// 每模型一行（per-req 权威值 + 诊断 per1k/最近观测/样本数），仅 modelCostTTL 内的有效观测，过期即
// 消失（与 modelCostOf 读取口径一致；与 rateLimitedModelsLocked 同构）。
// 先排序模型名保证 /status 输出稳定（map 遍历无序）。无观测 → nil（零回归）。
// 调用方必须已持有 p.mu。
func (p *Pool) modelCostsStatusLocked(e *entry, now time.Time) []ModelCostStatus {
	if len(e.modelCost) == 0 {
		return nil
	}
	models := make([]string, 0, len(e.modelCost))
	for m, mc := range e.modelCost {
		if mc.LastSeen.IsZero() || now.Sub(mc.LastSeen) > modelCostTTL {
			continue // 过期/零值：不进台账（与选号读取侧同口径）
		}
		models = append(models, m)
	}
	if len(models) == 0 {
		return nil
	}
	sort.Strings(models)
	rows := make([]ModelCostStatus, 0, len(models))
	for _, m := range models {
		mc := e.modelCost[m]
		rows = append(rows, ModelCostStatus{
			Model:      m,
			CostPerReq: mc.costPerReq(),
			CostPer1k:  mc.per1k(),
			LastSeen:   mc.LastSeen,
			Samples:    mc.Samples,
		})
	}
	return rows
}

// ---------------------------------------------------------------------------
// 持久化
// ---------------------------------------------------------------------------
