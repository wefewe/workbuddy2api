// 账号状态机迁移的唯一权威实现。
//
// entry 的「可选择性」由五个正交维度决定：禁用(disabled)、手动停用(manualDisabled)、
// 账号级冷却(until/coolKind)、模型级冷却(modelCooldowns)、熔断(breakerUntil)。
// 维度之间以「迁移原语」收拢，禁止在其他文件散写这些字段——所有入口（applyErrorPolicy /
// refresh / keepalive / 签到 / 选号 / 运维端点）对状态的改动都必须经本文件的原语或经
// Cooldown/NoteError/NoteSuccess 等封装（它们在持锁下调用本文件原语）。
//
// 迁移矩阵（事件 → 动作 → 字段）：
//
//	disabled          ← disableLocked（禁用原因优先，重登不能清除限流）
//	manualDisabled    ← setManualDisabledLocked（只清理运维自身的停用标志）
//	until/coolKind    ← Cooldown、CooldownSoftRate（余额与本地退避）
//	rateLimit         ← CooldownSoftRate（已知恢复时间需独立保存）
//	modelCooldowns    ← CooldownSoftForModel、BlockModelBackoff
//	breakerUntil      ← recordBreakerFailureLocked、NoteSuccess
//	softStreak        ← CooldownSoftRate、NoteSuccess、reviveCoolingLocked
//	sessionDeadFails  ← NoteSessionDead、ClearSessionDead、NoteSuccess、ReviveDisabled
package pool

import "time"

// clearCoolingLocked 清冷却域：until/coolKind/softStreak 全归零，
// reason 一并清空。熔断器（fails/retryCount/breakerUntil）不属冷却域，不动。
// 注意：活跃的模型级冷却（如 6004、11102）未到恢复时刻前仍有效，
// 签到获得积分或解冻账号不得抹除上游真实模型的频率限制（仅惰性清理已过期条目）。
// 调用方必须已持有 p.mu。
func (e *entry) clearCoolingLocked() {
	e.until = time.Time{}
	e.creditWait = false
	e.coolKind = 0
	e.reason = ""
	e.softStreak = 0
	e.pruneExpiredModelCooldowns(time.Now())
}

// disableLocked 记录终态原因，清理本地退避。熔断和服务端限流单独计时。
// 新令牌仅证明登录成功。重登不能证明余额已恢复或模型限额已重置。
func (p *Pool) disableLocked(e *entry, reason string) {
	now := time.Now()
	reauth := isReauthReason(reason)
	if reauth && e.creditCooling(now) {
		// 旧快照的短余额窗口可能仅靠原因识别，需在改写禁用原因前固定类型。
		e.creditWait = e.coolKind == CoolSoft
		e.softStreak = 0
		e.pruneExpiredModelCooldowns(now)
	} else {
		e.clearCoolingLocked()
	}
	if !reauth {
		e.modelCooldowns = nil
	}
	e.disabled = true
	e.reason = reason
	p.dirty.Store(true)
}

// reviveCoolingLocked 只解除余额相关的等待和本地退避，保留独立的账号限流、
// 模型限流和熔断。账号仍限流时同步传统字段，方便旧版状态读取者识别。
func (p *Pool) reviveCoolingLocked(e *entry, credits int64) {
	e.credits = credits
	e.clearCoolingLocked()
	if r := e.rateLimit.active(time.Now()); r != nil {
		e.until, e.coolKind, e.reason = r.Until, CoolSoft, r.Reason
	}
}

// setManualDisabledLocked 手动停用迁移（运维入口）：只置 manualDisabled + 原因，
// **不清冷却域、不动熔断器**。
//
// 与 disableLocked（自动禁用）的关键差异——手动停用是「对话流量摘除」，不是
// 「账号冻结」：签到、token 保活、排程任务照常执行，账号凭证与积分状态都是活的。
// 因此刻意不碰 until/coolKind/modelCooldowns/breakerUntil：停用期间这些维度继续
// 按各自规律演进（冷却自然到期、熔断计数继续累计），恢复时拿到的是「停用期间
// 真实发生过什么」的完整状态，而不是被清空的一刀切。
//
// 为什么用独立状态位而非复用 disabled：自动禁用会被签到解冻、refresh 成功等路径
// 自动撤销，手动停用若复用同一字段，运维意图会被这些路径意外解除。两位独立、
// 各自清除，都清空才回到选号池。
// 调用方必须已持有 p.mu。
func (p *Pool) setManualDisabledLocked(e *entry, disabled bool, reason string) {
	e.manualDisabled = disabled
	if disabled {
		e.manualReason = reason
	} else {
		e.manualReason = ""
	}
	p.dirty.Store(true)
}
