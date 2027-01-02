package pool

import (
	"time"

	"workbuddy2api/internal/auth"
	"workbuddy2api/internal/logfmt"
)

// 每个版本只保存被固定的账号标识。冷却、并发、积分及登录状态仍以池中记录为准。
// 承接新请求才会建立绑定，读取状态或列出候选不能抢占名额。
type SingleAccountState struct {
	UID    string     `json:"uid,omitempty"`
	State  string     `json:"state"`
	Reason string     `json:"reason,omitempty"`
	Until  *time.Time `json:"until,omitempty"`
}

type SingleAccountStatus struct {
	Enabled bool               `json:"enabled"`
	CN      SingleAccountState `json:"cn"`
	Global  SingleAccountState `json:"global"`
}

func (p *Pool) SetSingleAccount(enabled bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.setAccountPolicyLocked(enabled, p.activeLimit)
}

func (p *Pool) SingleAccountEnabled() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.singleAccount
}

// 显式停用且旧租约已释放，才可让出名额。登录失效、限流、余额不足、
// 保护暂停和并发满都要留在本账号，不能借冷却兜底或跨版本重发。
func (p *Pool) primaryLocked(realm string) *entry {
	if !p.singleAccount || p.heldStateLocked(realm) != "" {
		return nil
	}
	e := p.byUID[p.primary[realm]]
	if e == nil || e.a.NativeRealm() != realm || (e.manualDisabled && e.inFlight.Load() == 0) {
		return nil
	}
	return e
}

func (p *Pool) permitsLocked(e *entry) bool {
	if !p.fixedAccountsLocked() {
		return true
	}
	if p.heldStateLocked(e.a.NativeRealm()) != "" {
		return false
	}
	if !p.singleAccount {
		return len(p.active[e.a.NativeRealm()]) == 0 || p.boundLocked(e)
	}
	primary := p.primaryLocked(e.a.NativeRealm())
	return primary == nil || primary == e
}

func (p *Pool) pinLocked(e *entry) {
	if !p.singleAccount {
		return
	}
	realm := e.a.NativeRealm()
	if p.primary[realm] == e.a.UID {
		return
	}
	if p.primary == nil {
		p.primary = make(map[string]string)
	}
	p.primary[realm] = e.a.UID
	p.dirty.Store(true)
}

// 两个版本都有同名模型时，未指定版本的请求固定走国内版；仅有国际版时
// 使用国际版。不可用也不在两个身份之间回退。显式版本及专属模型不变。
func (p *Pool) singleRealmLocked(realm string) string {
	if !p.fixedAccountsLocked() || realm != "" {
		return realm
	}
	if p.heldStateLocked("cn") != "" || len(p.active["cn"]) != 0 {
		return "cn"
	}
	for _, e := range p.byUID {
		if e.a.NativeRealm() == "cn" {
			return "cn"
		}
	}
	return "global"
}

func (p *Pool) SingleRealm(realm string) string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.singleRealmLocked(realm)
}

func (p *Pool) SingleStatus() SingleAccountStatus {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.singleStatusLocked(time.Now())
}

func (p *Pool) singleStatusLocked(now time.Time) SingleAccountStatus {
	status := func(realm string) SingleAccountState {
		st := SingleAccountState{State: "idle"}
		if !p.singleAccount {
			return st
		}
		if e := p.primaryLocked(realm); e != nil {
			st.UID = logfmt.UID8(e.a.UID)
			st.State = "ready"
		} else if p.heldStateLocked(realm) != "" {
			st.UID = logfmt.UID8(p.primary[realm])
		}
		reason, wait := p.unavailabilityLocked(realm, "", now)
		st.Reason = reason
		switch reason {
		case "busy", "paused", "reauth":
			st.State = reason
		case "cooling", "credit_exhausted":
			st.State = "cooling"
		case "empty", "restricted", "unavailable":
			st.State = "unavailable"
		}
		if wait > 0 {
			until := now.Add(wait)
			st.Until = &until
		}
		return st
	}
	return SingleAccountStatus{Enabled: p.singleAccount, CN: status("cn"), Global: status("global")}
}

// 需要在余额或凭据复核后再次确认。暂停、换绑或已有的冷却不能被慢查询覆盖。
func (p *Pool) CanDispatch(a *auth.Auth, model string) bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if a == nil {
		return false
	}
	e := p.selectedLocked(a.UID, a)
	// Policy can change during a remote credit check.
	if e == nil || (p.accountFailover == "fail_closed" && a.PickPriority() < p.configuredTopPriorityLocked(a.NativeRealm())) {
		return false
	}
	now := time.Now()
	if !p.fixedAccountsLocked() {
		// 当前请求可能已经占用了最后一个租约，不再检查名额。
		return e.dispatchAllowed(now, model)
	}
	return p.boundLocked(e) && e.healthyForModel(now, model)
}

// ReplaceDisconnected 在上游尚未收到请求且本地配置的连接无法建立时，
// 仅允许一次转交。必须有另外独立配置的线路，不得回落到直连。
// 不能移动有其他在途请求、拒绝记录、暂停、冷却或额度保护的主账号。
func (p *Pool) ReplaceDisconnected(a *auth.Auth, model string, configured []string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	known := make(map[string]bool, len(configured))
	for _, name := range configured {
		if name != "" {
			known[name] = true
		}
	}
	if !p.singleAccount || !known[a.ProxyName] || a.CreditReserve != 0 {
		return false
	}
	now := time.Now()
	src := p.primaryLocked(a.NativeRealm())
	if src == nil || src.a != a || src.inFlight.Load() != 1 || !src.healthyForModel(now, model) || src.sessionDeadFails > 0 || src.softStreak > 0 {
		return false
	}
	top := auth.MinPriority
	if p.accountFailover == "fail_closed" {
		top = p.configuredTopPriorityLocked(a.NativeRealm())
	}
	var next *entry
	for _, e := range p.byUID {
		if e.a.PickPriority() < top {
			continue
		}
		if e.a.NativeRealm() != a.NativeRealm() || !known[e.a.ProxyName] || e.a.ProxyName == a.ProxyName ||
			e.sessionDeadFails > 0 || e.softStreak > 0 || !e.healthyForModel(now, model) || e.inFlight.Load() != 0 || !p.creditFloorOKLocked(e) {
			continue
		}
		if next == nil || e.a.PickPriority() > next.a.PickPriority() ||
			(e.a.PickPriority() == next.a.PickPriority() &&
				(e.credits > next.credits || (e.credits == next.credits && e.a.UID < next.a.UID))) {
			next = e
		}
	}
	if next == nil {
		return false
	}
	p.pinLocked(next)
	return true
}

// RetryAfter 返回当前固定账号实际还需等待的时间，不泄露余额及身份。
func (p *Pool) RetryAfter(realm, model string) time.Duration {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if !p.fixedAccountsLocked() {
		return 0
	}
	_, wait := p.unavailabilityLocked(p.singleRealmLocked(realm), model, time.Now())
	return wait
}
