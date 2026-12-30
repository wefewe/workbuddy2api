package pool

import (
	"math"
	"time"

	"workbuddy2api/internal/auth"
)

// SetExpiryPolicy 与 scheduler 使用相同的临期窗口。窗口为零时也忽略旧状态中的权重。
func (p *Pool) SetExpiryPolicy(window time.Duration, first bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.expiryWindow, p.expiringFirst = max(0, window), first
}

// WithExpiry 只给本轮余额查询附加经过汇总核对的批次信息。
// 旧调用方仍能写入总量，但没有足够信息参与按日期优先分配。
func (q BalanceQuery) WithExpiry(firstAt, firstDayAmount int64) BalanceQuery {
	q.detailed, q.firstAt, q.firstDayAmount = true, firstAt, firstDayAmount
	return q
}

// 覆盖完整的每日查账周期。只作排序估计，不能替代请求前的保留积分检查。
const expiryPriorityTTL = 24 * time.Hour

// expiryEstimate 绑定原始查询时间和会话。本地消费不延长有效期。
type expiryEstimate struct {
	firstAt, firstDayAmount int64
	spent                   float64
	started                 time.Time
	window                  time.Duration
	account                 *auth.Auth
	session                 func() bool
	scope                   ReplyScope
	version                 uint64
}

// 省略截止与会话的快照不能在重启后重新激活已经过期的加成。
func (e *entry) savedExpiring() int64 {
	if e.creditExpiry != nil {
		return 0
	}
	return e.creditsExpiring
}

func (p *Pool) updateExpiryLocked(e *entry, expiring int64, q BalanceQuery) {
	e.creditExpiry = nil
	e.creditsExpiring = max(0, min(expiring, e.credits))
	if !q.detailed || e.creditsExpiring == 0 {
		return
	}
	now := time.Now()
	if p.expiryWindow <= 0 || expiring > e.credits || q.firstAt <= now.Unix() || q.firstAt > now.Add(p.expiryWindow).Unix() ||
		q.firstDayAmount < 0 || q.firstDayAmount > expiring {
		e.creditsExpiring = 0
		return
	}
	e.creditExpiry = &expiryEstimate{firstAt: q.firstAt, firstDayAmount: q.firstDayAmount, started: q.started,
		window: p.expiryWindow, account: q.account, session: q.session, scope: q.scope, version: e.balanceVersion}
}

// 正常扣费随余额一起推进版本。其他余额变化（例如余额用尽或企业改为不限额）
// 会让旧批次失效。先累计原始扣费，再换算为可排序的剩余整积分。
func (e *entry) debitExpiry(credit float64) {
	if x := e.creditExpiry; x != nil && x.version == e.balanceVersion {
		x.spent += credit
		x.version++
	}
}

func (x *expiryEstimate) current(e *entry, now time.Time) bool {
	if x.started.IsZero() || now.Before(x.started) || now.Sub(x.started) >= expiryPriorityTTL ||
		x.version != e.balanceVersion || x.firstAt <= now.Unix() || x.firstAt > now.Add(x.window).Unix() ||
		x.account != e.a || !x.scope.Matches(e.a) || !x.session() {
		return false
	}
	expires := e.a.ExpiresAtValue()
	if expires != 0 && expires <= now.Unix() {
		return false
	}
	return e.expiredAccess == nil || e.expiredAccess.renewed || e.expiredAccess.session != generationOf(e.a.RefreshSnapshot())
}

func (p *Pool) expiringCredits(e *entry, now time.Time) int64 {
	if p.expiryWindow <= 0 || e.credits <= 0 || e.creditsExpiring <= 0 {
		return 0
	}
	x := e.creditExpiry
	if x != nil && (x.window != p.expiryWindow || !x.current(e, now)) {
		return 0
	}
	return min(e.creditsExpiring, e.credits)
}

func (p *Pool) expiryRank(e *entry, now time.Time) (day, amount int64) {
	x := e.creditExpiry
	if x == nil || e.a.CreditReserve < 0 || e.credits <= e.a.CreditReserve || x.firstDayAmount <= 0 ||
		math.IsNaN(x.spent) || x.spent >= float64(x.firstDayAmount) {
		return 0, 0
	}
	amount = min(x.firstDayAmount-int64(math.Ceil(x.spent)), p.expiringCredits(e, now), e.credits-e.a.CreditReserve)
	if amount <= 0 {
		return 0, 0
	}
	// 上游的到期批次按 UTC+8 自然日合计。当天早几分钟过期不应压过金额更大的账号。
	return expiryDay(x.firstAt), amount
}

func expiryDay(at int64) int64 { return (at + 8*60*60) / (24 * 60 * 60) }

// firstExpiringLocked 只在原有候选中比较同成本的首轮账号，不触发查询或重试。
// 槽位已有主号或正准备建立固定主号时都完全保留原来的选择。
func (p *Pool) firstExpiringLocked(cands []weighted, now time.Time) *entry {
	if !p.expiringFirst || p.expiryWindow <= 0 || p.singleAccount || len(cands) < 2 {
		return nil
	}
	bestTier, bestCost := 3, math.Inf(1)
	var day, amount int64
	var best weighted
	var tied []weighted
	for _, c := range cands {
		e := c.e
		if !p.creditFloorOKLocked(e) || p.inFlightFull(e) || now.Sub(e.lastUsed) < minPickGap {
			continue
		}
		if c.tier > bestTier || (c.tier == bestTier && c.costReq > bestCost) {
			continue
		}
		if c.tier < bestTier || c.costReq < bestCost {
			bestTier, bestCost = c.tier, c.costReq
			day, amount, best = 0, 0, weighted{}
			tied = tied[:0]
		}
		d, n := p.expiryRank(e, now)
		if n <= 0 {
			continue
		}
		if day == 0 || d < day || (d == day && n > amount) {
			day, amount, best = d, n, c
			tied = tied[:0]
		} else if d == day && n == amount {
			// 只在同一成本、同一天、可用额度并列最高的候选之间抽签。
			if len(tied) == 0 {
				tied = append(tied, best)
			}
			tied = append(tied, c)
		}
	}
	if len(tied) > 0 {
		return p.pickWeighted(tied)
	}
	return best.e
}
