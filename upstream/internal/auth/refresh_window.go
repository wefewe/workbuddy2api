package auth

import "time"

// CheckinRefreshSkew 是命令行与定时签到共用的提前刷新上限。
const CheckinRefreshSkew = 10 * time.Minute

// UnknownExpiryRefreshGap 是上游没有提供到期时间时的刷新间隔。
// 仅用于控制请求频率，不写入或猜测令牌的真实到期时间。
const UnknownExpiryRefreshGap = 24 * time.Hour

// RefreshTiming 是同一次读取中的两个 Unix 秒时间戳。
type RefreshTiming struct {
	ExpiresAt   int64
	SucceededAt int64
}

func (a *Auth) RefreshTiming() RefreshTiming {
	if a == nil {
		return RefreshTiming{}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return RefreshTiming{ExpiresAt: a.ExpiresAt, SucceededAt: a.RefreshSucceededAt}
}

// LastSuccess 拒绝未来的时间和不属于当前令牌寿命的记录。
// 时间戳精度为秒，同一秒内的后续请求也要看到刚完成的刷新。
func (r RefreshTiming) LastSuccess(now time.Time) (time.Time, bool) {
	if r.SucceededAt <= 0 || r.SucceededAt > now.Unix() ||
		(r.ExpiresAt > 0 && r.SucceededAt >= r.ExpiresAt) {
		return time.Time{}, false
	}
	return time.Unix(r.SucceededAt, 0), true
}

// OlderThan 只用两个有效的刷新时间判断回滚。旧版文件或人工重登可能没有时间，
// 秒级时间相同也不能据此否决另一进程刚刚写入的凭据。
func (r RefreshTiming) OlderThan(previous RefreshTiming, now time.Time) bool {
	_, known := r.LastSuccess(now)
	_, previousKnown := previous.LastSuccess(now)
	return known && previousKnown && r.SucceededAt < previous.SucceededAt
}

// Due 只缩短原有的提前刷新窗口。未知到期时仅限近期确有成功刷新的令牌防抖。
func (r RefreshTiming) Due(now time.Time, within time.Duration) bool {
	last, known := r.LastSuccess(now)
	if r.ExpiresAt <= 0 {
		return !known || now.Sub(last) >= UnknownExpiryRefreshGap
	}
	if r.ExpiresAt <= now.Unix() {
		return true
	}
	if within <= 0 || now.Add(within).Unix() < r.ExpiresAt {
		return false
	}
	if !known {
		return true
	}
	// 仅一秒寿命的令牌也不能在签发当秒再次刷新。真正到期已在上面先判断。
	if r.SucceededAt == now.Unix() {
		return false
	}
	// 只在原有提前窗口内应用寿命上限。按整数秒相减，避免将异常大的
	// Unix 时间戳直接乘以 time.Second 造成 duration 溢出。
	lead := max(int64(1), (r.ExpiresAt-r.SucceededAt)/5)
	return r.ExpiresAt-now.Unix() <= lead
}
