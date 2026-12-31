package upstream

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"time"

	"workbuddy2api/internal/auth"
)

const (
	refreshBackoffBase  = time.Minute
	refreshBackoffMax   = 30 * time.Minute
	refreshBackoffLimit = 2048
)

type refreshIdentity struct {
	owner, session [32]byte
}

// 使用同一个出站快照，缓存中不保留凭据、用户标识、响应体或错误原文。
func refreshKey(snapshot *auth.Auth) refreshIdentity {
	owner, _ := json.Marshal([3]string{snapshot.UID, snapshot.EnterpriseID, snapshot.NativeRealm()})
	session, _ := json.Marshal([2]string{snapshot.AccessToken, snapshot.RefreshToken})
	key := refreshIdentity{sha256.Sum256(owner), sha256.Sum256(session)}
	if snapshot.UID == "" {
		key.owner = key.session
	}
	return key
}

type refreshDelay struct {
	session [32]byte
	until   time.Time
	step    time.Duration
	kind    ErrKind
}

type delayedRefreshError struct {
	cause  error
	wait   time.Duration
	step   time.Duration
	cached bool
}

func (e *delayedRefreshError) Error() string { return "token refresh temporarily unavailable" }
func (e *delayedRefreshError) Unwrap() error { return e.cause }

// RefreshBackoff 返回同一枚凭据的剩余等待时长，以及本次是否直接命中等待窗口。
// 与账号认证失败、429 风险暂停和一般请求熔断分别处理。
func RefreshBackoff(err error) (wait time.Duration, cached bool) {
	var delay *delayedRefreshError
	if errors.As(err, &delay) {
		return delay.wait, delay.cached
	}
	return 0, false
}

func (c *Client) pendingRefresh(key refreshIdentity, now time.Time) error {
	c.refreshMu.Lock()
	defer c.refreshMu.Unlock()
	d, ok := c.refreshDelays[key.owner]
	if !ok {
		return nil
	}
	if d.session != key.session || now.Sub(d.until) > refreshBackoffMax {
		delete(c.refreshDelays, key.owner)
		return nil
	}
	if !now.Before(d.until) {
		return nil
	}
	return cachedRefreshWait(d.until.Sub(now), d.kind)
}

func cachedRefreshWait(wait time.Duration, kind ErrKind) error {
	ue := &Error{Kind: kind, Status: http.StatusServiceUnavailable, Msg: "Token refresh temporarily unavailable.", RetryAfter: wait}
	switch kind {
	case ErrAuthGateway:
		ue.Msg = authSummary(ErrAuthGateway)
	case ErrSoftRate:
		ue.Status, ue.Msg = http.StatusTooManyRequests, "Token refresh is rate limited."
	}
	return &delayedRefreshError{cause: ue, wait: wait, cached: true}
}

// Only a real throttle has a positive delay. A local safety pause has no
// RetryAfter and must never create another hold or move an existing deadline.
func refreshDelayKind(err error) (ErrKind, time.Duration) {
	var ue *Error
	if errors.As(err, &ue) {
		switch {
		case ue.Kind == ErrSoftRate && ue.RetryAfter > 0:
			return ErrSoftRate, ue.RetryAfter
		case ue.Kind == ErrSoftRate || ue.Kind == ErrAuthRealm || IsAuthFailure(ue.Kind):
			return ErrNone, 0
		case ue.Kind == ErrAuthGateway:
			return ErrAuthGateway, ue.RetryAfter
		case ue.Status >= 200 && ue.Status < 600:
			// Includes failed 200 envelopes, proxy authentication and unknown
			// gateway failures. None of these prove the credential is invalid.
			return ErrServer, ue.RetryAfter
		}
	}
	if errors.Is(err, auth.ErrRefreshAccessExpired) || errors.Is(err, errRefreshResponse) {
		return ErrServer, 0
	}
	var network net.Error
	if !errors.Is(err, context.Canceled) && (errors.Is(err, context.DeadlineExceeded) || errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) || errors.As(err, &network)) {
		return ErrServer, 0
	}
	return ErrNone, 0
}

// 单飞的发起者只记录一次。真实成功、明确拒绝或登录变更终止上一个故障序列。
func (c *Client) finishRefresh(key refreshIdentity, now time.Time, err error) error {
	return c.finishRefreshAfter(key, now, err, 0, 0)
}

// 共享等待到期后恢复指数退避的进度；Retry-After 要求的更长等待不计入步长。
func (c *Client) finishRefreshAfter(key refreshIdentity, now time.Time, err error, previous, requested time.Duration) error {
	kind, retryAfter := refreshDelayKind(err)
	c.refreshMu.Lock()
	defer c.refreshMu.Unlock()
	d, found := c.refreshDelays[key.owner]
	if found && d.session != key.session {
		return err // 迟到的旧会话回执不影响新登录
	}
	if kind == ErrNone {
		delete(c.refreshDelays, key.owner)
		return err
	}
	if c.refreshDelays == nil {
		c.refreshDelays = make(map[[32]byte]refreshDelay)
	}
	if !found && len(c.refreshDelays) >= refreshBackoffLimit {
		var oldest [32]byte
		var until time.Time
		for id, entry := range c.refreshDelays {
			if until.IsZero() || entry.until.Before(until) {
				oldest, until = id, entry.until
			}
		}
		delete(c.refreshDelays, oldest)
	}
	step := min(refreshBackoffMax, max(refreshBackoffBase, 2*max(d.step, previous)))
	// 指数上限仅约束本地等待，更长的有效 Retry-After 仍须遵守。
	if kind == ErrSoftRate {
		step = 0 // 服务端限流有独立的等待时间，不继承也不加倍临时故障的步长。
	}
	wait := max(step, min(max(retryAfter, requested), MaxRetryAfter))
	c.refreshDelays[key.owner] = refreshDelay{session: key.session, until: now.Add(wait), step: step, kind: kind}
	return &delayedRefreshError{cause: err, wait: wait, step: step}
}
