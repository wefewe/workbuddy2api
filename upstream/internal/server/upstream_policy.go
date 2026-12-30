package server

import (
	"encoding/json"
	"net/http"
	"time"

	"workbuddy2api/internal/auth"
	"workbuddy2api/internal/pool"
	"workbuddy2api/internal/upstream"
)

// 凭据更新后，旧的认证响应不再计数。相同账号和企业的真实额度限制仍然有效。
type dispatchIdentity struct {
	scope   pool.ReplyScope
	current func() bool
}

func captureIdentity(a *auth.Auth) dispatchIdentity {
	return dispatchIdentity{scope: pool.ScopeOf(a), current: a.AccessUnchanged()}
}

// 只接受这一次请求使用的凭据。延迟的拒绝不能覆盖已经替换的登录状态。
// 账号访问受限、凭据撤销、访问令牌过期与普通 401 各自保留独立原因。
func (h *Handler) noteAuthFailure(a *auth.Auth, ue *upstream.Error, refresh bool, origin dispatchIdentity) {
	kind := ue.Kind
	reason := upstream.AuthFailureReason(kind)
	if a == nil || reason == "" {
		return
	}
	if !refresh && ue.AccessExpired() && h.cfg.Pool.NoteAccessExpiry(a, origin.current, ue.RetryAfter) {
		return
	}
	if kind == upstream.ErrAccountRestricted {
		// 账号级访问限制与这一次访问令牌的有效期无关。
		h.cfg.Pool.Disable(a.UID, reason, origin.scope)
	} else if upstream.ImmediateAuthFailure(kind, refresh) {
		h.cfg.Pool.DisableFor(a, reason, origin.current)
	} else {
		h.cfg.Pool.NoteAuthFailureFor(a, reason, origin.current)
	}
}

// 客户端通过了网关鉴权。上游凭据问题不能映射成客户端 API Key 错误，
// 也不能透传响应头、上游原文或其他账号信息。
func writeAuthFailure(w http.ResponseWriter, ue *upstream.Error) {
	if ue.AccessExpired() {
		setRetryAfter(w, ue.RetryAfter)
	}
	writeOpenAIErrorHint(w, http.StatusServiceUnavailable, ue.Kind.String(), ue.Msg,
		upstream.GatewayHint(ue.Kind, ue.Msg, upstream.HintContext{}))
}

// 已写出 SSE 时，流处理器已转发唯一一帧脱敏错误。此处只登记终态，
// 不追加第二条错误，不解除已有的会话绑定，也不记录账号失败。
func writeRequestRejection(w http.ResponseWriter, ue *upstream.Error) int {
	if w != nil {
		w.Header().Del("X-WB-Group-Account")
		writeJSON(w, http.StatusBadRequest, json.RawMessage(ue.RedactedBody()))
	}
	return http.StatusBadRequest
}

// Search and media endpoints can report depleted credits inside an HTTP
// 200 or 429 envelope. Only a definite billing refusal warrants this path.
func explicitCreditRefusal(ue *upstream.Error) bool {
	return ue.Kind == upstream.ErrHardCredit && (ue.Code == "14018" || ue.Status == http.StatusPaymentRequired)
}

// 流式转发和聚合共享分类，且都只处理一次。已收到响应帧，不能重新派发。
func (h *Handler) noteChatFrameError(a *auth.Auth, model string, ue *upstream.Error, origin dispatchIdentity) int {
	if upstream.IsAuthFailure(ue.Kind) {
		h.noteAuthFailure(a, ue, false, origin)
		return http.StatusServiceUnavailable
	}
	h.applyErrorPolicy(a.UID, ue.Kind, ue.Msg, model, ue, origin.scope)
	switch ue.Kind {
	case upstream.ErrSoftRate, upstream.ErrUpstreamQueue, upstream.ErrModelBusy:
		return http.StatusTooManyRequests
	case upstream.ErrHardCredit, upstream.ErrWafBlock, upstream.ErrAccountFault:
		return http.StatusServiceUnavailable
	case upstream.ErrBadParams, upstream.ErrPromptTooLong, upstream.ErrImageInvalid,
		upstream.ErrEmptyMessage, upstream.ErrContentBlocked, upstream.ErrUnsupportedContent,
		upstream.ErrToolCallMismatch:
		return http.StatusBadRequest
	default:
		return http.StatusBadGateway
	}
}

// 时间和原因取同一个池快照。只有当前版本、当前模型没有更早的可用账号
// 时才给出等待时间。队列限流等未入池的错误保留上游明确给出的等待时间。
func (h *Handler) availability(w http.ResponseWriter, realm, model string, ue *upstream.Error) string {
	reason, wait := h.cfg.Pool.Unavailability(realm, model)
	if wait <= 0 && ue != nil && !upstream.IsAuthFailure(ue.Kind) &&
		reason != "paused" && reason != "reauth" && reason != "restricted" {
		wait = ue.RetryAfter
	}
	setRetryAfter(w, wait)
	return reason
}

// 显式重置时刻有效时沿用原有的优先级。过期或异常远的墙钟不能盖过
// Retry-After，否则已冷却的账号会被立即再次选中。
func rateReset(body string, ue *upstream.Error) time.Time {
	now := time.Now()
	if at, ok := upstream.ParseRateReset(body); ok && at.After(now) && at.Sub(now) <= upstream.MaxRetryAfter {
		return at
	}
	if ue != nil && ue.RetryAfter > 0 && ue.RetryAfter <= upstream.MaxRetryAfter {
		return now.Add(ue.RetryAfter)
	}
	return time.Time{}
}
