package server

import (
	"errors"
	"net/http"
	"time"

	"workbuddy2api/internal/auth"
	"workbuddy2api/internal/upstream"
)

// All surfaces stop at a failed preflight. Only a classified, sanitized
// authentication failure may be passed through to the response writer.
type refreshFailure struct {
	code, message string
	refusal       *upstream.Error
	wait          time.Duration
	unbind        bool
}

func (f *refreshFailure) Error() string {
	if f.refusal != nil {
		return f.refusal.Kind.String()
	}
	return f.code
}

func (f *refreshFailure) write(w http.ResponseWriter, search bool) int {
	status := http.StatusServiceUnavailable
	setRetryAfter(w, f.wait)
	if f.refusal != nil {
		if search {
			writeSearchAuthFailure(w, f.refusal)
		} else {
			writeAuthFailure(w, f.refusal)
		}
		return status
	}
	if f.code == "refresh_rate_limited" {
		status = http.StatusTooManyRequests
	}
	if search {
		writeJSON(w, status, map[string]string{"error": f.message, "code": f.code})
	} else {
		writeOpenAIError(w, status, f.code, f.message)
	}
	return status
}

// Chat already checks the local refresh window. Search and media opt in only
// for a confirmed early expiry, so ordinary submissions incur no new network
// requests. Keep the existing refresh flight, disk lock and credential checks.
func (h *Handler) prepareSession(a *auth.Auth, model string, checkLocal bool) *refreshFailure {
	p := h.cfg.Pool
	before := a.RefreshSnapshot()
	release, refused := p.AcquireAccessRefresh(a, before)
	if release != nil {
		defer release()
	}
	expired := func() *refreshFailure {
		return &refreshFailure{code: "token_expired", message: "The upstream token expired and the session could not be renewed. Please sign in again.", unbind: true}
	}
	if refused {
		return expired()
	}
	if release == nil && (!checkLocal || !before.NeedsRefresh(h.cfg.RefreshSkew)) {
		return nil
	}
	changed := func() *refreshFailure {
		return &refreshFailure{code: "account_changed", message: "The account changed while refreshing. Please try again.", unbind: true}
	}
	if !p.CanDispatch(a, model) {
		return changed()
	}
	origin := captureIdentity(a)
	err := h.cfg.Upstream.RefreshTokenIfCurrent(a, before, p.NoteRefreshSuccessFor)
	if err == nil {
		if !p.CanDispatch(a, model) {
			return changed()
		}
		if release != nil && !p.NoteAccessRenewed(a, before) {
			return expired()
		}
		return nil
	}
	var ue *upstream.Error
	if errors.As(err, &ue) && ue.Kind == upstream.ErrSoftRate {
		return &refreshFailure{code: "refresh_rate_limited", message: "Token refresh is rate limited. Please wait before retrying.", wait: ue.RetryAfter}
	}
	if wait, _ := upstream.RefreshBackoff(err); wait > 0 {
		if ue != nil && ue.Kind == upstream.ErrAuthGateway {
			return &refreshFailure{refusal: ue, wait: wait}
		}
		return &refreshFailure{code: "refresh_unavailable", message: "Token refresh is temporarily unavailable. Please retry after the indicated delay.", wait: wait}
	}
	if errors.Is(err, auth.ErrRefreshLockBusy) {
		return &refreshFailure{code: "refresh_busy", message: "Account refresh is in progress. Please try again shortly."}
	}
	if errors.Is(err, upstream.ErrRefreshSuperseded) {
		return changed()
	}
	if ue != nil && upstream.StopAuthDispatch(ue.Kind) {
		if !upstream.SharedRefreshFailure(err) {
			h.noteAuthFailure(a, ue, true, origin)
		}
		return &refreshFailure{refusal: ue, unbind: true}
	}
	return &refreshFailure{code: "refresh_unavailable", message: "Token refresh did not complete. Check the account status before retrying."}
}
