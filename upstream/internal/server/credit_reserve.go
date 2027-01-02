package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"workbuddy2api/internal/auth"
	"workbuddy2api/internal/upstream"
)

// One budget per incoming request. A local admission refusal is not an
// upstream failure and does not use up a paid attempt. Bound preflight work
// independently, even if the operator configured a very large account pool.
type creditChecks struct {
	denied                      int
	boundCheckFailed            bool
	reason                      string
	elapsed                     time.Duration
	modelWait                   time.Duration
	refusal                     *upstream.Error
	renewal                     *refreshFailure
	authUID, authNick, authLine string
}

const (
	reserveCheckLimit = 8
	reserveCheckTime  = 6 * time.Second
)

func (c *creditChecks) more(ctx context.Context) bool {
	return !c.boundCheckFailed && c.modelWait == 0 && c.refusal == nil && c.renewal == nil && ctx.Err() == nil && c.denied < reserveCheckLimit && c.elapsed < reserveCheckTime
}

func (c *creditChecks) reject(reason string) bool {
	// Do not expose per-account results or turn mixed evidence into a
	// claim that every account ran out of credit.
	if c.denied == 0 {
		c.reason = reason
	} else if c.reason != reason {
		c.reason = "unverified"
	}
	c.denied++
	return false
}

// Never use a case-insensitive, ambiguous or missing model field as evidence
// that an outbound chat is free. Check the actual payload after rewrites.
func singleChatModel(body []byte, expected string) string {
	if expected == "" || strings.TrimSpace(expected) != expected {
		return ""
	}
	d := json.NewDecoder(bytes.NewReader(body))
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return ""
	}
	found := false
	for d.More() {
		tok, err := d.Token()
		key, ok := tok.(string)
		if err != nil || !ok {
			return ""
		}
		if strings.EqualFold(key, "model") {
			var name string
			if found || key != "model" || d.Decode(&name) != nil || name != expected {
				return ""
			}
			found = true
		} else if d.Decode(new(json.RawMessage)) != nil {
			return ""
		}
	}
	if tok, err := d.Token(); err != nil || tok != json.Delim('}') || !found || d.Decode(new(any)) != io.EOF {
		return ""
	}
	return expected
}

// The watcher may replace this file's Auth during a preflight. Only reuse
// the result while the billing identity, credentials and reserve still match.
func (h *Handler) sameCreditAccount(a *auth.Auth) bool {
	cur := h.cfg.Pool.AuthByUID(a.UID)
	if !a.RealmAllowed() || !cur.RealmAllowed() {
		return false
	}
	return cur == a || (cur != nil && cur.CreditReserve == a.CreditReserve &&
		cur.NativeRealm() == a.NativeRealm() && cur.EnterpriseID == a.EnterpriseID &&
		cur.FilePath == a.FilePath && cur.AccessTokenValue() == a.AccessTokenValue())
}

func (c *creditChecks) allow(ctx context.Context, h *Handler, a *auth.Auth, model string, body []byte) bool {
	if !h.sameCreditAccount(a) {
		return c.reject("stale")
	}
	if err := ctx.Err(); err != nil {
		return c.reject(upstream.ReserveFailureReason(err))
	}
	if a.CreditReserve == 0 {
		return true
	}
	if c.elapsed >= reserveCheckTime {
		return c.reject("timeout")
	}
	if a.CreditReserve < 0 || !c.more(ctx) {
		return c.reject("unverified")
	}
	start := time.Now()
	probe, cancel := context.WithTimeout(ctx, reserveCheckTime-c.elapsed)
	defer cancel()
	origin := captureIdentity(a)
	ok, err := h.cfg.Upstream.CheckCreditReserve(probe, a, a.CreditReserve, singleChatModel(body, model))
	c.elapsed += time.Since(start)
	// A failed bound billing check must not send the same request through
	// a default exit. A verified low balance remains a local admission result.
	if err != nil && a.ProxyName != "" {
		c.boundCheckFailed = true
	}
	// A rejected credential is not a local balance decision. Stop this
	// request here, before any paid work or another account's preflight.
	var ue *upstream.Error
	if errors.As(err, &ue) && ue.StopsReplay() {
		c.refusal = ue
		if upstream.StopAuthDispatch(ue.Kind) {
			h.noteAuthFailure(a, ue, false, origin)
		} else if ue.Kind == upstream.ErrSoftRate || ue.Kind == upstream.ErrWafBlock || ue.Kind == upstream.ErrHardCredit {
			h.applyErrorPolicy(a.UID, ue.Kind, "", "", ue, origin.scope)
		}
		c.authUID, c.authNick, c.authLine = a.UID, a.Nickname, a.ProxyName
		return false
	}
	switch {
	case !h.sameCreditAccount(a):
		return c.reject("stale")
	case probe.Err() != nil:
		return c.reject(upstream.ReserveFailureReason(probe.Err()))
	case err != nil:
		return c.reject(upstream.ReserveFailureReason(err))
	case !ok:
		return c.reject("insufficient")
	}
	return true
}

// Existing non-chat operations return only after a search or a submission
// has finished. Release before handling the response (including video polls).
// Media without a reserve keeps the original concurrency rules outside fixed mode.
func (c *creditChecks) submit(ctx context.Context, h *Handler, a *auth.Auth, search bool, model string, send func()) bool {
	if search || a.CreditReserve != 0 || h.cfg.Pool.FixedAccountsEnabled() {
		release := h.cfg.Pool.Lease(a)
		if release == nil {
			if a.CreditReserve != 0 {
				c.reject("busy")
			}
			return false
		}
		defer release()
	}
	if ctx.Err() != nil {
		return false
	}
	if failure := h.prepareSession(a, model, false); failure != nil {
		c.renewal = failure
		c.authUID, c.authNick, c.authLine = a.UID, a.Nickname, a.ProxyName
		return false
	}
	if !c.allow(ctx, h, a, "", nil) || !h.cfg.Pool.CanDispatch(a, model) {
		return false
	}
	// 预检期间其他在途请求可能刚收到模型等待。与聊天一样，在实际提交前重查。
	if !search {
		c.modelWait = h.busyModels.wait(busyModel{a.NativeRealm(), model}, 0, time.Now())
		if c.modelWait > 0 {
			return false
		}
	}
	send()
	return true
}

func (c *creditChecks) refusalStatus(w http.ResponseWriter) int {
	ue := c.refusal
	setRetryAfter(w, ue.RetryAfter)
	if ue.Kind.Throttled() || ue.Status == http.StatusTooManyRequests {
		return http.StatusTooManyRequests
	}
	return http.StatusServiceUnavailable
}

func (c *creditChecks) reportPreflightFailure(w http.ResponseWriter, st *chatStat) bool {
	if c.modelWait > 0 {
		writeModelBusy(w, st, c.modelWait)
		return true
	}
	if c.refusal == nil && c.renewal == nil {
		return false
	}
	st.uid, st.nick, st.line = c.authUID, c.authNick, c.authLine
	if c.renewal != nil {
		st.status = c.renewal.write(w, false)
	} else if c.refusal.RequestRejected() {
		st.status = writeRequestRejection(w, c.refusal)
	} else if upstream.StopAuthDispatch(c.refusal.Kind) {
		st.status = http.StatusServiceUnavailable
		writeAuthFailure(w, c.refusal)
	} else {
		st.status = c.refusalStatus(w)
		writeOpenAIError(w, st.status, "credit_check_rejected", "The upstream service rejected the credit check. Please wait before retrying.")
	}
	return true
}

func (c *creditChecks) reserveUnavailable(w http.ResponseWriter) {
	reason := c.reason
	switch reason {
	case "schema", "group_mismatch", "identity", "incomplete", "amount",
		"timeout", "unavailable", "stale", "insufficient", "busy":
	default:
		reason = "unverified"
	}
	writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": map[string]string{
		"type": "api_error", "code": "credit_reserve",
		"message":        "No eligible account passed the credit reserve check. Check the balance and model pricing.",
		"reserve_source": "gateway", "reserve_reason": reason,
	}})
}
