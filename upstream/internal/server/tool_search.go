package server

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"workbuddy2api/internal/logfmt"
	"workbuddy2api/internal/pool"
	"workbuddy2api/internal/upstream"
)

// ---------------------------------------------------------------------------
// /v1/tools/search —— 搜索前选择可用账号，收到配额或登录拒绝后直接返回。
// ---------------------------------------------------------------------------

// toolSearchRequest /v1/tools/search 入站请求体。
type toolSearchRequest struct {
	Realm          string   `json:"realm"`
	Query          string   `json:"query"`
	MaxResults     int      `json:"max_results"`
	AllowedDomains []string `json:"allowed_domains"`
	BlockedDomains []string `json:"blocked_domains"`
	Freshness      string   `json:"freshness"`
}

// toolSearchValidity 搜索配额冷却的统一时长（账号级，无模型豁免语义）。
// 15001 是日配额：与硬冷却不同，它随当日重置自然恢复，软冷却到次日 04:00 的
// 既有 CooldownUntilTomorrow4AM 语义最贴近（签到/配额刷新窗口一致），
// 但保守起见先给短软冷却——若上游日初即重置，短冷却让号更早回池；
// 持续 15001 的号会被后续请求反复冷却，自然收敛到“全天不可用”。
const toolSearchQuotaCooldown = 10 * time.Minute

// Scoped searches require the same realm in both the path and the request.
// Older servers do not have the scoped route, so a rolling update cannot
// silently turn a restricted search into an unrestricted one.
func setSearchAccount(w http.ResponseWriter, r *http.Request, uid string) {
	const header = "X-WB-Group-Account"
	w.Header().Del(header)
	if r.Header.Get("X-WB-Want-Account") != "1" || uid == "" {
		return
	}
	short := logfmt.UID8(uid)
	for _, c := range short {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return
		}
	}
	w.Header().Set(header, short)
}

func (h *Handler) toolSearch(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	var req toolSearchRequest
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(&req); err != nil || dec.Decode(new(any)) != io.EOF {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid request body"})
		return
	}
	route := r.PathValue("realm")
	single := h.cfg.Pool.FixedAccountsEnabled() || route != "" || r.Header.Get("X-WB-Search-Attempts") == "1"
	if (req.Realm != "" && req.Realm != "cn" && req.Realm != "global") || (route != "" && route != req.Realm) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid or inconsistent search realm"})
		return
	}
	req.Query = strings.TrimSpace(req.Query)
	if req.Query == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error": "query is required",
		})
		return
	}
	if req.MaxResults <= 0 {
		req.MaxResults = 5
	}
	if req.MaxResults > 20 {
		req.MaxResults = 20
	}
	switch req.Freshness {
	case "", "d1", "m1", "y1":
	default:
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error": "freshness must be one of: d1, m1, y1",
		})
		return
	}

	// blocked_domains：官方 CLI 语义是拼进 query 文本（" -site:domain"）。
	// 在网关层完成拼接，调用方（DSH 插件）无需自行处理。
	q := req.Query
	for _, d := range req.BlockedDomains {
		d = strings.TrimSpace(d)
		if d != "" {
			q += " -site:" + d
		}
	}

	upReq := upstream.AgentToolSearchRequest{
		Query:          q,
		Type:           "text2text",
		MaxResults:     req.MaxResults,
		AllowedDomains: req.AllowedDomains,
		Freshness:      req.Freshness,
	}

	tried := map[string]bool{}
	var guard creditChecks
	var lastBody string
	var lastStatus int
	var lastErr *upstream.Error

	for i := 0; i < h.cfg.MaxRotate; i++ {
		acct := h.cfg.Pool.PickExcludingForRealm(tried, "", req.Realm)
		if acct == nil {
			break
		}
		// realm 由账号本身决定（agentToolSearchBase 分域），CN/global 都可搜。
		tried[acct.UID] = true
		var resp *upstream.AgentToolSearchResponse
		var err error
		var origin dispatchIdentity
		if !guard.submit(r.Context(), h, acct, true, "", func() {
			origin = captureIdentity(acct)
			setSearchAccount(w, r, acct.UID)
			resp, err = h.cfg.Upstream.AgentToolSearch(r.Context(), acct, upReq)
		}) {
			if h.cfg.Pool.FixedAccountsEnabled() || !guard.more(r.Context()) {
				break
			}
			if acct.CreditReserve > 0 {
				i--
			}
			continue
		}

		var uerr *upstream.Error
		if errors.As(err, &uerr) {
			if uerr.RequestRejected() {
				writeRequestRejection(w, uerr)
				return
			}
			if upstream.StopAuthDispatch(uerr.Kind) {
				h.noteAuthFailure(acct, uerr, false, origin)
				writeSearchAuthFailure(w, uerr)
				return
			}
			if explicitCreditRefusal(uerr) {
				h.applyErrorPolicy(acct.UID, uerr.Kind, uerr.Msg, "", uerr, origin.scope)
				reason := h.availability(w, req.Realm, "", uerr)
				if reason == "" {
					reason = "credit_exhausted"
				}
				writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "Insufficient upstream credits.", "reason": reason})
				return
			}
			// 任何模式都保留上游的等待或拒绝，不重新提交搜索。
			if single || acct.ProxyName != "" || h.cfg.Pool.FixedAccountsEnabled() || uerr.StopsReplay() || (uerr.Status >= 200 && uerr.Status < 300) {
				h.applyErrorPolicy(acct.UID, uerr.Kind, uerr.Msg, "", uerr, origin.scope)
				status := uerr.Status
				if uerr.Kind.Throttled() {
					status = http.StatusTooManyRequests
				} else if status < 400 || status > 599 {
					status = http.StatusBadGateway
				}
				response := map[string]any{"error": "search request was rejected"}
				setRetryAfter(w, uerr.RetryAfter)
				if status == http.StatusServiceUnavailable || status == http.StatusTooManyRequests {
					if reason := h.availability(w, req.Realm, "", uerr); reason != "" {
						response["reason"] = reason
					}
				}
				writeJSON(w, status, response)
				return
			}
			lastStatus = uerr.Status
			lastErr, lastBody = uerr, uerr.Msg
			if uerr.Status == 0 {
				lastBody = "Search service unavailable."
			}
			switch uerr.Kind {
			case upstream.ErrServer, upstream.ErrNotFound:
				h.applyErrorPolicy(acct.UID, uerr.Kind, uerr.Msg, "", uerr, origin.scope)
				continue
			default:
				// ErrClient / ErrBadParams / 其他：请求问题，不罚号不轮转，透传。
				writeJSON(w, http.StatusBadRequest, map[string]any{
					"error": "search request rejected by upstream",
					"code":  int(uerr.Kind),
					"msg":   uerr.Msg,
				})
				log.Printf("WARN: [server] search client error acct=%s: %s", logfmt.Label(acct.UID, acct.Nickname), uerr.Msg)
				return
			}
		}
		if err != nil {
			// 非分类错误（marshal 等本地问题）：透传 500。
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "web search failed"})
			return
		}

		// 上游 200 但业务码非 0（搜索域的业务信封，如 15001）。
		if resp.Code != 0 {
			if resp.IsQuotaExhausted() {
				// 上游为搜索日配额提供了明确的等待时间时，沿用它的截止时间。
				// 没有明确指示时保留原有 10 分钟软冷却。
				if resp.RetryAfter > 0 {
					h.cfg.Pool.CooldownSoftRate(acct.UID, toolSearchQuotaCooldown, time.Now().Add(resp.RetryAfter), "15001 web search quota", origin.scope)
				} else {
					h.cfg.Pool.Cooldown(acct.UID, pool.CoolSoft, toolSearchQuotaCooldown, "15001 web search quota", origin.scope)
				}
				if h.availability(w, req.Realm, "", nil) == "" {
					setRetryAfter(w, resp.RetryAfter)
				}
				if single || h.cfg.Pool.FixedAccountsEnabled() {
					writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "web search quota exhausted", "code": 15001})
				} else {
					// 保留旧版多账号调用方使用的字符串错误码。
					writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "web search quota exhausted", "code": "quota_web_search", "tried": 1})
				}
				return
			}
			// HTTP 200 携带非零业务码不属于成功，不返回部分结果。
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": "web search failed", "code": resp.Code})
			return
		}

		// 成功：原样透传上游信封（results/total_results/response_time_ms/provider）。
		h.cfg.Pool.NoteSuccessFor(acct, origin.current)
		log.Printf("INFO: [server] search ok acct=%s results=%d ms=%d total=%s",
			logfmt.Label(acct.UID, acct.Nickname), len(resp.Results), resp.ResponseTimeMs,
			time.Since(start).Round(time.Millisecond))
		writeJSON(w, http.StatusOK, resp)
		return
	}

	if guard.renewal != nil {
		setSearchAccount(w, r, guard.authUID)
		guard.renewal.write(w, true)
		return
	}
	if guard.refusal != nil {
		if guard.refusal.RequestRejected() {
			writeRequestRejection(w, guard.refusal)
			return
		}
		setSearchAccount(w, r, guard.authUID)
		if upstream.StopAuthDispatch(guard.refusal.Kind) {
			writeSearchAuthFailure(w, guard.refusal)
		} else {
			writeJSON(w, guard.refusalStatus(w), map[string]string{"error": "credit check was rejected"})
		}
		return
	}
	if guard.denied > 0 && lastStatus == 0 && lastBody == "" {
		guard.reserveUnavailable(w)
		return
	}
	status := http.StatusServiceUnavailable
	if lastStatus >= 400 {
		status = lastStatus
	}
	response := map[string]any{
		"error":  "no account available for web search",
		"detail": lastBody,
	}
	if status == http.StatusServiceUnavailable || status == http.StatusTooManyRequests {
		if reason := h.availability(w, req.Realm, "", lastErr); reason != "" {
			response["reason"] = reason
		}
	}
	writeJSON(w, status, response)
}

func writeSearchAuthFailure(w http.ResponseWriter, ue *upstream.Error) {
	if ue.AccessExpired() {
		setRetryAfter(w, ue.RetryAfter)
	}
	writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": ue.Msg, "code": ue.Kind.String()})
}
