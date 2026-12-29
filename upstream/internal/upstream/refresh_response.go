package upstream

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"workbuddy2api/internal/auth"
)

// A disabled international route must never fall back to the domestic
// refresh endpoint. Choose once from the credential's original region.
func (c *Client) refreshBase(snapshot *auth.Auth) (string, error) {
	if err := c.checkAccountRealm(snapshot); err != nil {
		return "", err
	}
	return c.chatBase(snapshot), nil
}

type refreshTokens struct {
	AccessToken, RefreshToken, Domain string
	ExpiresAt                         int64
}

var errRefreshResponse = errors.New("refresh_failed: invalid credential response")

// 仅换证接口把 429 / 6020 都视为续期限流。普通聊天的 6020 仍走排队策略。
// 兼容旧版信封的小写 errcode 与 data/error 内层错误，不能把提示文本当作业务码。
func refreshThrottled(raw []byte) bool {
	var data map[string]json.RawMessage
	if json.Unmarshal(raw, &data) != nil {
		return false
	}
	throttle := func(m map[string]json.RawMessage) bool {
		for _, key := range []string{"code", "errcode", "errCode", "error_code"} {
			switch string(m[key]) {
			case "429", "6020", `"429"`, `"6020"`:
				return true
			}
		}
		return false
	}
	if throttle(data) {
		return true
	}
	for _, part := range []string{"error", "data"} {
		var nested map[string]json.RawMessage
		if b := data[part]; len(b) > 0 && json.Unmarshal(b, &nested) == nil && throttle(nested) {
			return true
		}
	}
	return false
}

// 续期回执可能没有完整的业务信封。先保留等待头，再检查凭证。没有明确
// 身份证据的 401 不能让多个请求把同一次网关故障累计成必须重新登录。
func (c *Client) requestRefresh(a *auth.Auth, req *http.Request, shared *sharedRefreshWait) (refreshTokens, error) {
	req.Header.Set("Cache-Control", "no-store, no-cache")
	resp, err := c.credentialResponse(a, req)
	if err != nil {
		return refreshTokens{}, err
	}
	defer resp.Body.Close()
	shared.retryAfter, _ = ParseRetryAfter(resp.Header)
	status := resp.StatusCode
	if status < 200 || status >= 300 && status < 400 {
		return refreshTokens{}, invalidRefreshReply(status, shared.retryAfter)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if err != nil || len(raw) > 1<<20 || (resp.Header.Get("Age") != "" && resp.Header.Get("Age") != "0") {
		if status != http.StatusTooManyRequests {
			return refreshTokens{}, invalidRefreshReply(status, shared.retryAfter)
		}
		raw = nil // 429 头仍然有效，不从不完整或缓存的正文提取任何信息。
	}
	ue := HTTPError(status, resp.Header, string(raw))
	if status == http.StatusProxyAuthRequired || status == http.StatusRequestTimeout || status >= 500 {
		// A proxy or service error may echo an old identity response. Preserve
		// the upstream wait and no-retry directive without rejecting the user.
		ue.Kind, ue.Msg = ErrServer, "Token refresh failed."
		ue.retryDisabled = ue.retryDisabled || status < 500
		return refreshTokens{}, ue
	}
	if ue != nil && IsAuthFailure(ue.Kind) && ue.Kind != ErrAuthRejected {
		return refreshTokens{}, ue
	}
	if status == http.StatusTooManyRequests || (ue != nil && ue.Kind == ErrSoftRate) ||
		((status == 200 || status == 400 || status == 401 || status == 403) && refreshThrottled(raw)) {
		wait := refreshRetryAfter(resp.Header, raw)
		return refreshTokens{}, &Error{Kind: ErrSoftRate, Status: http.StatusTooManyRequests, RetryAfter: wait, Msg: "Token refresh is rate limited."}
	}
	if ue != nil {
		ue.retryDisabled = true
		if ue.Kind == ErrAuthRejected {
			ue.Kind, ue.Msg = ErrAuthGateway, authSummary(ErrAuthGateway)
		} else if !StopAuthDispatch(ue.Kind) {
			ue.Msg = "Token refresh failed."
		}
		return refreshTokens{}, ue
	}
	tok, err := parseRefreshResponse(raw, time.Now().Unix())
	if err != nil {
		return refreshTokens{}, invalidRefreshReply(status, retryWait(resp.Header, string(raw)))
	}
	return tok, nil
}

func invalidRefreshReply(status int, wait time.Duration) error {
	return errors.Join(errRefreshResponse, &Error{Kind: ErrServer, Status: status, RetryAfter: wait, Msg: "Token refresh failed.", retryDisabled: true})
}

// Decode an object without silently accepting repeated keys. Match the panel's
// case folding, but keep snake_case and camelCase separate to detect conflicts.
func uniqueResponseObject(raw []byte) (map[string]json.RawMessage, bool) {
	if !json.Valid(raw) {
		return nil, false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return nil, false
	}
	out := make(map[string]json.RawMessage)
	for d.More() {
		key, err := d.Token()
		name, ok := key.(string)
		if err != nil || !ok {
			return nil, false
		}
		name = strings.ToLower(name)
		var value json.RawMessage
		if out[name] != nil || d.Decode(&value) != nil {
			return nil, false
		}
		out[name] = value
	}
	return out, true
}

func refreshObject(raw []byte) (map[string]json.RawMessage, bool) {
	out, ok := uniqueResponseObject(raw)
	if !ok {
		return nil, false
	}
	for _, name := range []string{"code", "errcode", "error_code"} {
		if code := out[name]; code != nil {
			switch strings.ToLower(string(code)) {
			case "0", "200", `"0"`, `"200"`, `"ok"`, `"success"`:
			default:
				return nil, false
			}
		}
	}
	if success := out["success"]; success != nil && string(success) != "true" {
		return nil, false
	}
	switch string(out["error"]) {
	case "", "null", "false", "0", `""`:
		return out, true
	}
	return nil, false
}

func parseRefreshResponse(raw []byte, now int64) (refreshTokens, error) {
	var tok refreshTokens
	fields, ok := refreshObject(raw)
	if !ok {
		return tok, errRefreshResponse
	}
	if data := fields["data"]; data != nil {
		// Never splice an outer credential or expiry into a nested rotation.
		for _, key := range []string{"accesstoken", "access_token", "refreshtoken", "refresh_token", "expiresin", "expires_in", "expiresat", "expires_at"} {
			if fields[key] != nil {
				return tok, errRefreshResponse
			}
		}
		if fields, ok = refreshObject(data); !ok {
			return tok, errRefreshResponse
		}
	}
	// An absent RT means retain the old one. Explicitly invalid RTs must
	// never be paired with a new AT. Neither token is included in errors.
	for key, value := range map[string]*string{"access_token": &tok.AccessToken, "refresh_token": &tok.RefreshToken} {
		for _, name := range []string{key, strings.ReplaceAll(key, "_", "")} {
			if v := fields[name]; v != nil {
				var s string
				if json.Unmarshal(v, &s) != nil || (*value != "" && *value != s) || !validRefreshCredential(s) {
					return refreshTokens{}, errRefreshResponse
				}
				*value = s
			}
		}
	}
	// Domain goes into a header. Some clients also treat a URL as a custom
	// upstream, which must not be configured by a refresh response.
	if rawDomain := fields["domain"]; rawDomain != nil && json.Unmarshal(rawDomain, &tok.Domain) != nil {
		return refreshTokens{}, errRefreshResponse
	}
	if tok.AccessToken == "" || len(tok.Domain) > 253 || (tok.Domain != "" &&
		(!validRefreshCredential(tok.Domain) || strings.ContainsAny(tok.Domain, ":/@\\?#"))) {
		return refreshTokens{}, errRefreshResponse
	}
	if tok.ExpiresAt, ok = refreshExpiry(fields, now); !ok {
		return refreshTokens{}, errRefreshResponse
	}
	return tok, nil
}

func refreshExpiry(fields map[string]json.RawMessage, now int64) (int64, bool) {
	var at, duration int64
	var hasAt, hasDuration bool
	for _, key := range []string{"expiresat", "expires_at", "expiresin", "expires_in"} {
		raw := fields[key]
		if raw == nil {
			continue
		}
		text := string(raw)
		if raw[0] == '"' && json.Unmarshal(raw, &text) != nil {
			return 0, false
		}
		if text == "" || len(strings.TrimPrefix(text, "-")) > 19 || text[0] == '+' {
			return 0, false
		}
		n, err := strconv.ParseInt(text, 10, 64)
		if err != nil {
			return 0, false
		}
		if key == "expiresat" || key == "expires_at" {
			if n >= 1_000_000_000_000 {
				n /= 1000
			}
			if n <= now || n-now >= int64(refreshTokenExpiresInMax/time.Second) || (hasAt && at != n) {
				return 0, false
			}
			at, hasAt = n, true
		} else {
			if hasDuration && duration != n {
				return 0, false
			}
			duration, hasDuration = n, true
		}
	}
	// An out-of-range duration conveys no expiry. An explicit absolute
	// timestamp must be in the future, even if a TTL was also supplied.
	if duration > 0 && duration < int64(refreshTokenExpiresInMax/time.Second) {
		end := now + duration
		if hasAt && (at-end > 30 || end-at > 30) {
			return 0, false
		}
		if !hasAt || end < at {
			at = end
		}
	}
	return at, true
}
