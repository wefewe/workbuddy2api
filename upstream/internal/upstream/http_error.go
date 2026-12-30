package upstream

import (
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// IsAuthFailure includes explicit account policy decisions. Callers must use
// Kind to decide whether reauthentication can help.
func IsAuthFailure(kind ErrKind) bool {
	switch kind {
	case ErrTokenRevoked, ErrTokenExpired, ErrAccountRestricted, ErrSessionDead, ErrAuthRejected:
		return true
	}
	return false
}

// StopAuthDispatch also stops on a failed authentication gateway. This is
// not evidence against any credential and must never advance a failure streak.
func StopAuthDispatch(kind ErrKind) bool {
	return kind == ErrAuthGateway || kind == ErrAuthRealm || IsAuthFailure(kind)
}

func authSummary(kind ErrKind) string {
	switch kind {
	case ErrAuthGateway:
		return "The upstream authentication gateway is temporarily unavailable."
	case ErrAuthRealm:
		return "The account's upstream region is disabled or inconsistent."
	case ErrTokenRevoked:
		return "The upstream service revoked the token."
	case ErrTokenExpired:
		return "The upstream token has expired."
	case ErrAccountRestricted:
		return "Account access is restricted by upstream security policy."
	case ErrSessionDead:
		return "The upstream session is no longer available."
	case ErrAuthRejected:
		return "The upstream service rejected authorization."
	}
	return ""
}

var (
	busyModelMessage    = regexp.MustCompile(`(?i)^(?:model busy|this model is currently saturated|模型繁忙)(?:$|[.。!！,，:：;；])`)
	numericBusinessCode = regexp.MustCompile(`^[0-9]{1,8}(-[0-9]{1,4})?$`)
	secretMarker        = regexp.MustCompile(`(?i)authorization|(?:access|refresh|device|id)[_. -]?token|(?:api|private|secret)[_. -]?key|password|passphrase|client[_-]?secret|\bcookie\b|\bbearer\s+|["']?(?:token|secret)["']?\s*[:=]|\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.|(?:https?|socks5h?)://[^\s/@]+@`)
	tokenRevoked        = regexp.MustCompile(`(?i)\brevoked\b|撤销|吊销|撤銷|吊銷`)
	tokenExpired        = regexp.MustCompile(`(?i)\bexpired\b|过期|過期`)
	tokenContext        = regexp.MustCompile(`(?i)\b(?:(?:access|refresh|invalid|bearer)[ _-]?token|credentials?|token (?:has been |was |has |is )?(?:revoked|expired))\b|令牌|凭证|憑證`)
	htmlDocument        = regexp.MustCompile(`(?i)^<(?:html|!doctype\s+html)(?:\s+[^<>]*)?>`)
	wafDocument         = regexp.MustCompile(`(?i)\b(?:403\s+forbidden|waf|web application firewall)\b`)
)

// RedactedBody reconstructs a minimal public error from trusted fields, even
// when an upstream error contains an authorization header or another secret.
func (e *Error) RedactedBody() string {
	code := e.Kind.String()
	if numericBusinessCode.MatchString(e.Code) {
		code = e.Code
	} else if e.Kind == ErrSoftRate {
		code = "rate_limit_exceeded"
	}
	fields := map[string]any{"message": "Upstream error details redacted.", "code": code}
	if e.Kind == ErrModelBusy {
		fields["message"] = "Model busy."
		fields["reason"] = e.Kind.String()
	} else if e.Kind == ErrSoftRate && e.Code == "14003" {
		fields["message"] = "Too many requests."
	}
	if e.RetryAfter > 0 && e.RetryAfter <= MaxRetryAfter {
		fields["retry_after"] = int64((e.RetryAfter-1)/time.Second) + 1
	}
	raw, _ := json.Marshal(map[string]any{"error": fields})
	return string(raw)
}

// SafeErrorBody is for failure payloads only. Keep ordinary errors intact,
// but never pass through a credential-bearing document or part of one.
func SafeErrorBody(body string) string {
	if secretMarker.MatchString(body) {
		return `{"error":{"message":"Upstream error details redacted."}}`
	}
	if strings.Contains(body, `\u`) {
		var decoded any
		if json.Unmarshal([]byte(body), &decoded) != nil {
			return `{"error":{"message":"Upstream error details redacted."}}`
		}
		normalized, _ := json.Marshal(decoded)
		if secretMarker.Match(normalized) {
			return `{"error":{"message":"Upstream error details redacted."}}`
		}
	}
	return body
}

// Extract only the business envelope. Request IDs, echoed prompts, choices
// and successful data can contain strings resembling error codes.
type errorSignals struct {
	accessConflict bool
	accessWait     time.Duration
	failed         bool
	code           string
	text           string
	named          ErrKind
	revoked        bool
	page           ErrKind
	rate14003      bool
	modelBusy      bool
	otherCode      bool
	rateWait       time.Duration
}

func readErrorSignals(body string) errorSignals {
	return responseSignals(0, body)
}

// Only inspect the beginning of the document. Do not react to tags in an
// error envelope or echoed prompt, or to the HTML of a quoted JSON value.
func authDocument(status int, body string) ErrKind {
	if (status != http.StatusUnauthorized && status != http.StatusForbidden) || !strings.HasPrefix(body, "<") {
		return ErrNone
	}
	prefix := body[:min(len(body), 4096)]
	for strings.HasPrefix(prefix, "<!--") {
		_, rest, ok := strings.Cut(prefix[4:], "-->")
		if !ok {
			return ErrNone
		}
		prefix = strings.TrimSpace(rest)
	}
	if !htmlDocument.MatchString(prefix) {
		return ErrNone
	}
	// Preserve the existing soft cooldown for explicit WAF denial pages.
	if status == http.StatusForbidden && wafDocument.MatchString(prefix) {
		return ErrWafBlock
	}
	return ErrAuthGateway
}

func responseSignals(status int, body string) errorSignals {
	var s errorSignals
	var root map[string]json.RawMessage
	trimmed := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(body), "\ufeff"))
	if !strings.HasPrefix(trimmed, "{") {
		s.page = authDocument(status, trimmed)
		if s.page == ErrNone && !strings.HasPrefix(trimmed, "[") && !strings.HasPrefix(trimmed, "\"") {
			s.text = strings.ToLower(trimmed)
		}
		return s
	}
	if json.Unmarshal([]byte(trimmed), &root) != nil {
		return s
	}
	s.readNode(root, true)
	s.failed = s.failed || string(root["success"]) == "false"
	if raw := root["error"]; len(raw) != 0 && string(raw) != "null" && string(raw) != `""` && string(raw) != "false" && string(raw) != "0" {
		var node map[string]json.RawMessage
		if json.Unmarshal(raw, &node) == nil {
			s.failed = s.failed || len(node) > 0
			// A transport status may wrap a more specific error. Do not
			// discard conflicting business codes or alias fields.
			if (s.code == "400" || s.code == "429") && root["errCode"] == nil && root["error_code"] == nil {
				s.otherCode = false
			}
			s.readNode(node, true)
			if s.rate14003 {
				s.otherCode = s.otherCode || conflictsWithRate(node)
				s.rateWait = providerRateWait(node)
			}
			s.readNested(node["data"])
		} else if raw[0] != '[' {
			s.failed = true
			s.readCode(raw)
			var message string
			if json.Unmarshal(raw, &message) == nil {
				s.text += " " + strings.ToLower(message)
			}
		}
	}
	if s.failed || status == http.StatusUnauthorized || status == http.StatusBadRequest || status == http.StatusForbidden {
		s.readNested(root["data"])
		s.readNested(root["extError"])
	}
	if s.rate14003 {
		// An error node may be nested while its retry policy is attached to
		// the response itself. Never look inside data or another request.
		s.otherCode = s.otherCode || conflictsWithRate(root)
		s.rateWait = max(s.rateWait, providerRateWait(root))
	}
	return s
}

func (s *errorSignals) readNested(raw json.RawMessage) {
	var node map[string]json.RawMessage
	if len(raw) != 0 && json.Unmarshal(raw, &node) == nil {
		s.readNode(node, false)
	}
}

func (s *errorSignals) readNode(node map[string]json.RawMessage, envelope bool) {
	if policy := node["retry_policy"]; len(policy) > 0 {
		s.readAccessPolicy(policy)
	}
	// Never infer revocation from the field name, a string, or a success payload.
	s.revoked = s.revoked || string(node["externalRevocation"]) == "true"
	var busyCode bool
	for _, key := range []string{"code", "errCode", "error_code"} {
		if raw := node[key]; len(raw) != 0 {
			if s.readCode(raw) == "14003" && envelope {
				busyCode = true
				s.rate14003 = true
			}
		}
	}
	for _, key := range []string{"msg", "message", "error_description", "displayMsg", "displayTips"} {
		raw := node[key]
		if len(raw) == 0 {
			continue
		}
		var msg string
		if json.Unmarshal(raw, &msg) == nil {
			s.text += " " + strings.ToLower(msg)
			if busyCode && key != "error_description" && busyModelMessage.MatchString(strings.TrimSpace(msg)) {
				s.modelBusy = true
			}
		} else {
			var translations map[string]string
			if json.Unmarshal(raw, &translations) == nil {
				var text strings.Builder
				for _, t := range translations {
					text.WriteByte(' ')
					text.WriteString(strings.ToLower(t))
					if busyCode && key != "error_description" && busyModelMessage.MatchString(strings.TrimSpace(t)) {
						s.modelBusy = true
					}
				}
				s.text += text.String()
			}
		}
	}
}

// 正常输出、明确成功标记或不同的拒绝原因，均不能仅凭 14003 建立冷却。
func conflictsWithRate(node map[string]json.RawMessage) bool {
	switch string(node["choices"]) {
	case "", "[]", "null":
	default:
		return true
	}
	switch string(node["reason"]) {
	case "", "null", `""`, `"model_busy"`:
		return string(node["success"]) == "true"
	}
	return true
}

func providerRateWait(node map[string]json.RawMessage) time.Duration {
	var policy struct {
		Wait json.RawMessage `json:"retry_after"`
	}
	_ = json.Unmarshal(node["retry_policy"], &policy)
	return max(retrySeconds(node["retry_after"]), retrySeconds(policy.Wait))
}

func (s *errorSignals) readCode(raw json.RawMessage) string {
	var code string
	if json.Unmarshal(raw, &code) != nil {
		if len(raw) == 0 || (raw[0] != '-' && (raw[0] < '0' || raw[0] > '9')) {
			return ""
		}
		code = string(raw)
	}
	code = strings.ToLower(strings.TrimSpace(code))
	switch code {
	case "", "null", "0", "200", "ok", "success":
		return ""
	case "token_expired", "expired_token", "invalid_token", "401":
		// These codes can describe an expired access token. Check the
		// complete response before allowing a subsequent renewal.
	default:
		s.accessConflict = true
	}
	switch code {
	case "account_restricted":
		s.named = ErrAccountRestricted
	case "token_revoked":
		s.revoked = true
	case "token_expired", "expired_token":
		if s.named != ErrAccountRestricted && s.named != ErrSessionDead {
			s.named = ErrTokenExpired
		}
	case "session_dead", "invalid_grant":
		if s.named != ErrAccountRestricted {
			s.named = ErrSessionDead
		}
	case "invalid_token", "auth_rejected", "unauthorized":
		if s.named == ErrNone {
			s.named = ErrAuthRejected
		}
	default:
		if numericBusinessCode.MatchString(code) && (s.code == "" || code == "12153" || code == "11140" || code == modelRateLimitCode) {
			s.code = code
		}
	}
	s.failed = true
	s.otherCode = s.otherCode || code != "14003"
	return code
}

func (s errorSignals) restricted() bool {
	t := s.text
	if s.named == ErrAccountRestricted || strings.Contains(t, "账号访问受限") || strings.Contains(t, "帳號訪問受限") ||
		strings.Contains(t, "账号因安全策略限制") || strings.Contains(t, "帳號因安全策略限制") ||
		strings.Contains(t, "account access is restricted by upstream security policy") {
		return true
	}
	return s.code == "11140" && (strings.Contains(t, "unusual activity") || strings.Contains(t, "abnormal activity") ||
		strings.Contains(t, "异常行为") || strings.Contains(t, "異常行為") || strings.Contains(t, "安全策略限制"))
}

func tokenEvidence(text string, explicit bool) ErrKind {
	if !explicit && !tokenContext.MatchString(text) {
		return ErrNone
	}
	revoked, expired := tokenRevoked.MatchString(text), tokenExpired.MatchString(text)
	if revoked == expired || strings.Contains(text, "not revoked") || strings.Contains(text, "not expired") ||
		strings.Contains(text, "未过期") || strings.Contains(text, "未撤销") {
		return ErrNone
	}
	if revoked {
		return ErrTokenRevoked
	}
	return ErrTokenExpired
}

func (s errorSignals) authKind(status int, headers http.Header) ErrKind {
	// Proxy errors, throttles and server outages can carry stale business data.
	if status == http.StatusProxyAuthRequired || status == http.StatusTooManyRequests || status >= 500 ||
		(status < 400 && !s.failed) {
		return ErrNone
	}
	if s.restricted() {
		return ErrAccountRestricted
	}
	var headerKind ErrKind
	if status == http.StatusUnauthorized || s.page != ErrNone {
		for name, values := range headers {
			if !strings.EqualFold(name, "WWW-Authenticate") {
				continue
			}
			for _, value := range values {
				kind := bearerFailure(value)
				if kind == ErrTokenRevoked {
					return kind
				}
				if kind == ErrTokenExpired || headerKind == ErrNone {
					headerKind = kind
				}
			}
		}
	}
	evidence := tokenEvidence(s.text, s.named == ErrAuthRejected)
	if s.revoked || evidence == ErrTokenRevoked {
		return ErrTokenRevoked
	}
	if s.code == "12153" || s.named == ErrSessionDead || strings.Contains(s.text, "offline user session not found") {
		return ErrSessionDead
	}
	if s.named == ErrTokenExpired || headerKind == ErrTokenExpired || evidence == ErrTokenExpired {
		return ErrTokenExpired
	}
	if s.page != ErrNone {
		if headerKind == ErrAuthRejected {
			return headerKind
		}
		return s.page
	}
	if status == http.StatusUnauthorized || s.named == ErrAuthRejected || s.code == "401" {
		return ErrAuthRejected
	}
	return ErrNone
}

// Parse one WWW-Authenticate field without mixing parameters from different
// challenges. Quoted strings may contain commas, escaped quotes or secrets.
// Only a classification is returned. Never store or log any header value.
func bearerFailure(field string) ErrKind {
	var bearer, invalid bool
	var desc string
	var result ErrKind
	consume := func() {
		if bearer && invalid {
			if k := tokenEvidence(strings.ToLower(desc), true); k != ErrNone && result != ErrTokenRevoked {
				result = k
			} else if result == ErrNone {
				result = ErrAuthRejected
			}
		}
	}
	for len(field) > 0 {
		end := len(field)
		quoted := false
		for i := 0; i < len(field); i++ {
			if quoted && field[i] == '\\' {
				i++
				continue
			}
			if field[i] == '"' {
				quoted = !quoted
			}
			if !quoted && field[i] == ',' {
				end = i
				break
			}
		}
		part := strings.TrimSpace(field[:end])
		field = field[end:]
		if len(field) > 0 {
			field = field[1:]
		}
		if i := strings.IndexAny(part, " \t"); i > 0 && !strings.Contains(part[:i], "=") && !strings.HasPrefix(strings.TrimSpace(part[i:]), "=") {
			consume()
			bearer, invalid, desc = strings.EqualFold(part[:i], "Bearer"), false, ""
			part = strings.TrimSpace(part[i:])
		} else if !strings.Contains(part, "=") {
			consume()
			bearer, invalid, desc = strings.EqualFold(part, "Bearer"), false, ""
			continue
		}
		key, value, ok := strings.Cut(part, "=")
		if !ok || !bearer {
			continue
		}
		value = strings.TrimSpace(value)
		if strings.HasPrefix(value, `"`) {
			unquoted, err := strconv.Unquote(value)
			if err != nil {
				continue
			}
			value = unquoted
		}
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "error":
			invalid = strings.EqualFold(value, "invalid_token")
		case "error_description":
			desc = value
		}
	}
	consume()
	return result
}

// HTTPError classifies HTTP and embedded business failures before truncation.
// Only nonzero business codes or explicit errors turn a 2xx into a failure.
func HTTPError(status int, header http.Header, body string) *Error {
	return responseSignals(status, body).httpError(status, header, body)
}

func (signals errorSignals) httpError(status int, header http.Header, body string) *Error {
	if status < 400 && !signals.failed {
		return nil
	}
	classificationStatus := status
	if status < 400 {
		classificationStatus = http.StatusBadRequest
		switch signals.code {
		case "429", "6020", "14018":
			classificationStatus = http.StatusTooManyRequests
		}
	}
	kind := classifyResponse(classificationStatus, body, signals, header)
	// #617：纯 14003 也是明确的频控业务码。只有同节点有容量提示才
	// 按模型繁忙处理，其余保留已有拒绝、认证和计费分类的优先级。
	rate14003 := signals.rate14003 && !signals.otherCode &&
		(status >= 200 && status < 300 || status == http.StatusBadRequest || status == http.StatusTooManyRequests)
	if kind == ErrClient && rate14003 {
		kind = ErrSoftRate
	}
	if kind == ErrNone {
		kind = ErrClient
	}
	if signals.page != ErrNone {
		// Do not read reset times or error details from echoed HTML. A trusted
		// Retry-After header is still handled by retryWait.
		body = ""
	}
	e := &Error{Kind: kind, Status: status, Code: signals.code}
	if kind == ErrModelBusy || kind == ErrSoftRate && rate14003 {
		e.Code = "14003"
		// Do not take a request-wide wait from echoed data or free-form text.
		if delay, ok := ParseRetryAfter(header); ok {
			e.RetryAfter = delay
		} else {
			e.RetryAfter = signals.rateWait
		}
	} else {
		e.RetryAfter = retryWait(header, body)
	}
	e.retryDisabled = RetryDisabled([]byte(body))
	e.gatewayPage = signals.page != ErrNone
	if kind == ErrTokenExpired && !e.retryDisabled && !e.gatewayPage {
		e.accessExpired = signals.accessExpiry(status, header, body)
		if e.accessExpired {
			e.RetryAfter = max(e.RetryAfter, signals.accessWait)
		}
	}
	if StopAuthDispatch(kind) {
		e.Msg = authSummary(kind)
	} else if signals.page == ErrWafBlock {
		e.Msg = "The upstream gateway blocked this request."
	} else if kind == ErrModelBusy || SafeErrorBody(body) != body {
		e.Msg = e.RedactedBody()
	} else {
		e.Msg = truncate(body, 200)
	}
	return e
}

func retrySeconds(raw json.RawMessage) time.Duration {
	s := strings.Trim(string(raw), `"`)
	if isAllDigits(s) {
		if d, ok := parseRetryNumber(s, "Retry-After"); ok {
			return d
		}
	}
	return 0
}

func retryWait(h http.Header, body string) time.Duration {
	if d, ok := ParseRetryAfter(h); ok {
		return d
	}
	var envelope struct {
		Wait   json.RawMessage `json:"retry_after"`
		Policy struct {
			Wait json.RawMessage `json:"retry_after"`
		} `json:"retry_policy"`
		Data struct {
			Wait json.RawMessage `json:"retry_after"`
		} `json:"data"`
		Error struct {
			Wait   json.RawMessage `json:"retry_after"`
			Policy struct {
				Wait json.RawMessage `json:"retry_after"`
			} `json:"retry_policy"`
		} `json:"error"`
	}
	if strings.Contains(body, "retry_after") {
		_ = json.Unmarshal([]byte(body), &envelope)
		for _, raw := range []json.RawMessage{envelope.Wait, envelope.Policy.Wait, envelope.Data.Wait, envelope.Error.Wait, envelope.Error.Policy.Wait} {
			if d := retrySeconds(raw); d > 0 {
				return d
			}
		}
	}
	if at, ok := ParseRateReset(body); ok {
		if d := time.Until(at); d > 0 && d <= MaxRetryAfter {
			return d
		}
	}
	return 0
}

func authError(err error) bool {
	var ue *Error
	return errors.As(err, &ue) && StopAuthDispatch(ue.Kind)
}

// The two catalog probes are independent. A bare 401 or a 404 from one
// cannot erase a definitive refusal from the other.
func catalogFailure(primary, secondary error) error {
	priority := func(err error) int {
		var ue *Error
		if errors.As(err, &ue) {
			switch ue.Kind {
			case ErrAccountRestricted:
				return 5
			case ErrTokenRevoked:
				return 4
			case ErrSessionDead:
				return 3
			case ErrTokenExpired:
				return 2
			case ErrAuthRejected:
				return 1
			}
		}
		return 0
	}
	if priority(secondary) > priority(primary) {
		return secondary
	}
	return primary
}
