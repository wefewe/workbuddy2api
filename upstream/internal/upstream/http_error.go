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
	requestBlocked      = regexp.MustCompile(`(?i)^(?:request (?:blocked|rejected)|(?:本次)?请求(?:已)?被(?:拦截|拒绝)|(?:本次)?請求(?:已)?被(?:攔截|拒絕))(?:$|[.!?,。！？，:：;；])`)
	legacyChannelCode   = regexp.MustCompile(`("(?:code|errCode|error_code)"\s*:\s*)11-128(\s*[,}])`)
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
	if e.RequestRejected() {
		fields := map[string]string{"type": "api_error", "code": e.rejection, "message": e.rejectionMessage()}
		if e.Code == "11128" || e.Code == "11-128" {
			fields["upstream_code"] = e.Code
		}
		raw, _ := json.Marshal(map[string]any{"error": fields})
		return string(raw)
	}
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
	policyCode     string
	channelCode    string
	contentCode    string
	requestCode    string
	accessConflict bool
	accessWait     time.Duration
	failed         bool
	code           string
	text           string
	named          ErrKind
	revoked        bool
	page           ErrKind
	rate14003      bool
	hasModelLimit  bool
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
	legacy := json.Unmarshal([]byte(trimmed), &root) != nil
	if legacy {
		// #201 曾有未加引号的 11-128。兼容这一种写法，仍须能解析
		// 完整信封，绝不在无法解析的正文或回显数据里猜拒绝原因。
		if !strings.Contains(trimmed, "11-128") || json.Unmarshal([]byte(quoteLegacyCode(trimmed)), &root) != nil {
			return s
		}
	}
	s.readNode(root, true)
	explicitError := string(root["success"]) == "false"
	s.failed = s.failed || explicitError
	if raw := root["error"]; len(raw) != 0 && string(raw) != "null" && string(raw) != `""` && string(raw) != "false" && string(raw) != "0" {
		var node map[string]json.RawMessage
		if json.Unmarshal(raw, &node) == nil {
			explicitError = explicitError || len(node) > 0
			s.failed = s.failed || len(node) > 0
			// A transport status may wrap a more specific error. Do not
			// discard conflicting business codes or alias fields.
			if (s.code == "400" || s.code == "429") && root["errCode"] == nil && root["errorCode"] == nil && root["error_code"] == nil {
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
	// HTTP 拒绝、明确的 error 事件或非零业务码的独立错误信封都不能重发。
	// 仅码不能推断渠道或审核，不在正常输出或成功数据里搜索业务码。
	if s.policyCode != "" && s.requestCode == "" &&
		(status == http.StatusBadRequest || status == http.StatusForbidden || explicitError ||
			status >= 200 && status < 300 && string(root["success"]) != "true" &&
				root["choices"] == nil && root["data"] == nil && root["usage"] == nil) {
		s.requestCode = s.policyCode
	}
	if legacy && s.policyCode == "" {
		return errorSignals{}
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

const channelMessage = "本次请求未通过上游渠道校验，请使用官方支持的客户端。"

func (e *Error) rejectionMessage() string {
	switch e.rejection {
	case "channel_check_rejected":
		return channelMessage
	case "content_blocked":
		return "本次请求未通过上游内容审核。"
	}
	return "上游已拒绝本次请求，未提供具体原因。"
}

func quoteLegacyCode(body string) string {
	return legacyChannelCode.ReplaceAllString(body, `$1"11-128"$2`)
}

func channelMessageMatches(msg string) bool {
	lower := strings.ToLower(strings.TrimSpace(msg))
	return strings.Contains(lower, "渠道校验") || strings.Contains(lower, "渠道校驗") ||
		strings.Contains(lower, "channel verification") || strings.Contains(lower, "official client") ||
		strings.TrimSuffix(lower, ".") == "illegal api invocation from an unapproved channel"
}

func (s *errorSignals) readNode(node map[string]json.RawMessage, envelope bool) {
	if policy := node["retry_policy"]; len(policy) > 0 {
		s.readAccessPolicy(policy)
	}
	// Never infer revocation from the field name, a string, or a success payload.
	s.revoked = s.revoked || string(node["externalRevocation"]) == "true"
	var busyCode bool
	var policyCode string
	for _, key := range []string{"code", "errCode", "errorCode", "error_code"} {
		if raw := node[key]; len(raw) != 0 {
			code := s.readCode(raw)
			if !envelope {
				continue
			}
			switch code {
			case "14003":
				busyCode = true
				s.rate14003 = true
			case "11128", "11-128":
				policyCode = code
				s.policyCode = code
			case "channel_check_rejected":
				s.channelCode = code
			case "content_blocked":
				s.contentCode = code
			case "request_rejected":
				s.requestCode = code
			}
		}
	}
	// 同码也用于内容审核。只检查带码的同一错误节点，不取 requestId、
	// data、输入消息或工具参数中的文案。翻译字段与单一字符串同等处理。
	readMessage := func(key, msg string) {
		if policyCode != "" {
			switch {
			case channelMessageMatches(msg):
				s.channelCode = policyCode
			case strings.Contains(strings.ToLower(msg), "blocked by security policy"):
				s.contentCode = policyCode
			case requestBlocked.MatchString(strings.TrimSpace(msg)):
				s.requestCode = policyCode
			}
		}
		if busyCode && key != "error_description" && busyModelMessage.MatchString(strings.TrimSpace(msg)) {
			s.modelBusy = true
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
			readMessage(key, msg)
		} else {
			var translations map[string]string
			if json.Unmarshal(raw, &translations) == nil {
				var text strings.Builder
				for _, t := range translations {
					text.WriteByte(' ')
					text.WriteString(strings.ToLower(t))
					readMessage(key, t)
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
		s.hasModelLimit = s.hasModelLimit || code == modelRateLimitCode
		// A model limit may override a generic wrapper or a self-healing
		// model lookup failure. It must never replace an account refusal.
		weaker := func(v string) bool { return v == "400" || v == "429" || v == modelBlockCode }
		if numericBusinessCode.MatchString(code) && (s.code == "" || code == "12153" || code == "11140" ||
			code == modelRateLimitCode && weaker(s.code) ||
			s.code == modelRateLimitCode && !weaker(code)) {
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
	if classificationStatus == http.StatusBadRequest || classificationStatus == http.StatusForbidden {
		var code string
		switch {
		case signals.channelCode != "" && kind == ErrAccountFault:
			e.rejection, code = "channel_check_rejected", signals.channelCode
		case signals.contentCode != "" && kind == ErrContentBlocked && (status < 400 || signals.contentCode == "content_blocked"):
			// 已开流时不能回显审核信封。普通 HTTP 的旧版审核提示由 handler 保留。
			e.rejection, code = "content_blocked", signals.contentCode
		case signals.requestCode != "" && kind == ErrClient:
			e.rejection, code = "request_rejected", signals.requestCode
		}
		if e.RequestRejected() {
			if code == "11128" || code == "11-128" {
				e.Code = code
			}
			e.retryDisabled = true
			e.Msg = e.rejectionMessage()
			return e
		}
	}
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
	// Even when an ambiguous envelope cannot be narrowed to one model,
	// a structured rate-limit refusal still forbids replay.
	e.retryDisabled = signals.hasModelLimit || RetryDisabled([]byte(body))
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
