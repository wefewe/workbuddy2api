package upstream

import (
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
)

// AccessExpired is evidence from a protected resource, never permission to
// replay a request. A refusal of the refresh endpoint itself must stay terminal.
func (e *Error) AccessExpired() bool {
	return e != nil && e.Kind == ErrTokenExpired && e.accessExpired
}

var (
	ambiguousExpiry    = regexp.MustCompile(`(?i)\b(?:expired (?:or|and) invalid|invalid (?:or|and) expired)\b|过期或无效|无效或过期`)
	otherCredential    = regexp.MustCompile(`(?i)\b(?:refresh|device|id|verification|session)[ _-]?token\b|\b(?:rt|session)\b|刷新令牌|刷新凭证|刷新憑證|更新權杖|设备令牌|会话过期|工作階段過期`)
	accessTokenExpired = regexp.MustCompile(`(?i)(?:\b(?:access|bearer)[ _-]?|^(?:the )?)token (?:has been |was |has |is )?expired\b|\bexpired (?:access|bearer) token\b|(?:访问|存取|^)(?:令牌|權杖)(?:已|已经|已經)?(?:过期|過期)`)
)

// Embedded errors can include a stricter policy than the outer envelope.
func (s *errorSignals) readAccessPolicy(raw json.RawMessage) {
	var policy struct {
		Retry *bool           `json:"retry"`
		Wait  json.RawMessage `json:"retry_after"`
	}
	if json.Unmarshal(raw, &policy) != nil || (policy.Retry != nil && !*policy.Retry) {
		s.accessConflict = true
		return
	}
	s.accessWait = max(s.accessWait, retrySeconds(policy.Wait))
}

func conflictingExpiry(text string) bool {
	return otherCredential.MatchString(text) || ambiguousExpiry.MatchString(text) || tokenRevoked.MatchString(text) ||
		strings.Contains(strings.ToLower(text), "not expired") || strings.Contains(text, "未过期") || strings.Contains(text, "未過期")
}

// A repeated field can conceal revocation, a 429 or an explicit no-retry
// directive. Inspect only error envelopes, never embedded user content.
func unambiguousExpiryNode(raw []byte, depth int) bool {
	if len(raw) == 0 || raw[0] != '{' {
		return true
	}
	if depth > 3 {
		return false
	}
	node, ok := uniqueResponseObject(raw)
	if !ok {
		return false
	}
	for _, key := range []string{"error", "data", "exterror", "retry_policy"} {
		if !unambiguousExpiryNode(node[key], depth+1) {
			return false
		}
	}
	return true
}

func (s errorSignals) accessExpiry(status int, headers http.Header, body string) bool {
	if status != http.StatusBadRequest && status != http.StatusUnauthorized && (status < 200 || status >= 300) {
		return false
	}
	if s.accessConflict || conflictingExpiry(s.text) {
		return false
	}
	if age := headers.Get("Age"); age != "" && age != "0" {
		return false
	}
	trimmed := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(body), "\ufeff"))
	if !unambiguousExpiryNode([]byte(trimmed), 0) {
		return false
	}
	expired := s.named == ErrTokenExpired || accessTokenExpired.MatchString(strings.TrimSpace(s.text))
	if status == http.StatusUnauthorized {
		for name, values := range headers {
			if !strings.EqualFold(name, "WWW-Authenticate") {
				continue
			}
			for _, value := range values {
				if conflictingExpiry(value) {
					return false
				}
				expired = expired || bearerFailure(value) == ErrTokenExpired
			}
		}
	}
	return expired
}
