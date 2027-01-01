package upstream

import (
	"net/http"
	"testing"
	"time"
)

func TestAccessExpiryRequiresExplicitEvidence(t *testing.T) {
	for _, tc := range []struct {
		name            string
		status          int
		body, challenge string
		want            bool
	}{
		{"bearer", 401, "", `Bearer error="invalid_token", error_description="the access token has expired"`, true},
		{"access", 401, `{"error":"invalid_token","error_description":"access token expired"}`, "", true},
		{"code", 200, `{"error":{"code":"token_expired"}}`, "", true},
		{"expired_token", 400, `{"code":"expired_token"}`, "", true},
		{"cn", 401, `{"message":"访问令牌已过期"}`, "", true},
		{"generic 401", 401, `{"error":"invalid_token"}`, "", false},
		{"refresh", 401, `{"code":"token_expired","message":"refresh token expired"}`, "", false},
		{"refresh bearer", 401, "", `Bearer error="invalid_token", error_description="refresh token expired"`, false},
		{"no retry", 401, `{"code":"token_expired","retry_policy":{"retry":false}}`, "", false},
		{"revoked", 401, `{"code":"token_revoked","message":"access token expired"}`, "", false},
		{"session", 401, `{"code":12153,"message":"access token expired"}`, "", false},
		{"unknown code", 401, `{"code":123456,"message":"access token expired"}`, "", false},
		{"restricted", 401, `{"code":"account_restricted","message":"access token expired"}`, "", false},
		{"forbidden", 403, `{"code":"token_expired"}`, "", false},
		{"rate limited", 429, `{"code":"token_expired"}`, "", false},
		{"gateway error", 502, `{"code":"token_expired"}`, "", false},
		{"success", 200, `{"code":0,"data":{"message":"access token expired"}}`, "", false},
		{"negation", 401, `{"message":"access token is not expired"}`, "", false},
		{"device token", 401, `{"message":"device token expired"}`, "", false},
		{"ambiguous", 401, `{"message":"access token expired or invalid"}`, "", false},
		{"duplicate code", 401, `{"code":12153,"code":"token_expired"}`, "", false},
		{"duplicate nested code", 401, `{"error":{"code":"token_revoked","code":"token_expired"}}`, "", false},
		{"duplicate retry", 401, `{"code":"token_expired","retry_policy":{"retry":false,"retry":true}}`, "", false},
		{"mixed challenges", 401, "", `Bearer error="invalid_token", error_description="access token expired", Bearer error="invalid_token", error_description="refresh token expired"`, false},
		{"other token", 401, `{"message":"verification token expired"}`, "", false},
		{"conflicting refresh code", 401, `{"code":"refresh_token_expired","message":"token expired"}`, "", false},
		{"conflicting status", 401, `{"code":401,"error":{"code":429,"message":"access token expired"}}`, "", false},
		{"nested no retry", 401, `{"error":{"code":"token_expired","retry_policy":{"retry":false}}}`, "", false},
		{"mixed revocation", 401, `{"code":"token_expired","message":"access token expired or revoked"}`, "", false},
		{"contradiction", 401, `{"code":"token_expired","message":"access token not expired"}`, "", false},
		{"refresh CN", 401, `{"code":"token_expired","message":"刷新令牌已过期"}`, "", false},
		{"refresh acronym", 401, `{"code":"token_expired","message":"RT expired"}`, "", false},
		{"session challenge", 401, "", `Bearer error="invalid_token", error_description="session expired"`, false},
		{"gateway with bearer", 401, "<html>401 Authorization Required</html>", `Bearer error="invalid_token", error_description="token expired"`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hdr := http.Header{}
			if tc.challenge != "" {
				hdr.Set("WWW-Authenticate", tc.challenge)
			}
			e := HTTPError(tc.status, hdr, tc.body)
			if got := e.AccessExpired(); got != tc.want {
				t.Fatalf("AccessExpired=%t want=%t err=%v", got, tc.want, e)
			}
		})
	}
}

func TestEarlyAccessExpiryNestedWait(t *testing.T) {
	e := HTTPError(401, nil, `{"error":{"code":"token_expired","retry_policy":{"retry_after":120}}}`)
	if !e.AccessExpired() || e.RetryAfter != 2*time.Minute {
		t.Fatalf("missing nested wait: %+v", e)
	}
}
