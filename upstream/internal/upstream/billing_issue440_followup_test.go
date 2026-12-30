package upstream

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
)

func TestIssue440BillingEvidence(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
		age    string
		want   ErrKind
	}{
		{"redirect", 302, `{"code":12153}`, "", ErrAuthGateway},
		{"missing", 404, `{"code":401}`, "", ErrAuthGateway},
		{"method", 405, `{"code":12153}`, "", ErrAuthGateway},
		{"timeout", 408, `{"code":12153}`, "", ErrAuthGateway},
		{"cached failure", 401, `{"code":12153,"retry_after":945}`, "99", ErrAuthGateway},
		{"cached failure 200", 200, `{"code":12153,"retry_after":945}`, "99", ErrServer},
		{"malformed age", 401, `{"code":12153}`, "invalid", ErrAuthGateway},
		{"throttle", 401, `{"code":429,"retry_after":29,"msg":"private-fixture"}`, "", ErrSoftRate},
		{"queue", 401, `{"code":6020,"retry_after":29}`, "", ErrUpstreamQueue},
		{"wrapped rate", 401, `{"code":401,"data":{"error_code":429},"retry_after":29}`, "", ErrSoftRate},
		{"wrapped queue", 401, `{"code":401,"error":{"data":{"errCode":"6020"}},"retry_after":29}`, "", ErrUpstreamQueue},
		{"rate before queue", 401, `{"code":6020,"extError":{"code":"429"},"retry_after":29}`, "", ErrSoftRate},
		{"ignore echoed refusal", 401, `{"code":429,"error":"rate_limit_exceeded","metadata":{"code":"invalid_token"},"retry_after":29}`, "", ErrSoftRate},
		{"ignore echoed rate", 401, `{"code":401,"metadata":{"code":429}}`, "", ErrAuthRejected},
		{"nested rejection", 401, `{"code":6020,"error":{"code":401}}`, "", ErrAuthRejected},
		{"explicit rejection", 401, `{"code":429,"error":"401"}`, "", ErrAuthRejected},
		{"ambiguous response", 401, `{"code":429,"Code":401,"code":12153}`, "", ErrAuthGateway},
		{"ambiguous success", 200, `{"code":429,"Code":401,"code":12153}`, "", ErrAuthGateway},
		{"fresh failure", 401, `{"code":12153,"detail":"private-fixture"}`, "0", ErrSessionDead},
		{"confirmed rejection", 401, `{"error":"invalid_token"}`, "", ErrAuthRejected},
		{"invalid token", 401, `{"error":"invalid_token","code":429}`, "", ErrAuthRejected},
		{"session over queue", 401, `{"error":{"code":12153},"code":6020}`, "", ErrSessionDead},
		{"restriction over rate", 401, `{"error":"account_restricted","code":429}`, "", ErrAccountRestricted},
		{"restricted", 403, `{"code":11140,"msg":"账号存在异常行为"}`, "", ErrAccountRestricted},
		{"revoked", 401, `{"code":429,"error":"token_revoked"}`, "", ErrTokenRevoked},
		{"expired", 401, `{"code":6020,"error":"token_expired"}`, "", ErrTokenExpired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			c := testClient(func(*http.Request) (*http.Response, error) {
				calls++
				resp := jsonResp(tc.status, tc.body)
				if tc.age != "" {
					resp.Header.Set("Age", tc.age)
				}
				if tc.want == ErrAuthGateway || tc.want == ErrServer {
					resp.Header.Set("Retry-After", "83")
				}
				return resp, nil
			})
			a := &auth.Auth{UID: "owner", AccessToken: "fixture"}
			_, err := c.UserResource(a)
			var ue *Error
			if calls != 1 || !errors.As(err, &ue) || ue.Kind != tc.want || !ue.StopsReplay() || strings.Contains(ue.Msg, "fixture") {
				t.Fatalf("calls=%d got %v want %v", calls, err, tc.want)
			}
			if (tc.want == ErrAuthGateway || tc.want == ErrServer) && ue.RetryAfter != 83*time.Second {
				t.Errorf("lost explicit header wait: %v", ue.RetryAfter)
			}
			if (tc.want == ErrSoftRate && ue.Code != "429") || (tc.want == ErrUpstreamQueue && ue.Code != "6020") {
				t.Errorf("lost business code: %q", ue.Code)
			}
			if tc.want.Throttled() && ue.RetryAfter != 29*time.Second {
				t.Errorf("got wait %v", ue.RetryAfter)
			}
		})
	}
}

func TestIssue440BillingChallengeBeforeLimit(t *testing.T) {
	c := testClient(func(*http.Request) (*http.Response, error) {
		resp := jsonResp(401, `{"code":429}`)
		resp.Header["WWW-Authenticate"] = []string{`Bearer error="invalid_token"`}
		return resp, nil
	})
	_, err := c.UserResource(&auth.Auth{UID: "owner", AccessToken: "fixture"})
	var ue *Error
	if !errors.As(err, &ue) || ue.Kind != ErrAuthRejected {
		t.Fatalf("challenge lost: %v", err)
	}
}

func TestIssue440CachedBalanceIsNotEvidenceOfRecovery(t *testing.T) {
	c := testClient(func(*http.Request) (*http.Response, error) {
		resp := jsonResp(200, `{"code":0,"data":{"limitNum":300,"credit":50,"userId":"owner","enterpriseId":"team"}}`)
		resp.Header.Set("Age", "99")
		return resp, nil
	})
	a := &auth.Auth{UID: "owner", AccessToken: "fixture", EnterpriseID: "team"}
	if remain, err := c.UserResource(a); err == nil || remain != 0 {
		t.Fatalf("cached balance accepted as current: remain=%d err=%v", remain, err)
	}
}
