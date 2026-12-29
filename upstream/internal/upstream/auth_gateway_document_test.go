package upstream

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestAuthGatewayDocuments(t *testing.T) {
	for _, status := range []int{401, 403} {
		for _, body := range []string{
			"<html>Bad Gateway</html>",
			"\ufeff \r\n<HTML lang=\"en\"><body>401 Unauthorized</body></HTML>",
			"<!DOCTYPE html><title>Sign in</title><form method=\"post\"></form>",
			" <!-- route -->\n<!-- edge --> <html>\nRefresh token revoked; 账号访问受限</html>",
			"<html>offline user session not found</html>",
			"<html><script>const e = {\"code\":12153}</script>access token expired</html>",
		} {
			err := HTTPError(status, http.Header{"Retry-After": {"123"}}, body)
			if err == nil || err.Kind != ErrAuthGateway || err.Msg != authSummary(ErrAuthGateway) ||
				IsAuthFailure(err.Kind) || !StopAuthDispatch(err.Kind) || err.RetryAfter != 123*time.Second {
				t.Errorf("status=%d body=%q got %v, want gateway stop without credential failure", status, body, err)
			}
		}
		for _, tc := range []struct {
			header string
			want   ErrKind
		}{
			{"Bearer error=\"invalid_token\", error_description=\"revoked\"", ErrTokenRevoked},
			{"Bearer error=\"invalid_token\", error_description=\"expired\"", ErrTokenExpired},
			{"Bearer error=\"invalid_token\"", ErrAuthRejected},
			{"Basic error=\"invalid_token\", error_description=\"revoked\"", ErrAuthGateway},
		} {
			err := HTTPError(status, http.Header{"WWW-Authenticate": {tc.header}},
				"<html>offline user session not found private-marker</html>")
			if err == nil || err.Kind != tc.want || strings.Contains(err.Msg, "private-marker") {
				t.Errorf("status=%d header=%q got %v, want %s", status, tc.header, err, tc.want)
			}
		}
	}
}

func TestAuthDocumentBoundaries(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
		want   ErrKind
	}{
		{401, "{\"message\":\"<html>Bad Gateway</html>\"}", ErrAuthRejected},
		{401, "\"<html>Bad Gateway</html>\"", ErrAuthRejected},
		{401, "prefix <html>Bad Gateway</html>", ErrAuthRejected},
		{401, "<html-widget>APISIX</html-widget>", ErrAuthRejected},
		{401, "access token revoked", ErrTokenRevoked},
		{401, "{\"code\":12153,\"msg\":\"<html>Sign in</html>\"}", ErrSessionDead},
		{403, "{\"code\":11140,\"msg\":\"检测到异常行为\"}", ErrAccountRestricted},
		{403, "<html><title>403 Forbidden</title>access token revoked</html>", ErrWafBlock},
		{403, "<html>WAF block: account banned</html>", ErrWafBlock},
		{429, "<html>Bad Gateway</html>", ErrSoftRate},
		{503, "<html>Bad Gateway</html>", ErrServer},
	} {
		err := HTTPError(tc.status, http.Header{"Content-Type": {"text/html"}}, tc.body)
		if err == nil || err.Kind != tc.want {
			t.Errorf("status=%d body=%q got %v, want %s", tc.status, tc.body, err, tc.want)
		}
	}
	if err := HTTPError(200, nil, "<html>Bad Gateway</html>"); err != nil {
		t.Errorf("must not reinterpret a successful body as an authentication error: %v", err)
	}
}

func TestAuthDocumentWaitUsesOnlyHTTPHeaders(t *testing.T) {
	when := time.Now().Add(10 * time.Minute).In(softRateResetLoc).Format(softRateTimeLayout)
	for _, tc := range []struct {
		status int
		title  string
	}{
		{401, "Unauthorized"},
		{403, "Sign in"},
		{403, "403 Forbidden"},
	} {
		body := "<html><title>" + tc.title + "</title>private-marker reset at " + when + "</html>"
		if _, ok := ParseRateReset(body); !ok {
			t.Fatal("bad test fixture")
		}
		got := HTTPError(tc.status, nil, body)
		if got == nil || got.RetryAfter != 0 || strings.Contains(got.Msg, "private-marker") {
			t.Errorf("untrusted HTML influenced error summary or retry time: %+v", got)
		}
		got = HTTPError(tc.status, http.Header{"Retry-After": {"178"}}, body)
		if got == nil || got.RetryAfter != 178*time.Second {
			t.Errorf("lost server wait: %+v", got)
		}
	}
}
