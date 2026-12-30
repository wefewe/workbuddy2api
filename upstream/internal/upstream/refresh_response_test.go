package upstream

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
)

func TestRefreshUnchangedTokenPreservesExpiry(t *testing.T) {
	c := testClient(func(*http.Request) (*http.Response, error) {
		return jsonResp(200, `{"data":{"access_token":"same","refresh_token":"new-rt"}}`), nil
	})
	expiry := time.Now().Add(time.Hour).Unix()
	a := &auth.Auth{UID: "fixture", AccessToken: "same", RefreshToken: "old-rt", ExpiresAt: expiry}
	if err := c.RefreshToken(a); err != nil || a.ExpiresAt != expiry || a.RefreshToken != "new-rt" {
		t.Fatalf("unchanged access token lost its expiry or rotation: %v", err)
	}
}

func TestRefreshNeverCrossesRealm(t *testing.T) {
	for _, raw := range []string{
		`{"uid":"fixture","realm":"global","accessToken":"at","refreshToken":"rt"}`,
		`{"uid":"fixture","domain":"www.workbuddy.ai","accessToken":"at","refreshToken":"rt"}`,
		`{"account":{"uid":"fixture"},"realm":"global","auth":{"accessToken":"at","refreshToken":"rt"}}`,
		`{"account":{"uid":"fixture"},"domain":"www.workbuddy.ai","auth":{"accessToken":"at","refreshToken":"rt"}}`,
	} {
		a, err := auth.Parse([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		calls := 0
		c := testClient(func(req *http.Request) (*http.Response, error) {
			calls++
			if req.URL.Host != "global.example" || req.Header.Get("Origin") != "https://www.workbuddy.ai" {
				t.Fatal("international credential dispatched with wrong region")
			}
			return jsonResp(200, `{"access_token":"new","expires_in":3600}`), nil
		})
		c.ChatBaseCN, c.ChatBaseGlobal = "https://cn.example", "https://global.example"
		c.GlobalEnabled = false
		var ue *Error
		if !errors.As(c.RefreshToken(a), &ue) || ue.Kind != ErrAuthRealm || calls != 0 {
			t.Fatal("disabled client sent international credentials or hid the reason")
		}
		c.GlobalEnabled = true
		func() {
			auth.SetGlobalEnabled(false)
			defer auth.SetGlobalEnabled(true)
			if !errors.As(c.RefreshToken(a), &ue) || ue.Kind != ErrAuthRealm || calls != 0 {
				t.Fatal("disabled process sent international credentials")
			}
		}()
		if err := c.RefreshToken(a); err != nil || calls != 1 {
			t.Fatalf("enabled international account failed: %v", err)
		}
	}
}

func TestRefreshBothEnvelopesAndExpiryUnits(t *testing.T) {
	const now = 1800000000
	for _, tc := range []struct {
		body   string
		expiry int64
		rt     string
	}{
		{`{"access_token":"new","refresh_token":"rotated","expires_in":"3600"}`, now + 3600, "rotated"},
		{`{"code":200,"data":{"access_token":"new","expiresAt":1800003600000}}`, now + 3600, ""},
		{`{"code":0,"data":{"accessToken":"new","expires_at":"1800003600","expiresIn":3601}}`, now + 3600, ""},
		{`{"accessToken":"new","access_token":"new","expiresAt":"1800003600","expires_at":1800003600999}`, now + 3600, ""},
		{`{"data":{"access_token":"new"}}`, 0, ""},
	} {
		tok, err := parseRefreshResponse([]byte(tc.body), now)
		if err != nil || tok.AccessToken != "new" || tok.RefreshToken != tc.rt || tok.ExpiresAt != tc.expiry {
			t.Fatalf("incompatible rotation %s: %v", tc.body, err)
		}
	}
}

func TestRefreshRejectsConflictsWithoutPartialRotation(t *testing.T) {
	for i, response := range []string{
		`{"accessToken":"new","access_token":"private-other"}`,
		`{"accessToken":"new","accessToken":"private-other"}`,
		`{"accessToken":"new","refreshToken":"one","refresh_token":"private-other"}`,
		`{"accessToken":"new","refresh_token":null}`,
		`{"access_token":"new","expiresAt":1,"expires_in":3600}`,
		`{"access_token":"new","expires_at":12345678901234567}`,
		`{"accessToken":"new","expiresIn":100,"expires_in":"600"}`,
		`{"accessToken":"new","expiresIn":true}`,
		`{"accessToken":"new","domain":"https://private.example"}`,
		`{"accessToken":"new","domain":"invalid\r\nprivate-header"}`,
		`{"accessToken":"new","success":false}`,
		`{"error":"private-marker","accessToken":"new"}`,
		`{"data":{"accessToken":"new","error":"private-marker"}}`,
		`{"data":{"accessToken":"new"},"refreshToken":"private-other"}`,
		`{"data":{"accessToken":"new"},"data":{"accessToken":"private-other"}}`,
		`{"access_token":"` + strings.Repeat("x", 16385) + `"}`,
		`{"accessToken":"new","refresh_token":"` + strings.Repeat("x", 16385) + `"}`,
		`{"accessToken":"new","expires_in":"` + strings.Repeat("9", 5000) + `"}`,
		`{"accessToken":"new"}` + strings.Repeat(" ", 1<<20),
	} {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			calls := 0
			c := testClient(func(*http.Request) (*http.Response, error) {
				calls++
				return jsonResp(200, response), nil
			})
			a := &auth.Auth{UID: "fixture", AccessToken: "old", RefreshToken: "rt", ExpiresAt: 42, Domain: "old.example"}
			err := c.RefreshToken(a)
			if err == nil || strings.Contains(err.Error(), "private") || calls != 1 || a.AccessToken != "old" || a.RefreshToken != "rt" || a.ExpiresAt != 42 || a.Domain != "old.example" {
				t.Fatal("malformed refresh was accepted, replayed, leaked, or changed credentials")
			}
		})
	}
}

func TestRefreshTransportRejectsCachedAndRedirectedCredentials(t *testing.T) {
	for _, status := range []int{200, 302, 307, 308} {
		calls := 0
		c := testClient(func(r *http.Request) (*http.Response, error) {
			calls++
			if !strings.Contains(r.Header.Get("Cache-Control"), "no-store") {
				t.Error("missing cache protection")
			}
			resp := jsonResp(status, `{"access_token":"private-other"}`)
			if status == 200 {
				resp.Header.Set("Age", "3")
			} else {
				resp.Header.Set("Location", "https://invalid.example/redirect")
			}
			return resp, nil
		})
		a := &auth.Auth{UID: "fixture", AccessToken: "old", RefreshToken: "rt"}
		if err := c.RefreshToken(a); err == nil || strings.Contains(err.Error(), "private") || a.AccessToken != "old" || calls != 1 {
			t.Fatalf("cached/redirected response %d, calls=%d", status, calls)
		}
	}
}

func TestRefreshGatewayAndRevocationEvidence(t *testing.T) {
	const html = "\ufeff<!DOCTYPE html><HTML><title>401 Authorization Required</title>openresty private-header access token revoked"
	for _, tc := range []struct {
		status int
		body   string
		kind   ErrKind
	}{
		{401, html, ErrAuthGateway},
		{401, "<html>APISIX private-marker</html>", ErrAuthGateway},
		{401, `{"externalRevocation":true}`, ErrTokenRevoked},
		{401, `{"data":{"externalRevocation":true}}`, ErrTokenRevoked},
		{200, `{"success":false,"data":{"externalRevocation":true}}`, ErrTokenRevoked},
		{400, `{"error":{"code":"invalid_grant","data":{"externalRevocation":true}}}`, ErrTokenRevoked},
		{400, `{"error":"invalid_grant","externalRevocation":"true"}`, ErrSessionDead},
		{400, `{"error":"invalid_grant","externalRevocation":false}`, ErrSessionDead},
		{400, `{"error":"invalid_grant","data":{"code":"invalid_token"}}`, ErrSessionDead},
		{403, `{"code":"account_restricted","error":"invalid_grant","externalRevocation":true}`, ErrAccountRestricted},
		{401, `{"externalRevocation":1,"message":"externalRevocation: true"}`, ErrAuthGateway},
		{401, `{"message":"<html>apisix</html>","metadata":{"externalRevocation":true}}`, ErrAuthGateway},
		{200, `{"code":0,"externalRevocation":true,"data":{"access_token":"new"}}`, ErrNone},
		{200, `{"code":200,"data":{"access_token":"new","externalRevocation":true}}`, ErrNone},
		{429, `{"externalRevocation":true,"code":12153}`, ErrSoftRate},
		{502, `{"externalRevocation":true,"code":12153}`, ErrServer},
	} {
		c := testClient(func(*http.Request) (*http.Response, error) { return jsonResp(tc.status, tc.body), nil })
		a := &auth.Auth{UID: "fixture", AccessToken: "old", RefreshToken: "rt"}
		err := c.RefreshToken(a)
		if tc.kind == ErrNone {
			if err != nil || a.AccessToken != "new" || a.RefreshToken != "rt" {
				t.Fatal("successful rotation confused with rejection")
			}
			continue
		}
		var ue *Error
		if !errors.As(err, &ue) || ue.Kind != tc.kind || strings.Contains(err.Error(), "private") || a.AccessToken != "old" {
			t.Errorf("HTTP %d: got %v, expected %s", tc.status, err, tc.kind)
		}
	}
	if IsAuthFailure(ErrAuthGateway) || AuthFailureReason(ErrAuthGateway) != "" || !StopAuthDispatch(ErrAuthGateway) {
		t.Fatal("gateway outage must stop this request without recording a credential failure")
	}
	h := http.Header{"WWW-Authenticate": {`Bearer error="invalid_token", error_description="expired"`}}
	for _, body := range []string{
		`{"success":true,"error":{},"externalRevocation":true}`,
		`{"code":false,"externalRevocation":true}`,
		`{"code":0,"error":[],"externalRevocation":true}`,
	} {
		if got := HTTPError(200, nil, body); got != nil {
			t.Fatal("non-error metadata was misclassified as an authorization refusal")
		}
	}
	if got := HTTPError(401, h, html); got == nil || got.Kind != ErrTokenExpired {
		t.Fatal("gateway HTML hid a real Bearer challenge")
	}
}
