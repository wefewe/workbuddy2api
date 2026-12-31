package upstream

import (
	"net/http"
	"testing"

	"workbuddy2api/internal/auth"
)

func TestCredentialJSONDoesNotFollowRedirects(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		for _, status := range []int{301, 302, 303, 307, 308} {
			for _, location := range []string{"/other", "https://redirect.invalid/auth"} {
				for _, endpoint := range []string{"growth", "billing"} {
					calls := 0
					c := testClient(func(r *http.Request) (*http.Response, error) {
						calls++
						if calls > 1 {
							return jsonResp(200, `{"code":0,"data":{}}`), nil
						}
						if r.Header.Get("Authorization") == "" && r.Header.Get("X-User-Id") == "" {
							t.Fatal("test request must carry account headers")
						}
						resp := jsonResp(status, "")
						resp.Header.Set("Location", location)
						return resp, nil
					})
					a := &auth.Auth{UID: "fixture", AccessToken: "test-only"}
					var err error
					if endpoint == "growth" {
						_, err = c.growthJSON(a, method, "/fixture", map[string]any{"k": "v"})
					} else {
						_, err = c.billingJSON(a, method, "/fixture", map[string]any{"k": "v"})
					}
					if err == nil || calls != 1 || c.HTTP.CheckRedirect != nil {
						t.Fatalf("%s %s %d redirect: calls=%d err=%v", endpoint, method, status, calls, err)
					}
				}
			}
		}
	}
}
