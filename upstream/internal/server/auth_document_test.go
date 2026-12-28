package server

import (
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

func TestForbiddenLoginPageStopsDispatchWithoutInvalidatingCredentials(t *testing.T) {
	for _, api := range []struct{ path, body string }{
		{policyChat, reserveChatBody},
		{policySearch, reserveSearchBody},
		{policyImage, policyImageBody},
		{policyVideo, policyVideoBody},
	} {
		t.Run(api.path, func(t *testing.T) {
			var calls atomic.Int32
			client := policyClient(func(*http.Request) *http.Response {
				calls.Add(1)
				// A login page can display an expired session message about the
				// browser, without rejecting the API caller's credential.
				const page = `<!doctype html><html><title>Sign in</title><form>session expired private-marker</form></html>`
				resp := policyReply(http.StatusForbidden, page, "")
				resp.Header.Set("Content-Type", "text/html; charset=utf-8")
				return resp
			})
			a, b := reserveAuth("primary", 0), reserveAuth("other", 0)
			h := newSearchHandler(client, a, b)
			h.cfg.Pool.SetCredits(a.UID, 5000)
			res := postWithReserve(h, api.path, api.body)
			body := res.Body.String()
			if calls.Load() != 1 || res.Code != http.StatusServiceUnavailable ||
				!strings.Contains(body, `"code":"auth_gateway_unavailable"`) || strings.Contains(body, "private-marker") {
				t.Fatalf("calls=%d status=%d body=%s", calls.Load(), res.Code, body)
			}
			for _, uid := range []string{a.UID, b.UID} {
				st, _ := h.cfg.Pool.Status(uid)
				if st.Disabled || st.AuthFailures != 0 || st.InFlight != 0 {
					t.Fatalf("login page changed account state: %+v", st)
				}
			}
		})
	}
}
