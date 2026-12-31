package server

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestRefusalStopsSingleAndPooledDispatch(t *testing.T) {
	for _, api := range []struct{ path, body string }{
		{policyChat, reserveChatBody}, {policySearch, reserveSearchBody},
		{policyImage, policyImageBody}, {policyVideo, policyVideoBody},
	} {
		for _, single := range []bool{false, true} {
			for _, floor := range []int64{0, 10} {
				for _, tc := range []struct {
					name      string
					status    int
					body      string
					truncated bool
				}{
					{"unauthorized", 401, "", false},
					{"access-policy", 403, `{"code":11140,"msg":"account access restricted by security policy"}`, false},
					{"waf", 403, "", false},
					{"waf-html", 403, "<html><title>403 Forbidden</title>private-marker</html>", false},
					{"rate-limit", 429, "", false},
					{"queue", 429, `{"code":6020,"msg":"queue.waiting"}`, false},
					{"business-rate", 200, `{"code":429,"msg":"rate limit"}`, false},
					{"session", 200, `{"code":12153,"msg":"session expired"}`, false},
					{"no-retry", 503, `{"code":503,"retry_policy":{"retry":false},"password":"private-marker"}`, false},
					{"explicit-wait", 503, "", false},
					{"redirect", 307, "", false},
					{"broken-401", 401, "", true},
					{"broken-403", 403, "", true},
					{"broken-429", 429, "", true},
				} {
					t.Run(fmt.Sprintf("%s/single-%t/reserve-%d/%s", api.path, single, floor, tc.name), func(t *testing.T) {
						calls := 0
						var uid string
						client := policyClient(func(r *http.Request) *http.Response {
							calls++
							if calls > 1 {
								t.Fatal("denied request replayed or a second account was probed")
							}
							uid = r.Header.Get("X-User-Id")
							if isCheck := strings.Contains(r.URL.Path, "resource-summary"); isCheck != (floor != 0) {
								t.Fatalf("unexpected endpoint %s", r.URL.Path)
							}
							res := policyReply(tc.status, tc.body, "")
							if tc.truncated {
								res.Body = io.NopCloser(errReader{io.ErrUnexpectedEOF})
							}
							if tc.status == 307 {
								res.Header.Set("Location", "https://redirect.invalid/ignored")
							}
							if tc.status == 429 || tc.name == "business-rate" || tc.name == "explicit-wait" {
								res.Header.Set("Retry-After", "91")
							}
							return res
						})
						a, b := reserveAuth("one", floor), reserveAuth("two", floor)
						h := newSearchHandler(client, a, b)
						h.cfg.Pool.SetSingleAccount(single)
						res := postWithReserve(h, api.path, api.body)
						if calls != 1 || uid == "" || res.Code < 400 || strings.Contains(res.Body.String(), "private-marker") {
							t.Fatalf("status=%d calls=%d uid=%q body=%s", res.Code, calls, uid, res.Body)
						}
						if (tc.status == 429 || tc.name == "business-rate") && (res.Code != 429 || res.Header().Get("Retry-After") == "") {
							t.Fatalf("lost retry information: status=%d retry=%q", res.Code, res.Header().Get("Retry-After"))
						}
						if tc.name == "explicit-wait" && (res.Code != 503 || res.Header().Get("Retry-After") != "91") {
							t.Fatalf("explicit wait ignored: status=%d retry=%q", res.Code, res.Header().Get("Retry-After"))
						}
						for _, st := range h.cfg.Pool.List() {
							if st.SuccessCount != 0 || st.InFlight != 0 || (st.UID != uid && (st.Disabled || st.Cooling || st.AuthFailures != 0 || st.ErrTotal != 0)) {
								t.Fatalf("unrelated account changed, success counted, or lease leaked: %+v", st)
							}
						}
					})
				}
			}
		}
	}
}

func TestRefusalAfterFirstFrameDoesNotRestart(t *testing.T) {
	for _, stream := range []bool{false, true} {
		for _, code := range []int{429, 6020, 12153} {
			t.Run(fmt.Sprintf("stream-%t/%d", stream, code), func(t *testing.T) {
				calls := 0
				client := policyClient(func(*http.Request) *http.Response {
					calls++
					return sseResponse(200, "data: "+`{"choices":[{"index":0,"delta":{"content":"started"}}]}`+"\n\n"+
						fmt.Sprintf("data: "+`{"error":{"code":%d,"message":"request rejected"}}`+"\n\ndata: [DONE]\n\n", code))
				})
				h := newSearchHandler(client, reserveAuth("one", 0), reserveAuth("two", 0))
				res := postWithReserve(h, policyChat, fmt.Sprintf(`{"model":"glm-5.2","messages":[],"stream":%t}`, stream))
				if calls != 1 || (stream && (res.Code != 200 || strings.Count(res.Body.String(), "[DONE]") != 1 || !strings.Contains(res.Body.String(), `"error"`))) || (!stream && res.Code < 400) {
					t.Fatalf("calls=%d status=%d body=%s", calls, res.Code, res.Body)
				}
				for _, st := range h.cfg.Pool.List() {
					if st.InFlight != 0 || st.SuccessCount != 0 {
						t.Fatal("stream failure counted as success or leaked lease")
					}
				}
			})
		}
	}
}
