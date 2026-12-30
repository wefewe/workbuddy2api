package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"testing"
)

func TestIssue617SSEWait(t *testing.T) {
	for _, tc := range []struct {
		name, payload, prefix, header, reason string
		stream                                bool
		seconds                               int
	}{
		{"aggregate-header", `{"error":{"code":429,"message":"too many requests","retry_after":30}}`, "", "10800", "cooling", false, 10800},
		{"first-header", `{"error":{"code":429,"message":"too many requests"}}`, "", "10800", "cooling", true, 10800},
		{"committed-header", `{"error":{"code":6004,"message":"rate limited","accessToken":"private-marker"}}`, ": first\n\n", "10800", "model_cooling", true, 10800},
		{"committed-policy", `{"error":{"code":429,"message":"rate limited","retry_policy":{"retry_after":"123"}}}`, ": first\n\n", "86401", "cooling", true, 123},
		{"committed-14003", `{"error":{"code":14003,"requestId":"private-marker","retry_policy":{"retry_after":7200}}}`, ": first\n\n", "78", "cooling", true, 78},
		{"committed-6004-policy", `{"error":{"code":6004,"message":"rate limited","requestId":"private-marker","retry_policy":{"retry_after":7200}}}`, ": first\n\n", "70", "model_cooling", true, 70},
		{"committed-429-policy", `{"error":{"code":429,"message":"too many requests","requestId":"private-marker","retry_policy":{"retry_after":7200}}}`, ": first\n\n", "71", "cooling", true, 71},
		{"nested-policy", `{"error":{"code":14003,"message":"too many requests","retry_policy":{"retry_after":125}}}`, "", "", "cooling", false, 125},
		{"named-policy", `{"code":14003,"message":"too many requests","retry_policy":{"retry_after":124}}`, "event: error\n", "", "cooling", false, 124},
		{"first-6004", `{"error":{"code":"6004","retry_after":55}}`, "", "72", "model_cooling", true, 72},
		{"first-14003", `{"code":14003,"retry_policy":{"retry_after":55}}`, "", "", "cooling", true, 55},
		{"plain-14003", `{"error":{"code":"14003","retry_policy":{"retry_after":55}}}`, "", "", "cooling", false, 55},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			client := policyClient(func(*http.Request) *http.Response {
				calls++
				res := sseResponse(200, tc.prefix+"data: "+tc.payload+"\n\ndata: [DONE]\n\n")
				if tc.header != "" {
					res.Header.Set("Retry-After", tc.header)
				}
				return res
			})
			h := newSearchHandler(client, reserveAuth("one", 0))
			h.cfg.Pool.SetSingleAccount(true)
			r := postWithReserve(h, policyChat, fmt.Sprintf(`{"model":"glm-5.2","messages":[],"stream":%t}`, tc.stream))
			wait, _ := strconv.Atoi(r.Result().Header.Get("Retry-After"))
			body := r.Body.String()
			if strings.Contains(body, "model_busy") || strings.Contains(body, "private-marker") || calls != 1 {
				t.Fatalf("wrong classification: status=%d calls=%d body=%s", r.Code, calls, body)
			}
			if strings.HasPrefix(tc.prefix, ":") {
				var event struct {
					Error struct {
						RetryAfter int `json:"retry_after"`
					}
				}
				payload := strings.TrimSuffix(strings.TrimPrefix(body, ": ping\n\ndata: "), "\n\ndata: [DONE]\n\n")
				if r.Code != 200 || json.Unmarshal([]byte(payload), &event) != nil || event.Error.RetryAfter != tc.seconds || strings.Contains(body, "7200") {
					t.Errorf("committed: got status=%d body=%s", r.Code, body)
				}
			} else if r.Code != 429 || wait < tc.seconds-2 || wait > tc.seconds || r.Result().Header.Get("Content-Type") != "application/json" ||
				!json.Valid(r.Body.Bytes()) || !strings.Contains(body, `"code":"rate_limit_exceeded"`) {
				t.Errorf("first: got status=%d wait=%d body=%s", r.Code, wait, body)
			}
			r = postWithReserve(h, policyChat, reserveChatBody)
			wait, _ = strconv.Atoi(r.Result().Header.Get("Retry-After"))
			if calls != 1 || r.Code != 503 || wait < tc.seconds-2 || wait > tc.seconds || !strings.Contains(r.Body.String(), `"reason":"`+tc.reason+`"`) {
				t.Errorf("subsequent request: got status=%d calls=%d wait=%d body=%s", r.Code, calls, wait, r.Body)
			}
		})
	}
}

func TestIssue617FirstRateStopsDispatch(t *testing.T) {
	for _, tc := range []struct {
		name, event string
		cooling     int
	}{
		{"rate", `{"error":{"code":429,"message":"too many requests","apiKey":"private-marker"}}`, 1},
		{"queue", `{"error":{"code":6020,"msg":"queue.waiting.title","requestId":"private-marker","retry_policy":{"retry_after":7200}}}`, 0},
		{"model", `{"error":{"code":6004,"msg":"rate limited","requestId":"private-marker","retry_policy":{"retry_after":7200}}}`, 0},
	} {
		for _, stream := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/stream=%t", tc.name, stream), func(t *testing.T) {
				calls := 0
				up := policyClient(func(*http.Request) *http.Response {
					calls++
					resp := sseResponse(200, "data: "+tc.event+"\n\n"+sseOK)
					resp.Header.Set("Retry-After-Ms", "70001")
					return resp
				})
				h := newSearchHandler(up, reserveAuth("one", 0), reserveAuth("two", 0))
				r := postWithReserve(h, policyChat, fmt.Sprintf(`{"model":"glm-5.2","messages":[],"stream":%t}`, stream))
				if calls != 1 || r.Code != 429 || r.Result().Header.Get("Retry-After") != "71" ||
					!json.Valid(r.Body.Bytes()) || strings.Contains(r.Body.String(), "private-marker") || strings.Contains(r.Body.String(), "7200") {
					t.Fatalf("status=%d calls=%d headers=%v body=%s", r.Code, calls, r.Result().Header, r.Body)
				}
				cooling, modelCooling := 0, 0
				for _, st := range h.cfg.Pool.List() {
					modelCooling += len(st.RateLimitedModels)
					if st.Cooling {
						cooling++
					}
					if st.Disabled || st.InFlight != 0 || st.SuccessCount != 0 || st.AuthFailures != 0 {
						t.Fatalf("invalid state: %+v", st)
					}
				}
				if cooling != tc.cooling {
					t.Errorf("got %d cooling accounts, want %d", cooling, tc.cooling)
				}
				if (modelCooling == 1) != (tc.name == "model") || modelCooling > 1 {
					t.Errorf("unexpected model-specific cooldown count: %d", modelCooling)
				}
			})
		}
	}
}

func TestIssue617RetryHeaderRequiresRateError(t *testing.T) {
	for _, tc := range []struct{ name, upstream, want string }{
		{"success", sseOK, `"choices"`},
		{"restricted", "data: " + `{"error":{"code":"account_restricted","message":"private-marker"}}` + "\n\n", `"code":"account_restricted"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			up := policyClient(func(*http.Request) *http.Response {
				resp := sseResponse(200, tc.upstream)
				resp.Header.Set("Retry-After", "10800")
				return resp
			})
			h := newSearchHandler(up, reserveAuth("one", 0))
			r := postWithReserve(h, policyChat, `{"model":"glm-5.2","messages":[],"stream":true}`)
			body := r.Body.String()
			if r.Code != 200 || r.Result().Header.Get("Retry-After") != "" || !strings.Contains(body, tc.want) ||
				strings.Contains(body, "private-marker") || strings.Contains(body, "retry_after") ||
				strings.Contains(body, "model_busy") || strings.Count(body, "[DONE]") != 1 {
				t.Errorf("code=%d headers=%v body=%s", r.Code, r.Result().Header, body)
			}
		})
	}
}
