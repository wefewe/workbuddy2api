package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"workbuddy2api/internal/session"
)

// #617 的业务码、等待策略和多语言提示。请求标识已替换。
const busy617 = `{"code":14003,"msg":"too many requests","requestId":"sample","retry_policy":{"retry":true,"retry_after":30},"displayMsg":{"en":"Model busy. Please switch models or retry later","zh":"模型繁忙，请换模型或稍后重试","zh-hant":"模型繁忙，請更換模型或稍後重試"}}`

func TestModelBusyRespectExplicitWait(t *testing.T) {
	for _, single := range []bool{true, false} {
		for _, status := range []int{429, 200, 400} {
			t.Run(fmt.Sprintf("%d/single-%v", status, single), func(t *testing.T) {
				calls := 0
				up := policyClient(func(r *http.Request) *http.Response {
					calls++
					if calls == 1 {
						return policyReply(status, busy617, "")
					}
					return sseResponse(200, sseOK)
				})
				a, b := reserveAuth("a", 0), reserveAuth("b", 0)
				h := newSearchHandler(up, a, b)
				h.cfg.Pool.SetSingleAccount(single)
				store := newBindStore()
				h.cfg.Session = session.New(session.Config{TTL: time.Minute, Store: store, Available: func() []string { return []string{a.UID, b.UID} }})
				h.cfg.Session.Bind("conv-1", a.UID)
				for i, body := range []string{reserveChatBody, `{"model":"cn:glm-5.2","messages":[],"stream":true}`} {
					rec := postWithReserve(h, policyChat, body)
					wait, _ := strconv.Atoi(rec.Header().Get("Retry-After"))
					var out struct{ Error struct{ Code, Reason string } }
					if rec.Code != 429 || strings.Contains(rec.Body.String(), "sample") || wait < 28 || wait > 30 || calls != 1 || json.Unmarshal(rec.Body.Bytes(), &out) != nil || out.Error.Code != "rate_limit_exceeded" || out.Error.Reason != "model_busy" {
						t.Errorf("attempt=%d got status=%d wait=%d calls=%d body=%s", i, rec.Code, wait, calls, rec.Body)
					}
					for _, st := range h.cfg.Pool.List() {
						if st.Cooling || st.Disabled || st.InFlight != 0 || st.AuthFailures != 0 || st.ErrTotal != 0 || len(st.RateLimitedModels) > 0 || st.SuccessCount != 0 {
							t.Errorf("account changed: %+v", st)
						}
					}
				}
				if !single {
					if uid, bound := store.lastUID("conv-1"); !bound || uid != a.UID {
						t.Error("model busy removed an existing binding")
					}
				}
				rec := postWithReserve(h, policyChat, strings.Replace(reserveChatBody, "glm-5.2", "other-model", 1))
				if rec.Code != 200 || calls != 2 {
					t.Errorf("other model incorrectly affected: calls=%d status=%d body=%s", calls, rec.Code, rec.Body)
				}
			})
		}
	}
}

func TestModelBusyAtStreamStart(t *testing.T) {
	for _, tc := range []struct {
		label, content string
		status         int
	}{
		{"first data", "data: " + busy617 + "\n\n", 429},
		{"first event", "event: error\ndata: " + busy617 + "\n\n", 429},
		{"first JSON", busy617 + "\n", 429},
		{"after ping", ": connected\n\ndata: " + busy617 + "\n\n", 200},
	} {
		t.Run(tc.label, func(t *testing.T) {
			calls := 0
			up := policyClient(func(*http.Request) *http.Response {
				calls++
				return sseResponse(200, tc.content+"data: [DONE]\n\n")
			})
			h := newSearchHandler(up, reserveAuth("one", 0), reserveAuth("two", 0))
			r := postWithReserve(h, policyChat, `{"model":"glm-5.2","messages":[],"stream":true}`)
			body := r.Body.String()
			if r.Code != tc.status || calls != 1 || strings.Contains(body, "sample") || !strings.Contains(body, `"reason":"model_busy"`) || !strings.Contains(body, `"retry_after":30`) {
				t.Fatalf("status=%d calls=%d body=%s", r.Code, calls, body)
			}
			if tc.status == 429 {
				if r.Result().Header.Get("Retry-After") != "30" || r.Result().Header.Get("Content-Type") != "application/json" || !json.Valid(r.Body.Bytes()) || strings.Contains(body, "[DONE]") {
					t.Fatalf("first error failed: headers %v, %s", r.Result().Header, body)
				}
			} else if strings.Count(body, "[DONE]") != 1 || !strings.HasPrefix(body, ": ping\n\n") || r.Result().Header.Get("Content-Type") != "text/event-stream" {
				t.Fatalf("committed stream corrupted: headers %v, %s", r.Result().Header, body)
			}
			if r := postWithReserve(h, policyChat, reserveChatBody); r.Code != 429 || calls != 1 {
				t.Fatalf("hold lost: %d, calls=%d", r.Code, calls)
			}
		})
	}
}

func TestModelBusyStreamHeaderPriority(t *testing.T) {
	for _, tc := range []struct {
		name, prefix string
		stream       bool
		status       int
	}{
		{"first", "", true, 429},
		{"committed", ": ping\n\n", true, 200},
		{"aggregate", "", false, 429},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			up := policyClient(func(*http.Request) *http.Response {
				calls++
				resp := sseResponse(200, tc.prefix+"data: "+busy617+"\n\n")
				resp.Header.Set("Retry-After", "85")
				return resp
			})
			h := newSearchHandler(up, reserveAuth("one", 0))
			r := postWithReserve(h, policyChat, fmt.Sprintf(`{"model":"glm-5.2","messages":[],"stream":%v}`, tc.stream))
			if r.Code != tc.status || !strings.Contains(r.Body.String(), `"retry_after":85`) || tc.status == 429 && r.Result().Header.Get("Retry-After") != "85" {
				t.Fatalf("code=%d headers=%v body=%s", r.Code, r.Result().Header, r.Body)
			}
			r = postWithReserve(h, policyChat, reserveChatBody)
			wait, _ := strconv.Atoi(r.Header().Get("Retry-After"))
			if calls != 1 || r.Code != 429 || wait < 83 || wait > 85 {
				t.Fatalf("calls=%d status=%d wait=%d", calls, r.Code, wait)
			}
		})
	}
}

func TestModelBusyStreamingAndAggregated(t *testing.T) {
	for _, stream := range []bool{false, true} {
		for _, private := range []bool{false, true} {
			t.Run(fmt.Sprintf("stream-%v/redacted-%v", stream, private), func(t *testing.T) {
				calls := 0
				payload := busy617
				if private {
					payload = strings.Replace(payload, `"requestId":"sample"`, `"accessToken":"private-marker"`, 1)
				}
				up := policyClient(func(*http.Request) *http.Response {
					calls++
					return sseResponse(200, "data: "+`{"choices":[{"index":0,"delta":{"content":"start"}}]}`+"\n\nevent: error\ndata: "+payload+"\n\ndata: [DONE]\n\n")
				})
				h := newSearchHandler(up, reserveAuth("stream-a", 0), reserveAuth("stream-b", 0))
				r := postWithReserve(h, policyChat, fmt.Sprintf(`{"model":"glm-5.2","messages":[],"stream":%v}`, stream))
				body := r.Body.String()
				if calls != 1 || strings.Contains(body, "private-marker") || strings.Contains(body, "sample") || !strings.Contains(body, `"reason":"model_busy"`) || !strings.Contains(body, "model is busy") {
					t.Fatalf("classification or redaction failed: status=%d calls=%d body=%s", r.Code, calls, body)
				}
				if stream {
					if r.Code != 200 || strings.Count(body, "[DONE]") != 1 || !strings.Contains(body, `"retry_after":30`) || !strings.Contains(body, "14003") {
						t.Fatalf("wrong SSE response: %d %s", r.Code, body)
					}
				} else if r.Code != 429 || r.Header().Get("Retry-After") != "30" {
					t.Fatalf("aggregate lost the throttle: status=%d header=%v", r.Code, r.Header())
				}
				r = postWithReserve(h, policyChat, reserveChatBody)
				if calls != 1 || r.Code != 429 || strings.Contains(r.Body.String(), "sample") {
					t.Fatalf("SSE error not retained safely: calls=%d status=%d body=%s", calls, r.Code, r.Body)
				}
				for _, st := range h.cfg.Pool.List() {
					if st.InFlight != 0 || st.Cooling || st.Disabled || st.SuccessCount != 0 || st.ErrTotal != 0 {
						t.Fatalf("pool changed: %+v", st)
					}
				}
			})
		}
	}
}

func TestModelBusyHeldBeforeCreditCheckAcrossGenerationEndpoints(t *testing.T) {
	for _, api := range []struct{ path, body string }{{policyChat, reserveChatBody}, {policyImage, policyImageBody}, {policyVideo, policyVideoBody}} {
		t.Run(api.path, func(t *testing.T) {
			var checks, sent int
			up := policyClient(func(r *http.Request) *http.Response {
				if strings.Contains(r.URL.Path, "resource-summary") {
					checks++
					return policyReply(200, `{"code":0,"data":{"Packages":[{"PackageCode":"test","CapacityUnit":"credits","CycleTotalCapacity":100,"CycleUsedCapacity":0,"CycleRemainCapacity":100}]}}`, "")
				}
				sent++
				return policyReply(429, busy617, "")
			})
			h := newSearchHandler(up, reserveAuth("first", 10), reserveAuth("second", 10))
			for range 3 {
				rec := postWithReserve(h, api.path, api.body)
				if rec.Code != 429 || checks != 1 || sent != 1 || rec.Header().Get("Retry-After") == "" || !strings.Contains(rec.Body.String(), `"reason":"model_busy"`) {
					t.Fatalf("code=%d checked=%d sent=%d body=%s", rec.Code, checks, sent, rec.Body)
				}
			}
		})
	}
}

func TestModelBusyWhileCheckingCredit(t *testing.T) {
	for _, api := range []struct{ path, body, model string }{
		{policyChat, reserveChatBody, "glm-5.2"},
		{policyImage, policyImageBody, "hunyuan-image-alpha"},
		{policyVideo, policyVideoBody, "minimax-video-h3"},
	} {
		t.Run(api.path, func(t *testing.T) {
			fake := &reserveTransport{balance: "100"}
			h := newSearchHandler(fake.client(), reserveAuth("first", 10), reserveAuth("second", 10))
			fake.onCheck = func() {
				// 模拟另一个在途请求在余额检查时收到 14003。
				h.busyModels.wait(busyModel{"cn", api.model}, 30*time.Second, time.Now())
			}
			rec := postWithReserve(h, api.path, api.body)
			if rec.Code != 429 || fake.probes.Load() != 1 || fake.sent.Load() != 0 || rec.Header().Get("Retry-After") == "" || !strings.Contains(rec.Body.String(), `"reason":"model_busy"`) {
				t.Fatalf("code=%d checked=%d sent=%d body=%s", rec.Code, fake.probes.Load(), fake.sent.Load(), rec.Body)
			}
			for _, st := range h.cfg.Pool.List() {
				if st.InFlight != 0 {
					t.Fatalf("unreleased lease: %+v", st)
				}
			}
		})
	}
}

func TestModelBusyRealmAndRestrictionIsolation(t *testing.T) {
	cn, global := reserveAuth("one-cn", 0), reserveAuth("one-global", 0)
	global.Domain = "www.workbuddy.ai"
	calls := 0
	up := policyClient(func(r *http.Request) *http.Response {
		calls++
		if r.Header.Get("X-User-Id") == global.UID {
			return sseResponse(200, sseOK)
		}
		return policyReply(429, busy617, "")
	})
	up.GlobalEnabled = true
	h := NewHandler(Config{Pool: testPoolWith(cn, global), Upstream: up, GlobalEnabled: true})
	for _, tc := range []struct {
		model              string
		status, roundtrips int
	}{{"cn:glm-5.2", 429, 1}, {"global:glm-5.2", 200, 2}, {"glm-5.2", 429, 2}} {
		r := postWithReserve(h, policyChat, strings.Replace(reserveChatBody, "glm-5.2", tc.model, 1))
		if r.Code != tc.status || calls != tc.roundtrips {
			t.Fatalf("model=%s code=%d calls=%d body=%s", tc.model, r.Code, calls, r.Body)
		}
	}
	h.cfg.Pool.Disable(cn.UID, "account restricted by upstream (policy restriction)")
	r := postWithReserve(h, policyChat, reserveChatBody)
	if r.Code != 503 || r.Header().Get("Retry-After") != "" || calls != 2 || !strings.Contains(r.Body.String(), `"reason":"restricted"`) {
		t.Fatalf("restriction hidden by temporary service status: code=%d calls=%d body=%s", r.Code, calls, r.Body)
	}
}

func TestModelBusyExpiryAndLateReplies(t *testing.T) {
	var b modelBackoff
	k := busyModel{"cn", "same"}
	now := time.Now()
	const initial = 30 * time.Second
	if b.wait(k, initial, now) != initial || b.wait(k, 2*time.Second, now.Add(time.Second)) != initial-time.Second ||
		b.wait(k, 0, now.Add(initial)) != 0 || len(b.until) != 0 {
		t.Fatal("late reply shortened the wait or the model did not recover")
	}
	for i := range maxBusyModels + 2 {
		b.wait(busyModel{"cn", strconv.Itoa(i)}, initial, now)
	}
	if len(b.until) != maxBusyModels || b.wait(busyModel{"cn", "0"}, 0, now) != initial {
		t.Fatal("active waits were evicted or backoff grew unbounded")
	}
	b.wait(k, initial, now.Add(initial))
	if len(b.until) != 1 {
		t.Fatal("expired holds were not evicted")
	}
}

func TestModelBusyHTTPConcurrentWaitAndRecovery(t *testing.T) {
	var count atomic.Int32
	up := policyClient(func(*http.Request) *http.Response {
		if count.Add(1) == 1 {
			return policyReply(429, busy617, "")
		}
		return sseResponse(200, sseOK)
	})
	h := newSearchHandler(up, reserveAuth("one", 0), reserveAuth("two", 0))
	ts := httptest.NewServer(h)
	defer ts.Close()
	c := ts.Client()
	c.Timeout = 5 * time.Second
	post := func(want int, cached bool) {
		res, err := c.Post(ts.URL+policyChat, "application/json", strings.NewReader(reserveChatBody))
		if err != nil {
			t.Error(err)
			return
		}
		defer res.Body.Close()
		body, err := io.ReadAll(res.Body)
		if err != nil || res.StatusCode != want {
			t.Errorf("status=%d body=%s err=%v", res.StatusCode, body, err)
			return
		}
		if want == 429 {
			wait, _ := strconv.Atoi(res.Header.Get("Retry-After"))
			if wait < 1 || wait > 30 || !strings.Contains(string(body), `"reason":"model_busy"`) || (cached && strings.Contains(string(body), "sample")) {
				t.Errorf("wait=%d cached=%t body=%s", wait, cached, body)
			}
		}
	}
	post(429, false)
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() { defer wg.Done(); post(429, true) }()
	}
	wg.Wait()
	if count.Load() != 1 {
		t.Fatalf("busy model sent %d calls", count.Load())
	}
	// Advance the local backoff clock past the observed deadline without waiting in CI.
	h.busyModels.wait(busyModel{"cn", "glm-5.2"}, 0, time.Now().Add(31*time.Second))
	post(200, false)
	if count.Load() != 2 {
		t.Fatalf("new request did not resume: %d", count.Load())
	}
}

func TestModelBusyNeverRepeatsWithoutTrustedDelay(t *testing.T) {
	for _, status := range []int{200, 400, 429} {
		calls := 0
		up := policyClient(func(*http.Request) *http.Response {
			calls++
			return policyReply(status, `{"code":14003,"displayMsg":{"zh":"模型繁忙"},"retry_policy":{"retry":true,"retry_after":"-1"}}`, "")
		})
		h := newSearchHandler(up, reserveAuth("first", 0), reserveAuth("other", 0))
		r := postWithReserve(h, policyChat, reserveChatBody)
		if calls != 1 || r.Code != 429 || r.Header().Get("Retry-After") != "" || len(h.busyModels.until) != 0 {
			t.Fatalf("status=%d calls=%d body=%s", r.Code, calls, r.Body)
		}
	}
}
