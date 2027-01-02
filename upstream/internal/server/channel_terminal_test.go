package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"workbuddy2api/internal/session"
)

const channelDenied = `{"code":11128,"msg":"Illegal API invocation from an unapproved channel","requestId":"private-trace","displayTips":{"zh":"本次调用没有通过渠道校验","en":"This call failed channel verification."},"retry_policy":{"retry":false},"other":"private-echo"}`

func assertChannelResponse(t *testing.T, rec *httptest.ResponseRecorder, started bool) {
	t.Helper()
	want := http.StatusBadRequest
	body := rec.Body.String()
	if started {
		want = http.StatusOK
		if !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/event-stream") || strings.Count(body, `"error"`) != 1 {
			t.Fatalf("expected one SSE error, got %q", body)
		}
		last := strings.Split(strings.TrimSpace(body), "\n")
		body = strings.TrimPrefix(last[len(last)-1], "data: ")
	} else if rec.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("wrong response type %v", rec.Header())
	}
	if rec.Code != want || rec.Header().Get("Retry-After") != "" || rec.Header().Get("X-WB-Group-Account") != "" {
		t.Fatalf("unexpected status or headers %d %v", rec.Code, rec.Header())
	}
	for _, forbidden := range []string{"private-", "requestId", "retry_policy", "gateway_hint", "displayTips", "[DONE]", "after-denial"} {
		if strings.Contains(rec.Body.String(), forbidden) {
			t.Fatalf("unexpected %q in %s", forbidden, rec.Body)
		}
	}
	var result struct{ Error map[string]string }
	if json.Unmarshal([]byte(body), &result) != nil || result.Error["code"] != "channel_check_rejected" ||
		result.Error["message"] != "本次请求未通过上游渠道校验，请使用官方支持的客户端。" {
		t.Fatalf("invalid channel rejection %q", body)
	}
}

func TestChannelRejectionTerminalAcrossChatTransports(t *testing.T) {
	const delta = "data: " + `{"choices":[{"index":0,"delta":{"content":"partial"}}]}` + "\n\n"
	const tail = "\n\ndata: " + `{"choices":[{"delta":{"content":"after-denial"}}]}` + "\n\ndata: [DONE]\n\n"
	event := "event: error\r\ndata: " + strings.Replace(channelDenied, ",", ",\r\ndata: ", 1) + tail
	for _, tc := range []struct {
		name, body                string
		status                    int
		jsonBody, stream, started bool
	}{
		{"http", channelDenied, 400, true, false, false},
		{"forbidden", channelDenied, 403, true, false, false},
		{"http-with-secret", strings.Replace(channelDenied, "other", "Authorization", 1), 400, true, true, false},
		{"embedded-json", channelDenied, 200, true, true, false},
		{"first-event", event, 200, false, true, false},
		{"first-raw-object", channelDenied, 200, false, true, false},
		{"nested-first", "data: " + `{"error":` + channelDenied + "}" + tail, 200, false, true, false},
		{"legacy-first", "data: " + strings.Replace(channelDenied, "11128", "11-128", 1) + tail, 200, false, true, false},
		{"after-output", delta + event, 200, false, true, true},
		{"after-ping", ": private-comment\n\n" + event, 200, false, true, true},
		{"aggregate", delta + event, 200, false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resetMetricsForTest(t)
			var calls atomic.Int32
			up := policyClient(func(*http.Request) *http.Response {
				calls.Add(1)
				resp := sseResponse(tc.status, tc.body)
				if tc.jsonBody {
					resp = policyReply(tc.status, tc.body, "")
				}
				resp.Header.Set("Retry-After", "123")
				resp.Body = io.NopCloser(iotest.OneByteReader(strings.NewReader(tc.body)))
				return resp
			})
			a, b := reserveAuth("private-one", 0), reserveAuth("private-two", 0)
			store := newBindStore()
			sess := session.New(session.Config{TTL: time.Minute, Store: store, Available: func() []string { return []string{a.UID, b.UID} }})
			h := NewHandler(Config{Pool: testPoolWith(a, b), Upstream: up, Session: sess, MaxRotate: 3})
			sess.Bind("conv-1", a.UID)
			req := reserveChatBody
			if tc.stream {
				req = strings.Replace(req, "{", `{"stream":true,`, 1)
			}
			res := postWithReserve(h, policyChat, req)
			assertChannelResponse(t, res, tc.started)
			if uid, ok := store.lastUID("conv-1"); !ok || uid != a.UID || calls.Load() != 1 {
				t.Fatalf("binding or call count changed %q, %d", uid, calls.Load())
			}
			if tc.started && strings.HasPrefix(tc.body, delta) && !strings.Contains(res.Body.String(), "partial") {
				t.Fatal("dropped previously delivered content")
			}
			for _, state := range h.cfg.Pool.List() {
				if state.Disabled || state.Cooling || state.ConsecutiveFails != 0 || len(state.RateLimitedModels) != 0 || state.InFlight != 0 {
					t.Fatalf("altered account after channel rejection %+v", state)
				}
			}
			if rows := MetricsSnapshotOf().Models; len(rows) != 1 || rows[0].Failed != 1 || rows[0].Success != 0 {
				t.Fatalf("wrong terminal metrics %+v", rows)
			}
		})
	}
}

func TestChannelRejectionStopsSearchMediaAndPreflight(t *testing.T) {
	for _, tc := range []struct{ path, body string }{
		{policyChat, reserveChatBody}, {policyImage, policyImageBody}, {policyVideo, policyVideoBody}, {policySearch, reserveSearchBody},
	} {
		for _, floor := range []int64{0, 10} {
			var calls atomic.Int32
			up := policyClient(func(*http.Request) *http.Response {
				calls.Add(1)
				return policyReply(400, channelDenied, "")
			})
			h := newSearchHandler(up, reserveAuth("private-one", floor), reserveAuth("private-two", floor))
			req := httptest.NewRequest("POST", tc.path, strings.NewReader(tc.body))
			req.Header.Set("X-WB-Want-Account", "1")
			res := httptest.NewRecorder()
			h.ServeHTTP(res, req)
			assertChannelResponse(t, res, false)
			if calls.Load() != 1 || len(h.cfg.Pool.AvailableUIDs()) != 2 {
				t.Fatalf("%s floor=%d calls=%d", tc.path, floor, calls.Load())
			}
		}
	}
}

func TestRequestBlockedWithoutChannelOrContentEvidence(t *testing.T) {
	const denied = `{"code":11128,"msg":"Request blocked. Please send it again","requestId":"private-trace"}`
	for _, status := range []int{200, 400} {
		for _, stream := range []bool{false, true} {
			var calls atomic.Int32
			up := policyClient(func(*http.Request) *http.Response {
				calls.Add(1)
				if status == 200 {
					return sseResponse(200, "data: "+denied+"\n\ndata: [DONE]\n\n")
				}
				return policyReply(400, denied, "")
			})
			h := newSearchHandler(up, reserveAuth("private-one", 0), reserveAuth("private-two", 0))
			req := reserveChatBody
			if stream {
				req = strings.Replace(req, "{", `{"stream":true,`, 1)
			}
			res := postWithReserve(h, policyChat, req)
			assertJSONErrorCode(t, res.Body.String(), "request_rejected")
			if calls.Load() != 1 || res.Code != 400 || strings.Contains(res.Body.String(), "private-") ||
				!strings.Contains(res.Body.String(), "上游已拒绝本次请求，未提供具体原因。") {
				t.Fatalf("status=%d calls=%d body=%s", res.Code, calls.Load(), res.Body)
			}
			for _, state := range h.cfg.Pool.List() {
				if state.Disabled || state.Cooling || state.ConsecutiveFails != 0 || state.InFlight != 0 {
					t.Fatalf("account changed on request rejection: %+v", state)
				}
			}
		}
	}
}

func TestAmbiguousAndContentRefusalFirstFrame(t *testing.T) {
	for _, tc := range []struct{ body, code string }{
		{`{"code":11128}`, "request_rejected"},
		{`{"code":"11-128","error":{"message":"channel verification"}}`, "request_rejected"},
		{`{"code":11128,"msg":"blocked by security policy: content rejected","retry_policy":{"retry":false}}`, "content_blocked"},
	} {
		var calls atomic.Int32
		up := policyClient(func(*http.Request) *http.Response {
			calls.Add(1)
			return sseResponse(200, "event: error\ndata: "+tc.body+"\n\ndata: [DONE]\n\n")
		})
		h := newSearchHandler(up, reserveAuth("private-one", 0), reserveAuth("private-two", 0))
		res := postWithReserve(h, policyChat, strings.Replace(reserveChatBody, "{", `{"stream":true,`, 1))
		assertJSONErrorCode(t, res.Body.String(), tc.code)
		if calls.Load() != 1 || res.Code != 400 || strings.Contains(res.Body.String(), "[DONE]") {
			t.Fatalf("status=%d calls=%d body=%s", res.Code, calls.Load(), res.Body)
		}
	}
}
