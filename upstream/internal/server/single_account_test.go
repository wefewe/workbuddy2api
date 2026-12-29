package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
	"workbuddy2api/internal/session"
	"workbuddy2api/internal/upstream"
)

func singleResponse(code int, body string) *http.Response {
	return &http.Response{StatusCode: code, Header: http.Header{"Content-Type": []string{"application/json"}, "Retry-After": []string{"180"}}, Body: io.NopCloser(strings.NewReader(body))}
}

func TestSingleAccountRejectionNeverResubmits(t *testing.T) {
	const chat = "/v1/chat/completions"
	const search = "/v1/tools/search"
	const img = "/v1/images/generations"
	const vid = "/v1/videos/generations"
	const ib = `{"model":"cn:hunyuan-image-alpha","prompt":"x"}`
	const vb = `{"model":"cn:minimax-video-h3","prompt":"x","seconds":4,"wait":false}`
	for _, tc := range []struct {
		path, body string
		code       int
		reply      string
	}{
		{chat, reserveChatBody, 429, "rate limit"},
		{chat, reserveChatBody, 401, "private-auth-refusal"},
		{chat, reserveChatBody, 403, `{"code":12153,"msg":"session dead"}`},
		{chat, reserveChatBody, 502, "unavailable"},
		{search, reserveSearchBody, 429, "limit"},
		{search, reserveSearchBody, 401, "not authorized"},
		{search, reserveSearchBody, 200, `{"code":15001,"msg":"quota"}`},
		{img, ib, 401, "denied"}, {img, ib, 429, "limit"},
		{vid, vb, 401, "denied"}, {vid, vb, 429, "limit"}, {vid, vb, 200, `{"data":{}}`},
	} {
		t.Run(fmt.Sprintf("%s_%d", tc.path, tc.code), func(t *testing.T) {
			c := upstream.New()
			var calls atomic.Int32
			tr := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls.Add(1)
				return singleResponse(tc.code, tc.reply), nil
			})
			c.ChatHTTP.Transport = tr
			c.HTTP.Transport = tr
			h := newSearchHandler(c, reserveAuth("alpha001-private", 0), reserveAuth("bravo002-private", 0))
			h.cfg.Pool.SetSingleAccount(true)
			w := postWithReserve(h, tc.path, tc.body)
			if w.Code < 400 || calls.Load() != 1 {
				t.Fatalf("status=%d calls=%d body=%s", w.Code, calls.Load(), w.Body)
			}
			if tc.path == chat && tc.code == 429 {
				if d, err := strconv.Atoi(w.Header().Get("Retry-After")); err != nil || d < 179 || w.Code != 429 {
					t.Fatalf("wait=%d status=%d", d, w.Code)
				}
				next := postWithReserve(h, tc.path, tc.body)
				if next.Code < 400 || calls.Load() != 1 || next.Header().Get("Retry-After") == "" {
					t.Fatalf("cooldown was ignored %d %d", calls.Load(), next.Code)
				}
			}
			if tc.path == chat && tc.code == 401 && strings.Contains(w.Body.String(), "private-auth-refusal") {
				t.Fatal("private response exposed")
			}
		})
	}
}

func TestSingleAccountOldSessionStatusAndBusyMedia(t *testing.T) {
	a, b := reserveAuth("alpha001-private", 0), reserveAuth("bravo002-private", 0)
	fake := &reserveTransport{}
	sess := session.New(session.Config{TTL: time.Minute, Store: newBindStore(), Available: func() []string { return []string{a.UID, b.UID} }})
	h := NewHandler(Config{Pool: testPoolWith(a, b), Session: sess, Upstream: fake.client(), MaxRotate: 3})
	p := h.cfg.Pool
	p.SetMaxInFlight(1)
	p.SetSingleAccount(true)
	if p.Pick("m") == b {
		a, b = b, a
	}
	sess.Bind("conv-1", b.UID)
	w := postWithReserve(h, "/v1/chat/completions", reserveChatBody)
	if w.Code != 200 || fake.sent.Load() != 1 {
		t.Fatalf("chat %d %s", w.Code, w.Body)
	}
	if s, _ := p.Status(a.UID); s.SuccessCount != 1 {
		t.Fatalf("old session won %+v", s)
	}
	done := p.Lease(a)
	if done == nil {
		t.Fatal("lease missing")
	}
	defer done()
	w = postWithReserve(h, "/v1/images/generations", `{"model":"cn:hunyuan-image-alpha","prompt":"x"}`)
	if w.Code != 503 || fake.sent.Load() != 1 {
		t.Fatalf("busy media %d %s", w.Code, w.Body)
	}
	get := func() map[string]any {
		r := httptest.NewRequest("GET", "/status", nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		var status struct {
			Single map[string]any `json:"single_account"`
		}
		if json.Unmarshal(w.Body.Bytes(), &status) != nil || w.Code != 200 || status.Single == nil {
			t.Fatal("status missing")
		}
		return status.Single
	}
	st := get()
	cn := st["cn"].(map[string]any)
	if st["enabled"] != true || cn["uid"] != a.UID[:8] || cn["state"] != "busy" {
		t.Fatal(st)
	}
	done()
	p.SetSingleAccount(false)
	if st := get(); st["enabled"] != false {
		t.Fatal(st)
	}
}

func TestSingleAccountMergedModelsStayInRealm(t *testing.T) {
	for _, mode := range []string{"merge", "cn_first"} {
		h, p := newCrossRealmTestHandler(t, mode)
		p.SetSingleAccount(true)
		a := h.pickForEffectiveRealm(nil, "m", "", mode)
		if a == nil || a.Realm() != "cn" {
			t.Fatal("ambiguous realm was not stable")
		}
		p.CooldownSoftRate(a.UID, time.Minute, time.Now().Add(time.Hour), "429")
		if h.pickForEffectiveRealm(nil, "m", "", mode) != nil {
			t.Fatal("fallback crossed realm")
		}
		if b := h.pickForEffectiveRealm(nil, "m", "global", ""); b == nil || b.Realm() != "global" {
			t.Fatal("explicit independent request blocked")
		}
	}
}

func TestSingleAccountLocalDialGuard(t *testing.T) {
	dial := func(ip string) error {
		return &net.OpError{Op: "dial", Net: "tcp", Addr: &net.TCPAddr{IP: net.ParseIP(ip), Port: 9999}, Err: syscall.ECONNREFUSED}
	}
	var tr dispatchTrace
	if tr.notConnected(dial("192.0.2.1")) || tr.notConnected(context.DeadlineExceeded) || !tr.notConnected(dial("127.0.0.1")) {
		t.Fatal("ambiguous error admitted")
	}
	trace := httptrace.ContextClientTrace(tr.watch(context.Background()))
	trace.GotConn(httptrace.GotConnInfo{})
	if tr.notConnected(dial("127.0.0.1")) {
		t.Fatal("already opened a connection")
	}
}

// A real loopback connect refusal is safe to replace. The second fixture is
// another local HTTP server, so no real credentials or external hosts are used.
func TestSingleAccountLocalConnectionFailureAndRecovery(t *testing.T) {
	var sent atomic.Int32
	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sent.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, sseOK)
	}))
	defer second.Close()
	first := httptest.NewServer(http.NotFoundHandler())
	first.Close()
	upstream.ConfigureProxies(map[string]string{"fixture-primary": first.URL, "fixture-second": second.URL})
	t.Cleanup(func() { upstream.ConfigureProxies(nil) })
	c := upstream.New()
	c.ChatBaseCN = "http://127.0.0.1:1"
	c.GzipBody = false
	a, b := reserveAuth("alpha001-private", 0), reserveAuth("bravo002-private", 0)
	a.ProxyName = "fixture-primary"
	b.ProxyName = "fixture-second"
	h := newSearchHandler(c, a)
	p := h.cfg.Pool
	p.SetSingleAccount(true)
	if p.Pick("m") != a {
		t.Fatal("first account not selected")
	}
	p.SyncToDir([]*auth.Auth{a, b})
	for i := int32(1); i <= 2; i++ {
		w := postWithReserve(h, "/v1/chat/completions", reserveChatBody)
		if w.Code != 200 || sent.Load() != i || p.SingleStatus().CN.UID != b.UID[:8] {
			t.Fatalf("attempt %d got %d calls=%d slot=%v", i, w.Code, sent.Load(), p.SingleStatus())
		}
	}
}
