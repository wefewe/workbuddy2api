package upstream

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
)

// trafficTestProxy is a minimal HTTP proxy used to observe account-class traffic.
// It responds to every request itself, so hostnames never need to resolve.
func trafficTestProxy(t *testing.T, status int, body string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

// trafficClosedProxy returns a valid proxy URL that is guaranteed unreachable.
func trafficClosedProxy(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return "http://" + addr
}

func resetTrafficState(t *testing.T) {
	t.Helper()
	ConfigureInferenceDirect(false)
	ConfigureProxies(nil)
	t.Cleanup(func() {
		ConfigureInferenceDirect(false)
		ConfigureProxies(nil)
	})
}

// Inference chat must ignore the account-bound proxy and process proxy environment
// once inference direct is enabled, while staying on the old route when disabled.
func TestInferenceDirectChatIgnoresAccountProxy(t *testing.T) {
	resetTrafficState(t)
	var targetHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
	}))
	defer target.Close()

	dead := trafficClosedProxy(t)
	ConfigureProxies(map[string]string{"route-a": dead})
	ConfigureInferenceDirect(true)

	c := New()
	c.ChatBaseCN = target.URL
	acct := &auth.Auth{AccessToken: "at", UID: "u1", ProxyName: "route-a"}
	rc, status, _, err := c.ChatStream(acct, []byte(`{"model":"glm-5.2","messages":[]}`), "", ChatMeta{})
	if err != nil || status != http.StatusOK {
		t.Fatalf("inference direct chat failed: status=%d err=%v", status, err)
	}
	_ = rc.Close()
	if targetHits.Load() != 1 {
		t.Fatalf("direct chat hits=%d want 1", targetHits.Load())
	}

	// The direct transport must explicitly disable all proxies and must not share
	// with the shared chat/http transport or any account route transport.
	dc, err := c.clientForClass(acct, trafficInference, true)
	if err != nil {
		t.Fatal(err)
	}
	dtr, ok := dc.Transport.(*http.Transport)
	if !ok || dtr.Proxy != nil {
		t.Fatalf("direct transport must have nil Proxy, got %#v", dc.Transport)
	}
	if dtr == c.ChatHTTP.Transport || dtr == c.HTTP.Transport {
		t.Fatal("direct transport reuses shared HTTP/ChatHTTP connection pool")
	}
	routeTr, err := TransportFor("route-a")
	if err != nil {
		t.Fatal(err)
	}
	if dtr == routeTr {
		t.Fatal("direct transport reuses account proxy connection pool")
	}

	// With the switch off the old behavior is preserved: chat follows route-a.
	ConfigureInferenceDirect(false)
	_, _, _, err = c.ChatStream(acct, []byte(`{"model":"glm-5.2","messages":[]}`), "", ChatMeta{})
	if err == nil {
		t.Fatal("switch off should preserve account-proxy routing (dead route must fail)")
	}
}

// Image and video generation are inference traffic too.
func TestInferenceDirectImagesAndVideosUseDirectClient(t *testing.T) {
	resetTrafficState(t)
	var paths atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"code":0,"data":{"id":"task-1","status":"queued","url":"https://example.invalid/x"}}`)
	}))
	defer target.Close()

	ConfigureProxies(map[string]string{"route-a": trafficClosedProxy(t)})
	ConfigureInferenceDirect(true)
	c := New()
	c.ChatBaseCN = target.URL
	c.BillingBaseCN = target.URL
	acct := &auth.Auth{AccessToken: "at", UID: "u1", ProxyName: "route-a"}

	if _, err := c.ImageGenerationsContext(context.Background(), acct, map[string]any{"model": "img"}); err != nil {
		t.Fatalf("image generation should be direct: %v", err)
	}
	if _, err := c.VideoGenerationsContext(context.Background(), acct, map[string]any{"model": "vid"}); err != nil {
		t.Fatalf("video generation should be direct: %v", err)
	}
	if paths.Load() != 2 {
		t.Fatalf("inference media generation calls=%d want 2", paths.Load())
	}
	if _, err := c.VideoTaskContext(context.Background(), acct, "task-1"); err == nil {
		t.Fatal("video task query must use account route (dead proxy should fail)")
	}
}

// Account tasks must continue through the bound route even when inference direct is on.
func TestAccountTaskUsesBoundProxyWhenInferenceDirectOn(t *testing.T) {
	resetTrafficState(t)
	proxy, hits := trafficTestProxy(t, http.StatusOK,
		`{"code":0,"data":{"streak":{"days":4},"redemption_status":{}}}`)
	ConfigureProxies(map[string]string{"route-a": proxy.URL})
	ConfigureInferenceDirect(true)

	c := New()
	c.ChatBaseCN = "http://account-target.invalid"
	c.BillingBaseCN = "http://account-target.invalid"
	acct := &auth.Auth{AccessToken: "at", UID: "u1", Domain: "www.codebuddy.cn", ProxyName: "route-a"}
	st, err := c.GrowthRewardState(acct)
	if err != nil {
		t.Fatalf("account growth request should use proxy: %v", err)
	}
	if st.Days() != 4 {
		t.Fatalf("days=%d want 4", st.Days())
	}
	if hits.Load() != 1 {
		t.Fatalf("proxy hits=%d want 1", hits.Load())
	}
}

// If the account proxy is unreachable, an account request must fail closed and
// must never silently connect to the origin directly.
func TestAccountProxyFailureDoesNotFallBackToDirect(t *testing.T) {
	resetTrafficState(t)
	var directHits atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		directHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"code":0,"data":{}}`)
	}))
	defer origin.Close()

	ConfigureProxies(map[string]string{"route-a": trafficClosedProxy(t)})
	ConfigureInferenceDirect(true)
	c := New()
	c.ChatBaseCN = origin.URL
	c.BillingBaseCN = origin.URL
	acct := &auth.Auth{AccessToken: "at", UID: "u1", ProxyName: "route-a"}

	if _, err := c.GrowthRewardState(acct); err == nil {
		t.Fatal("account request with unreachable proxy must fail")
	}
	if directHits.Load() != 0 {
		t.Fatalf("account request leaked to origin directly: hits=%d", directHits.Load())
	}
}

// A direct inference failure must not fall back to the bound proxy.
func TestInferenceDirectFailureDoesNotFallBackToProxy(t *testing.T) {
	resetTrafficState(t)
	proxy, proxyHits := trafficTestProxy(t, http.StatusOK, `{"code":0,"data":{}}`)
	ConfigureProxies(map[string]string{"route-a": proxy.URL})
	ConfigureInferenceDirect(true)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedTarget := "http://" + ln.Addr().String()
	_ = ln.Close()

	c := New()
	c.ChatBaseCN = closedTarget
	acct := &auth.Auth{AccessToken: "at", UID: "u1", ProxyName: "route-a"}
	if _, _, _, err := c.ChatStream(acct, []byte(`{"model":"glm-5.2","messages":[]}`), "", ChatMeta{}); err == nil {
		t.Fatal("chat against unreachable direct target should fail")
	}
	if proxyHits.Load() != 0 {
		t.Fatalf("direct failure fell back to account proxy: hits=%d", proxyHits.Load())
	}
}

// Switch off preserves old behavior for inference requests: bound route is used.
func TestInferenceSwitchOffUsesAccountProxy(t *testing.T) {
	resetTrafficState(t)
	proxy, hits := trafficTestProxy(t, http.StatusOK, "data: [DONE]\n\n")
	ConfigureProxies(map[string]string{"route-a": proxy.URL})
	ConfigureInferenceDirect(false)

	c := New()
	c.ChatBaseCN = "http://chat-target.invalid"
	acct := &auth.Auth{AccessToken: "at", UID: "u1", ProxyName: "route-a"}
	rc, status, _, err := c.ChatStream(acct, []byte(`{"model":"glm-5.2","messages":[]}`), "", ChatMeta{})
	if err != nil || status != http.StatusOK {
		t.Fatalf("switch off chat must use proxy: status=%d err=%v", status, err)
	}
	_ = rc.Close()
	if hits.Load() != 1 {
		t.Fatalf("proxy hits=%d want 1", hits.Load())
	}
}

// A missing route name must produce a clear error for account traffic and never direct.
func TestUnknownAccountRouteFailsClosed(t *testing.T) {
	resetTrafficState(t)
	ConfigureInferenceDirect(true)
	c := New()
	c.ChatBaseCN = "http://127.0.0.1:1"
	acct := &auth.Auth{AccessToken: "at", UID: "u1", ProxyName: "missing-route"}
	if _, err := c.GrowthRewardState(acct); err == nil {
		t.Fatal("unknown route must fail")
	}
}

// Direct clients are per-Client lazily initialized and reused; concurrent calls
// must not race or create duplicate pools.
func TestDirectClientLazyInitReuse(t *testing.T) {
	resetTrafficState(t)
	ConfigureInferenceDirect(true)
	c := New()
	acct := &auth.Auth{AccessToken: "at", UID: "u1"}
	a, err := c.clientForClass(acct, trafficInference, true)
	if err != nil {
		t.Fatal(err)
	}
	b, err := c.clientForClass(acct, trafficInference, true)
	if err != nil {
		t.Fatal(err)
	}
	if a != b {
		t.Fatal("direct chat client must be reused")
	}
	other := New()
	d, err := other.clientForClass(acct, trafficInference, true)
	if err != nil {
		t.Fatal(err)
	}
	if d.Transport == a.Transport {
		t.Fatal("different Client instances must not share direct transport")
	}

	// Exercise the non-chat direct path and verify its timeout follows HTTP.
	c.HTTP.Timeout = 7 * time.Second
	// directTr was already initialized, but directHTTP's timeout is read at creation.
	nonChat, err := c.clientForClass(acct, trafficInference, false)
	if err != nil {
		t.Fatal(err)
	}
	if nonChat.Timeout != 7*time.Second {
		t.Fatalf("direct non-chat timeout=%v want 7s", nonChat.Timeout)
	}
	if got, _ := json.Marshal(map[string]any{}); string(got) != "{}" {
		t.Fatal("unreachable")
	}
	// Ensure the transport URL parsing shape used by the proxy helper is valid.
	if _, err := url.Parse("http://127.0.0.1:1"); err != nil {
		t.Fatal(err)
	}
}

// Route-bound clients must honor configured per-client timers instead of
// falling back to hard-coded defaults.
func TestBoundRouteHonorsConfiguredTimeouts(t *testing.T) {
	resetTrafficState(t)
	ConfigureProxies(map[string]string{"route-a": "http://127.0.0.1:8080"})
	c := New()
	c.HeaderTimeout = 17 * time.Second
	c.HTTP.Timeout = 43 * time.Second
	a := &auth.Auth{AccessToken: "at", UID: "u1", ProxyName: "route-a"}
	chat, err := c.clientForClass(a, trafficInference, true)
	if err != nil {
		t.Fatal(err)
	}
	tr, ok := chat.Transport.(*http.Transport)
	if !ok || tr.ResponseHeaderTimeout != 17*time.Second {
		t.Fatalf("bound route chat header timeout=%v want 17s", tr.ResponseHeaderTimeout)
	}
	nonChat, err := c.clientForClass(a, trafficInference, false)
	if err != nil {
		t.Fatal(err)
	}
	if nonChat.Timeout != 43*time.Second {
		t.Fatalf("bound route non-chat timeout=%v want 43s", nonChat.Timeout)
	}

	// Per-client header timers must not bleed through the shared route transport.
	c1, c2 := New(), New()
	c1.HeaderTimeout = time.Second
	c2.HeaderTimeout = 9 * time.Second
	chat1, err := c1.clientForClass(a, trafficInference, true)
	if err != nil {
		t.Fatal(err)
	}
	chat2, err := c2.clientForClass(a, trafficInference, true)
	if err != nil {
		t.Fatal(err)
	}
	tr1, ok1 := chat1.Transport.(*http.Transport)
	tr2, ok2 := chat2.Transport.(*http.Transport)
	if !ok1 || !ok2 || tr1.ResponseHeaderTimeout != time.Second || tr2.ResponseHeaderTimeout != 9*time.Second {
		t.Fatalf("route timeout bleed: first=%v second=%v", tr1.ResponseHeaderTimeout, tr2.ResponseHeaderTimeout)
	}
}
