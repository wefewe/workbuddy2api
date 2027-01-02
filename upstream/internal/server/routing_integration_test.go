package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"workbuddy2api/internal/upstream"
)

func localRouteClient(t *testing.T, serve http.HandlerFunc) *upstream.Client {
	t.Helper()
	upstream.ConfigureInferenceDirect(false)
	upstream.ConfigureProxies(nil)
	srv := httptest.NewServer(serve)
	t.Cleanup(func() {
		srv.Close()
		upstream.ConfigureInferenceDirect(false)
		upstream.ConfigureProxies(nil)
	})
	c := upstream.New()
	c.ChatBaseCN, c.BillingBaseCN, c.AgentToolBaseOverride = srv.URL, srv.URL, srv.URL
	return c
}

func TestMissingRouteDoesNotFailOverToDefault(t *testing.T) {
	for _, tc := range []struct{ path, body string }{
		{policyChat, reserveChatBody}, {policyImage, policyImageBody}, {policyVideo, policyVideoBody}, {policySearch, reserveSearchBody},
	} {
		for _, floor := range []int64{0, 10} {
			t.Run(tc.path, func(t *testing.T) {
				var hits atomic.Int32
				c := localRouteClient(t, func(w http.ResponseWriter, r *http.Request) {
					hits.Add(1)
					w.WriteHeader(502)
				})
				upstream.ConfigureInferenceDirect(floor > 0)
				first, backup := reserveAuth("first", floor), reserveAuth("backup", 0)
				first.ProxyName, first.Priority = "missing-fixture", 5
				h := newSearchHandler(c, first, backup)
				defer h.cfg.Pool.Close()
				w := postWithReserve(h, tc.path, tc.body)
				if w.Code < 400 || hits.Load() != 0 || strings.Contains(w.Body.String(), first.ProxyName) {
					t.Fatalf("floor=%d status=%d default hits=%d body=%s", floor, w.Code, hits.Load(), w.Body)
				}
			})
		}
	}
}

func TestInferenceDoesNotResubmitAcrossRouteReload(t *testing.T) {
	for _, tc := range []struct{ path, body string }{
		{policyChat, reserveChatBody}, {policyImage, policyImageBody}, {policyVideo, policyVideoBody},
	} {
		t.Run(tc.path, func(t *testing.T) {
			var direct, proxied atomic.Int32
			c := localRouteClient(t, func(w http.ResponseWriter, r *http.Request) {
				direct.Add(1)
				upstream.ConfigureInferenceDirect(false)
				w.WriteHeader(502)
			})
			proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				proxied.Add(1)
				w.WriteHeader(502)
			}))
			defer proxy.Close()
			upstream.ConfigureProxies(map[string]string{"line": proxy.URL})
			upstream.ConfigureInferenceDirect(true)
			first, second := reserveAuth("first", 0), reserveAuth("second", 0)
			first.ProxyName, second.ProxyName = "line", "line"
			h := newSearchHandler(c, first, second)
			defer h.cfg.Pool.Close()
			w := postWithReserve(h, tc.path, tc.body)
			if w.Code < 400 || direct.Load() != 1 || proxied.Load() != 0 {
				t.Fatalf("status=%d direct=%d proxied=%d", w.Code, direct.Load(), proxied.Load())
			}
		})
	}
}

func TestDirectInferenceLeavesAccountSearchOnBoundProxy(t *testing.T) {
	var direct, searches atomic.Int32
	c := localRouteClient(t, func(w http.ResponseWriter, r *http.Request) {
		direct.Add(1)
		if !strings.HasSuffix(r.URL.Path, "/chat/completions") {
			t.Errorf("unexpected direct path %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, sseOK)
	})
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		searches.Add(1)
		if !strings.Contains(r.URL.Path, "search") {
			t.Errorf("unexpected bound path %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, searchOK)
	}))
	defer proxy.Close()
	upstream.ConfigureProxies(map[string]string{"line": proxy.URL})
	upstream.ConfigureInferenceDirect(true)
	first := reserveAuth("first", 0)
	first.ProxyName = "line"
	h := newSearchHandler(c, first)
	defer h.cfg.Pool.Close()
	res := postWithReserve(h, policyChat, reserveChatBody)
	search := postWithReserve(h, policySearch, reserveSearchBody)
	if res.Code != 200 || search.Code != 200 || direct.Load() != 1 || searches.Load() != 1 {
		t.Fatalf("chat=%d search=%d inference=%d bound=%d", res.Code, search.Code, direct.Load(), searches.Load())
	}
}

func TestSuccessWithoutCreditRestartsModelBackoff(t *testing.T) {
	for _, stream := range []bool{false, true} {
		c := newFakeUpstream(t, func(string) (int, string, bool) { return 200, sseOK, true })
		a := reserveAuth("limited", 0)
		h := newSearchHandler(c, a)
		p := h.cfg.Pool
		p.CooldownSoftForModel(a.UID, time.Millisecond, time.Time{}, "glm-5.2", "6004 model rate limit")
		time.Sleep(10 * time.Millisecond)
		body := reserveChatBody
		if stream {
			body = strings.Replace(body, "{", `{"stream":true,`, 1)
		}
		if res := postWithReserve(h, policyChat, body); res.Code != 200 {
			t.Fatalf("success fixture failed %d", res.Code)
		}
		p.CooldownSoftForModel(a.UID, time.Minute, time.Time{}, "glm-5.2", "6004 model rate limit")
		st, _ := p.Status(a.UID)
		if len(st.ModelCosts) != 0 || len(st.RateLimitedModels) != 1 || time.Until(st.RateLimitedModels[0].Until) > time.Minute {
			t.Errorf("stream=%t missing credit was treated as a failed or free sample: %+v", stream, st.RateLimitedModels)
		}
		p.Close()
	}
}

func TestMixedModelLimitDoesNotResubmit(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
		want   int
	}{
		{402, `{"code":6004,"accessToken":"fixture-marker"}`, 503},
		{400, `{"code":11102,"error":{"code":6004}}`, 429},
		{400, `{"code":11128,"msg":"channel verification failed","error":{"code":6004},"requestId":"fixture-marker"}`, 400},
		{200, `{"code":12153,"error":{"code":6004},"requestId":"fixture-marker"}`, 503},
		{429, `{"error":{"errorCode":6004,"retry_after":91,"accessToken":"fixture-marker"}}`, 429},
	} {
		hits := 0
		c := policyClient(func(*http.Request) *http.Response {
			hits++
			return policyReply(tc.status, tc.body, "")
		})
		first, second := reserveAuth("first", 0), reserveAuth("second", 0)
		first.Priority = 7
		h := newSearchHandler(c, first, second)
		h.cfg.Pool.SetAccountRouting("round_robin", "tier_fallback")
		res := postWithReserve(h, policyChat, reserveChatBody)
		st, _ := h.cfg.Pool.Status(first.UID)
		if res.Code != tc.want || hits != 1 || strings.Contains(res.Body.String(), "fixture-marker") ||
			(len(st.RateLimitedModels) > 0) != (tc.want == 429) || tc.status == 402 && !st.Cooling {
			t.Errorf("status=%d want=%d hits=%d model limits=%d body=%s", res.Code, tc.want, hits, len(st.RateLimitedModels), res.Body)
		}
		h.cfg.Pool.Close()
	}
}
