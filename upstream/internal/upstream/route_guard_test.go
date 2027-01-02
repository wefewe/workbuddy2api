package upstream

import (
	"context"
	"net/http"
	"sync"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
)

func TestPinnedInferenceRouteIndependentOfAccountTraffic(t *testing.T) {
	resetTrafficState(t)
	c := New()
	a := &auth.Auth{UID: "one", ProxyName: "missing"}
	proxied, _ := PinInferenceRoute(context.Background())
	ConfigureInferenceDirect(true)
	direct, _ := PinInferenceRoute(context.Background())
	if client, err := c.clientForContext(proxied, a, trafficInference, true); err == nil || client != nil {
		t.Fatal("unbound direct fallback after reload")
	}
	ConfigureInferenceDirect(false)
	if client, err := c.clientForContext(direct, a, trafficInference, true); err != nil || client.Transport.(*http.Transport).Proxy != nil {
		t.Fatal("in-flight route changed")
	}
	if client, err := c.clientForContext(direct, a, trafficAccount, false); err == nil || client != nil {
		t.Fatal("billing followed inference route")
	}
}

func TestRouteCacheConcurrentReload(t *testing.T) {
	resetTrafficState(t)
	c := New()
	a := &auth.Auth{UID: "one", ProxyName: "line"}
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 80; i++ {
				if client, err := c.clientFor(a, false); err == nil {
					tr := client.Transport.(*http.Transport)
					if tr.Proxy == nil || tr.ResponseHeaderTimeout != c.HTTP.Timeout {
						t.Errorf("invalid transport")
						return
					}
				}
			}
		}()
	}
	for i := 0; i < 40; i++ {
		ConfigureProxies(map[string]string{"line": "http://127.0.0.1:8080"})
		ConfigureProxies(nil)
	}
	wg.Wait()
	if _, err := c.clientFor(a, false); err == nil {
		t.Fatal("stale transport survived route removal")
	}
}

func TestModelLimitCannotOverrideRefusal(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
		want   ErrKind
	}{
		{402, `{"code":6004}`, ErrHardCredit},
		{400, `{"code":11102,"error":{"code":6004}}`, ErrSoftRate},
		{400, `{"code":6004,"message":"service info not found"}`, ErrSoftRate},
		{200, `{"code":12153,"data":{"code":6004}}`, ErrSessionDead},
		{403, `{"code":11140,"message":"abnormal activity","data":{"code":6004}}`, ErrAccountRestricted},
		{400, `{"code":11128,"msg":"channel verification failed","error":{"errorCode":6004}}`, ErrAccountFault},
		{429, `{"code":14018,"error":{"code":6004}}`, ErrHardCredit},
		{200, `{"code":14018,"error":{"code":6004}}`, ErrHardCredit},
		{200, `{"code":429,"error":{"errorCode":6004}}`, ErrSoftRate},
		{400, `{"error":{"errorCode":6004,"message":"quota exceeded"}}`, ErrSoftRate},
	} {
		ue := HTTPError(tc.status, nil, tc.body)
		if ue == nil || ue.Kind != tc.want || !ue.StopsReplay() {
			t.Errorf("%d %s got %v want %v and no replay", tc.status, tc.body, ue, tc.want)
		}
	}
	if err := HTTPError(400, nil, `{"code":99999,"error":{"code":6004}}`); !err.StopsReplay() {
		t.Fatal("ambiguous rate limit must never trigger a replay")
	}
	if IsModelRateLimit(`{"code":14003,"data":{"code":6004}}`) {
		t.Fatal("conflicting data must not narrow a general rate limit")
	}
}

func TestBoundConnectionPoolReuseAndInvalidation(t *testing.T) {
	resetTrafficState(t)
	c := New()
	c.HeaderTimeout = 27 * time.Second
	a := &auth.Auth{UID: "a", ProxyName: "bound"}
	ConfigureProxies(map[string]string{"bound": "http://127.0.0.1:8011"})
	chat, err := c.clientForClass(a, trafficInference, true)
	if err != nil {
		t.Fatal(err)
	}
	bill, err := c.clientFor(a, false)
	if err != nil {
		t.Fatal(err)
	}
	if chat.Transport != bill.Transport || chat.Transport.(*http.Transport).ResponseHeaderTimeout != c.HeaderTimeout {
		t.Error("same client and route lost their configured pool")
	}
	ConfigureProxies(map[string]string{"bound": "http://127.0.0.1:8012"})
	changed, err := c.clientFor(a, false)
	if err != nil || changed.Transport == bill.Transport {
		t.Fatal("cached route survived a proxy change")
	}
	ConfigureProxies(nil)
	if acct, err := c.clientFor(a, false); err == nil || acct != nil {
		t.Fatal("removed route fell back to a cached connection")
	}
}
