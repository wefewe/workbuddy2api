package scheduler

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"workbuddy2api/internal/auth"
	"workbuddy2api/internal/pool"
	"workbuddy2api/internal/upstream"
)

func TestRegionToggleIsolatesScheduledRequests(t *testing.T) {
	auth.SetGlobalEnabled(false)
	t.Cleanup(func() { auth.SetGlobalEnabled(true) })
	var cnCalls, globalCalls atomic.Int32
	cn := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		cnCalls.Add(1)
	}))
	defer cn.Close()
	gl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		globalCalls.Add(1)
		if r.URL.Path != "/v2/plugin/auth/token/refresh" {
			t.Errorf("unexpected task request %s", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"code":0,"data":{"accessToken":"new","refreshToken":"new-rt","expiresIn":3600}}`))
	}))
	defer gl.Close()
	g := &auth.Auth{UID: "global", Domain: "www.workbuddy.ai", AccessToken: "old", RefreshToken: "rt", ExpiresAt: 1}
	p := pool.New("")
	p.Add(g)
	up := &upstream.Client{HTTP: gl.Client(), GlobalEnabled: true, ChatBaseGlobal: gl.URL, BillingBaseGlobal: gl.URL, ChatBaseCN: cn.URL, BillingBaseCN: cn.URL}
	s := New(Config{Pool: p, Upstream: up})
	out, err := s.CheckinAll()
	s.RunActivityNow()
	s.RunKeepaliveNow()
	if err != nil || len(out) != 1 || out[0].Status != CheckinSkipped || out[0].Detail != "account region unavailable" ||
		cnCalls.Load() != 0 || globalCalls.Load() != 0 {
		t.Fatalf("inactive region not skipped: %+v err=%v domestic=%d international=%d", out, err, cnCalls.Load(), globalCalls.Load())
	}
	auth.SetGlobalEnabled(true)
	s.RunKeepaliveNow()
	if g.AccessTokenValue() != "new" || globalCalls.Load() != 1 || cnCalls.Load() != 0 {
		t.Fatal("reenabled international account did not refresh in its own region")
	}
	p.Add(&auth.Auth{UID: "cn", AccessToken: "cn-session", FilePath: "workbuddy-cn.json"})
	p.Add(&auth.Auth{UID: "other", AccessToken: "global-session", Domain: "www.workbuddy.ai", FilePath: "workbuddy-global.json"})
	for _, enabled := range []bool{true, false} {
		auth.SetGlobalEnabled(enabled)
		if files := s.taskAccountFiles(); len(files) != 1 || files[0] != "workbuddy-cn.json" {
			t.Fatalf("domestic-only scripts received wrong target list %v", files)
		}
	}
}
