package scheduler

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"workbuddy2api/internal/auth"
	"workbuddy2api/internal/pool"
	"workbuddy2api/internal/upstream"
)

// TestGlobalAccountCheckinRefreshesCreditsWithoutTravel：
// 2026-12-16 官方 WorkBuddy AI 5.12.5 国际版桌面端抓包确认：
// POST https://www.workbuddy.ai/v2/billing/meter/daily-checkin → 200 code=0（+25 积分）。
// 因此 global 账号与 CN 一样参与签到，并在签到后刷新余额；旅行仍只服务 CN。
func TestGlobalAccountCheckinRefreshesCreditsWithoutTravel(t *testing.T) {
	fastTravel(t)
	fastActivity(t)

	var calls, checkinCalls, resourceCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/billing/meter/checkin-activity-status":
			w.Write([]byte(openCheckinActivity))
		case "/v2/billing/meter/daily-checkin":
			checkinCalls.Add(1)
			if r.Method != http.MethodPost {
				t.Errorf("global checkin method=%s want POST", r.Method)
			}
			_, _ = io.WriteString(w, `{"code":0,"msg":"OK","data":{}}`)
		case "/billing/meter/get-user-resource-summary":
			resourceCalls.Add(1)
			_, _ = io.WriteString(w, `{"code":0,"data":{"Response":{"Data":{"Accounts":[{"CycleCapacitySize":1000,"CycleCapacityRemain":100,"CycleCapacityUsed":0}]}}}}`)
		default:
			http.Error(w, "unexpected path: "+r.URL.Path, http.StatusNotFound)
		}
	}))
	defer srv.Close()

	p := pool.New("")
	p.Add(&auth.Auth{UID: "g1", AccessToken: "at", RefreshToken: "rt", ExpiresAt: 9999999999,
		Domain: "www.workbuddy.ai"})
	up := &upstream.Client{HTTP: srv.Client(), ChatBaseCN: srv.URL, BillingBaseCN: srv.URL, ChatBaseGlobal: srv.URL, BillingBaseGlobal: srv.URL, GlobalEnabled: true}
	s := New(Config{Pool: p, Upstream: up})

	out, err := s.CheckinAll()
	if err != nil {
		t.Fatalf("CheckinAll err=%v", err)
	}
	if len(out) != 1 || out[0].Status != CheckinOK {
		t.Fatalf("out=%+v want one CheckinOK", out)
	}
	if out[0].Credits == nil || *out[0].Credits != 100 {
		t.Errorf("credits=%v want 100 after checkin balance refresh", out[0].Credits)
	}
	if checkinCalls.Load() != 1 || resourceCalls.Load() != 1 || calls.Load() != 3 {
		t.Errorf("calls checkin=%d resource=%d total=%d want 1/1/3", checkinCalls.Load(), resourceCalls.Load(), calls.Load())
	}

	// 签到放开不等于旅行放开：global 仍在 RunTravelNow 中被跳过。
	before := calls.Load()
	s.RunTravelNow()
	if calls.Load() != before {
		t.Errorf("global travel issued %d unexpected upstream calls", calls.Load()-before)
	}
}

// TestGlobalAccountAlreadyCheckinOutcome：国际版重复签到返回英文 10001 时，
// 仍按幂等成功记为 already，并继续刷新余额。
func TestGlobalAccountAlreadyCheckinOutcome(t *testing.T) {
	fastTravel(t)
	fastActivity(t)

	var calls, checkinCalls, resourceCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/billing/meter/checkin-activity-status":
			w.Write([]byte(openCheckinActivity))
		case "/v2/billing/meter/daily-checkin":
			checkinCalls.Add(1)
			_, _ = io.WriteString(w, `{"code":10001,"msg":"Already checked in today"}`)
		case "/billing/meter/get-user-resource-summary":
			resourceCalls.Add(1)
			_, _ = io.WriteString(w, `{"code":0,"data":{"Response":{"Data":{"Accounts":[{"CycleCapacitySize":1000,"CycleCapacityRemain":100,"CycleCapacityUsed":0}]}}}}`)
		default:
			http.Error(w, "unexpected path: "+r.URL.Path, http.StatusNotFound)
		}
	}))
	defer srv.Close()

	p := pool.New("")
	p.Add(&auth.Auth{UID: "g1", AccessToken: "at", RefreshToken: "rt", ExpiresAt: 9999999999,
		Domain: "www.workbuddy.ai"})
	up := &upstream.Client{HTTP: srv.Client(), ChatBaseCN: srv.URL, BillingBaseCN: srv.URL, ChatBaseGlobal: srv.URL, BillingBaseGlobal: srv.URL, GlobalEnabled: true}
	s := New(Config{Pool: p, Upstream: up})

	out, err := s.CheckinAll()
	if err != nil {
		t.Fatalf("err=%v", err)
	}
	if len(out) != 1 || out[0].UID != "g1" {
		t.Fatalf("out=%+v want 1 row for g1", out)
	}
	if out[0].Status != CheckinAlready {
		t.Errorf("status=%q want already", out[0].Status)
	}
	if out[0].Detail != "" {
		t.Errorf("already 不应回填 detail, got=%q", out[0].Detail)
	}
	if out[0].Credits == nil || *out[0].Credits != 100 {
		t.Errorf("credits=%v want 100", out[0].Credits)
	}
	if checkinCalls.Load() != 1 || resourceCalls.Load() != 1 || calls.Load() != 3 {
		t.Errorf("calls checkin=%d resource=%d total=%d want 1/1/3", checkinCalls.Load(), resourceCalls.Load(), calls.Load())
	}
}

// TestGlobalAndCNMixedPoolServed 混池：activity **两类都上报**（global 不再跳过，
// PR #45 实测 workbuddy.ai /v2/report code=0 OK）；travel 仍只服务 CN（global 跳过）。
// 一次 fake upstream 同时统计两类账号真正打到的请求——区隔"放行"不是池空。
func TestGlobalAndCNMixedPoolServed(t *testing.T) {
	fastTravel(t)
	fastActivity(t)

	stub := &reportStub{} // /v2/report 统计 + X-User-Id 判定
	growth := &travelStub{buddy: "null"}
	// 合并 growth/billing 端点：activity 的 report + travel 的 buddy 都要能被两类账号打到。
	both := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v2/report" {
			stub.handler().ServeHTTP(w, r)
			return
		}
		growth.handler().ServeHTTP(w, r)
	}))
	defer both.Close()

	p := pool.New("")
	p.Add(&auth.Auth{UID: "cn1", AccessToken: "at", RefreshToken: "rt", ExpiresAt: 9999999999})
	p.Add(&auth.Auth{UID: "g1", AccessToken: "at", RefreshToken: "rt", ExpiresAt: 9999999999,
		Domain: "www.workbuddy.ai"})
	up := &upstream.Client{HTTP: both.Client(), ChatBaseCN: both.URL, BillingBaseCN: both.URL,
		ChatBaseGlobal: both.URL, BillingBaseGlobal: both.URL, GlobalEnabled: true}
	s := New(Config{Pool: p, Upstream: up, ActivityReportCount: 1})

	s.RunActivityNow()
	// CN + global 各上报一次（global 不再跳过）。
	if n := stub.calls.Load(); n != 2 {
		t.Errorf("activity report calls=%d want 2（CN + global 各 1）", n)
	}
	if growth.infoCalls.Load() != 0 {
		t.Error("活跃任务不能顺带查询或领养 Buddy")
	}

	s.RunTravelNow()
	if n := growth.infoCalls.Load(); n != 1 {
		t.Errorf("travel buddy-info=%d want 1（仅 CN 账号旅行）", n)
	}
}

// TestRunActivityNowReportsGlobalAccounts 核心验收：global 账号的 report 上报**不再跳过**
// （PR #45 实测国际版 /v2/report 在 workbuddy.ai 上 code=0 OK）。fake upstream 断言
// global 账号真的发出 /v2/report 请求；且按 realm 路由到 global billing base。
func TestRunActivityNowReportsGlobalAccounts(t *testing.T) {
	fastActivity(t)

	var globalCalls, cnCalls atomic.Int32
	reportOK := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v2/report" {
			t.Errorf("path=%s want /v2/report", r.URL.Path)
		}
		w.Write([]byte(`{"code":0,"msg":"OK"}`))
	})
	globalSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/activity/growth/streak" {
			w.Write([]byte(`{"code":0,"data":{"streak":{"days":1}}}`))
			return
		}
		globalCalls.Add(1)
		reportOK.ServeHTTP(w, r)
	}))
	defer globalSrv.Close()
	cnSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cnCalls.Add(1)
		reportOK.ServeHTTP(w, r)
	}))
	defer cnSrv.Close()

	p := pool.New("")
	// 纯 global 池：若 report 仍被 IsGlobal() 跳过，globalSrv 计数保持 0。
	p.Add(&auth.Auth{UID: "g1", AccessToken: "at", RefreshToken: "rt", ExpiresAt: 9999999999,
		Domain: "www.workbuddy.ai"})
	up := &upstream.Client{HTTP: globalSrv.Client(), ChatBaseCN: cnSrv.URL, BillingBaseCN: cnSrv.URL,
		ChatBaseGlobal: globalSrv.URL, BillingBaseGlobal: globalSrv.URL, GlobalEnabled: true}
	s := New(Config{Pool: p, Upstream: up, ActivityReportCount: 1})

	s.RunActivityNow()

	if n := globalCalls.Load(); n != 1 {
		t.Errorf("global account report calls=%d want 1（global 上报不再跳过）", n)
	}
	if n := cnCalls.Load(); n != 0 {
		t.Errorf("global account 不应打到 CN base: cn_calls=%d", n)
	}
}

// TestRunActivityGlobalDoesNotAdoptBuddy issue #264：global 任务中心没有
// first_buddy / chat_5，活跃上报后不应再尝试 buddy/info → buddy/first。
func TestRunActivityGlobalDoesNotAdoptBuddy(t *testing.T) {
	fastActivity(t)

	var buddyCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v2/report":
			w.Write([]byte(`{"code":0,"msg":"OK"}`))
		case strings.Contains(r.URL.Path, "/activity/growth/buddy/"):
			buddyCalls.Add(1)
			w.Write([]byte(`{"code":0,"msg":"ok","data":{}}`))
		default:
			w.Write([]byte(`{"code":0,"msg":"ok","data":{}}`))
		}
	}))
	defer srv.Close()

	p := pool.New("")
	p.Add(&auth.Auth{UID: "g1", AccessToken: "at", RefreshToken: "rt", ExpiresAt: 9999999999,
		Domain: "www.workbuddy.ai"})
	up := &upstream.Client{HTTP: srv.Client(), ChatBaseCN: srv.URL, BillingBaseCN: srv.URL,
		ChatBaseGlobal: srv.URL, BillingBaseGlobal: srv.URL, GlobalEnabled: true}
	s := New(Config{Pool: p, Upstream: up, ActivityReportCount: 1})

	s.RunActivityNow()

	if n := buddyCalls.Load(); n != 0 {
		t.Errorf("global account buddy calls=%d want 0（国际版没有领养任务）", n)
	}
}

// TestRunActivityNowGlobalReportFailWarnsButOthersProceed global report 失败（如上游
// 不认 /v2/report）→ 记 WARN 不影响其他账号：同一趟里 CN 账号照常上报。
func TestRunActivityNowGlobalReportFailWarnsButOthersProceed(t *testing.T) {
	fastActivity(t)

	var cnCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/report":
			uid := r.Header.Get("X-User-Id")
			if uid == "g1" {
				http.Error(w, "no such report endpoint on global", 404)
				return
			}
			cnCalls.Add(1)
			w.Write([]byte(`{"code":0,"msg":"OK"}`))
		default:
			http.Error(w, "not found", 404)
		}
	}))
	defer srv.Close()

	p := pool.New("")
	p.Add(&auth.Auth{UID: "g1", AccessToken: "at", RefreshToken: "rt", ExpiresAt: 9999999999,
		Domain: "www.workbuddy.ai"})
	p.Add(&auth.Auth{UID: "cn1", AccessToken: "at", RefreshToken: "rt", ExpiresAt: 9999999999})
	up := &upstream.Client{HTTP: srv.Client(), ChatBaseCN: srv.URL, BillingBaseCN: srv.URL, ChatBaseGlobal: srv.URL, BillingBaseGlobal: srv.URL, GlobalEnabled: true}
	s := New(Config{Pool: p, Upstream: up, ActivityReportCount: 1})

	s.RunActivityNow() // 不应 panic，g1 的 report 失败只记 WARN

	if n := cnCalls.Load(); n != 1 {
		t.Errorf("CN account report calls=%d want 1（global 失败不影响 CN）", n)
	}
}

// TestRunKeepaliveStillRefreshesGlobal keepalive 不拦 global：token refresh 端点
// 对 global 存在，刷新调用照发。
func TestRunKeepaliveStillRefreshesGlobal(t *testing.T) {
	f := &fakeUpstream{}
	srv := f.server()
	defer srv.Close()

	p := pool.New("")
	a := &auth.Auth{UID: "g1", AccessToken: "old", RefreshToken: "rt", ExpiresAt: 1,
		Domain: "www.workbuddy.ai"}
	p.Add(a)

	up := &upstream.Client{HTTP: srv.Client(), GlobalEnabled: true, ChatBaseGlobal: srv.URL, BillingBaseGlobal: srv.URL}
	s := New(Config{Pool: p, Upstream: up})
	s.RunKeepaliveNow()
	if f.refreshCalls.Load() != 1 {
		t.Errorf("global keepalive refresh calls=%d want 1（keepalive 不拦 global）", f.refreshCalls.Load())
	}
	if a.AccessToken != "new" {
		t.Errorf("global token 未刷新: %s", a.AccessToken)
	}
}
