package server

import (
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
	"workbuddy2api/internal/pool"
)

// withWafIPWindow 注入短 IP 级判定窗（生产恒 60s；测试用 200ms 加速窗口过期验证）。
func withWafIPWindow(t *testing.T, d time.Duration) {
	t.Helper()
	prev := wafIPWindow
	wafIPWindow = d
	t.Cleanup(func() { wafIPWindow = prev })
}

// TestWafIPGateMultiAccountTriggers 状态机单测：窗内两个不同号命中 → 激活；
// 单号反复命中（任意多次）不触发；激活期内 noteWaf 恒 true（不续期路径）。
func TestWafIPGateMultiAccountTriggers(t *testing.T) {
	withWafIPWindow(t, time.Minute)
	var g wafIPGate
	// 单号反复：永不激活（判定口径=不同 UID 数）。
	for n := 0; n < 10; n++ {
		if g.noteWaf("u1") {
			t.Fatalf("single account repeated hits must never trigger, iter=%d", n)
		}
	}
	if g.active() {
		t.Fatal("single account must not activate")
	}
	// 第二个不同号进入窗内即达阈值。
	if !g.noteWaf("u2") {
		t.Fatalf("threshold crossing call must activate and return true")
	}
	if !g.active() {
		t.Fatal("two distinct accounts within window must activate")
	}
	// 激活期内新命中恒 true（fail-fast 生效），不续期由下条测试验证。
	if !g.noteWaf("u3") {
		t.Fatal("hits during active window must report active")
	}
}

// TestWafIPGateWindowExpiry 窗口过期自然解除 + 激活不续期：
// 激活后（窗 150ms）等过期 → active=false；解除后需全新命中重新判定（旧账已清，
// 单号命中不残留触发）。
func TestWafIPGateWindowExpiry(t *testing.T) {
	withWafIPWindow(t, 150*time.Millisecond)
	var g wafIPGate
	g.noteWaf("u1")
	g.noteWaf("u2")
	if !g.active() {
		t.Fatal("must activate")
	}
	// 激活中段再命中：不改变解除时刻（不续期）——记录当前 until 供过期断言前校验
	// 该命中确实落在窗内（150ms 内必成立）。
	if !g.noteWaf("u3") {
		t.Fatal("mid-window hit must report active")
	}
	time.Sleep(200 * time.Millisecond) // 窗口过期
	if g.active() {
		t.Fatal("gate must deactivate after window expiry")
	}
	// 解除后单号命中：旧账已清（判定窗在激活时清空），不残留激活。
	if g.noteWaf("u4") {
		t.Fatal("post-expiry single hit must not re-activate (hits cleared on activation)")
	}
	if g.active() {
		t.Fatal("post-expiry single hit must leave gate inactive")
	}
}

func wafRequest(h *Handler) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/chat/completions", strings.NewReader(`{"model":"glm-5.2","messages":[]}`)))
	return rec
}

// 两个独立请求各遭一次拦截后才提示 IP 级故障。每个请求只允许一次派发。
func TestChatWafIPFailFastStopsRotation(t *testing.T) {
	withWafIPWindow(t, time.Minute)
	var calls atomic.Int64
	up := newFakeUpstream(t, func(authz string) (int, string, bool) {
		calls.Add(1)
		return 403, "", false // WAF 拦截：空 body
	})
	p := testPoolWith(
		&auth.Auth{UID: "u1", AccessToken: "at1", ExpiresAt: 9999999999},
		&auth.Auth{UID: "u2", AccessToken: "at2", ExpiresAt: 9999999999},
		&auth.Auth{UID: "u3", AccessToken: "at3", ExpiresAt: 9999999999},
	)
	p.SetCredits("u1", 3000)
	p.SetCredits("u2", 2000)
	p.SetCredits("u3", 1000)
	h := NewHandler(Config{Pool: p, Upstream: up})
	first := wafRequest(h)
	if first.Code != 503 || calls.Load() != 1 || h.wafIP.active() {
		t.Fatalf("first request: code=%d calls=%d ip=%t", first.Code, calls.Load(), h.wafIP.active())
	}
	rec := wafRequest(h)
	if n := calls.Load(); n != 2 {
		t.Fatalf("upstream calls=%d want 2 for two requests", n)
	}
	if rec.Code != 503 {
		t.Fatalf("code=%d want 503", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "waf ip-level block") {
		t.Errorf("empty-body 503 must carry readable local waf_ip text: %s", rec.Body)
	}
	// IP 级激活期间账号软冷却照常记账（协同不叠加）：两号均 soft_rate 冷却中。
	for _, uid := range []string{"u1", "u2"} {
		st, _ := p.Status(uid)
		if !st.Cooling || st.Disabled {
			t.Errorf("uid=%s must soft-cool without disable (IP state coexists, not stacks): %+v", uid, st)
		}
	}
	// u3 从未被调用：不冷却、可选。
	st3, _ := p.Status("u3")
	if st3.Cooling {
		t.Errorf("u3 must not be cooled (never called): %+v", st3)
	}
}

// TestChatWafIPBodyPassthroughWhenActive 激活期有上游原文时仍透传原文
// （5755fe3 优先级：原文优先于本地 waf_ip_blocked 文案，不编造）。
func TestChatWafIPBodyPassthroughWhenActive(t *testing.T) {
	withWafIPWindow(t, time.Minute)
	up := newFakeUpstream(t, func(authz string) (int, string, bool) {
		return 403, "Forbidden: request blocked by WAF", false
	})
	p := testPoolWith(
		&auth.Auth{UID: "u1", AccessToken: "at1", ExpiresAt: 9999999999},
		&auth.Auth{UID: "u2", AccessToken: "at2", ExpiresAt: 9999999999},
	)
	h := NewHandler(Config{Pool: p, Upstream: up})
	wafRequest(h)
	rec := wafRequest(h)
	if !h.wafIP.active() || !strings.Contains(rec.Body.String(), "Forbidden: request blocked by WAF") {
		t.Errorf("upstream body must passthrough even when IP-gate active: %s", rec.Body)
	}
}

// 即使尚未确认 IP 拦截，首次 WAF 403 也必须停止本次请求。
func TestChatWafSingleRefusalStopsRequest(t *testing.T) {
	withWafIPWindow(t, time.Minute)
	var calls atomic.Int64
	up := newFakeUpstream(t, func(authz string) (int, string, bool) {
		calls.Add(1)
		if authz == "Bearer at-bad" {
			return 403, "", false // 仅此号被 WAF 拦
		}
		return 200, sseOK, true
	})
	p := testPoolWith(
		&auth.Auth{UID: "bad", AccessToken: "at-bad", ExpiresAt: 9999999999},
		&auth.Auth{UID: "good", AccessToken: "at-good", ExpiresAt: 9999999999},
	)
	p.SetCredits("bad", 2000)
	p.SetCredits("good", 1000)
	h := NewHandler(Config{Pool: p, Upstream: up})
	rec := wafRequest(h)
	if rec.Code != 503 || h.wafIP.active() {
		t.Fatalf("code=%d body=%s want single-account WAF refusal", rec.Code, rec.Body)
	}
	if n := calls.Load(); n != 1 {
		t.Errorf("calls=%d want 1 (do not resend)", n)
	}
	// bad 号软冷却不受 IP 级状态影响（未触发）。
	st, _ := p.Status("bad")
	if !st.Cooling || st.CoolKind != "soft_rate" {
		t.Errorf("single-account WAF must soft-cool: %+v", st)
	}
}

// 窗口过期后再遭单号拦截，不再提示 IP 故障，仍然禁止重发。
func TestChatWafIPGateClearsAfterExpiry(t *testing.T) {
	withWafIPWindow(t, 150*time.Millisecond)
	// 阶段一：两个号全 403 → 激活（此时两个号已软冷却）。
	up := newFakeUpstream(t, func(authz string) (int, string, bool) {
		return 403, "", false
	})
	p := testPoolWith(
		&auth.Auth{UID: "u1", AccessToken: "at1", ExpiresAt: 9999999999},
		&auth.Auth{UID: "u2", AccessToken: "at2", ExpiresAt: 9999999999},
	)
	h := NewHandler(Config{Pool: p, Upstream: up})
	wafRequest(h)
	if rec := wafRequest(h); rec.Code != 503 || !h.wafIP.active() {
		t.Fatalf("stage1 code=%d want 503 with IP diagnostic", rec.Code)
	}
	// 等两个维度过期：IP 窗（150ms）+ 账号软冷却（wafCooldownBase 抖动下界 45s
	// 太长——直接 Cooldown 0 强制解除，聚焦 IP 窗语义）。
	time.Sleep(200 * time.Millisecond)
	p.Cooldown("u1", pool.CoolSoft, 0, "force expiry")
	p.Cooldown("u2", pool.CoolSoft, 0, "force expiry")
	rec2 := wafRequest(h)
	if rec2.Code != 503 || h.wafIP.active() || !strings.Contains(rec2.Body.String(), "waf_blocked") {
		t.Fatalf("stage2 code=%d body=%s want 503 without IP diagnostic", rec2.Code, rec2.Body)
	}
}

// TestChatWafIPSoftCooldownUnaffected 软冷却语义不受 IP 级状态影响的隔离回归：
// IP 级激活存在时，账号软冷却的时长/reason/softStreak 口径与既有 P0-1 完全一致
// （IP 状态不叠加冷却时长——两号均按 wafCooldownBase 抖动界
// [45s,75s] 冷却，无额外延长）。
func TestChatWafIPSoftCooldownUnaffected(t *testing.T) {
	withWafIPWindow(t, time.Minute)
	up := newFakeUpstream(t, func(authz string) (int, string, bool) {
		return 403, "", false
	})
	p := testPoolWith(
		&auth.Auth{UID: "u1", AccessToken: "at1", ExpiresAt: 9999999999},
		&auth.Auth{UID: "u2", AccessToken: "at2", ExpiresAt: 9999999999},
	)
	h := NewHandler(Config{Pool: p, Upstream: up})
	wafRequest(h)
	rec := wafRequest(h)
	if rec.Code != 503 || !h.wafIP.active() {
		t.Fatalf("code=%d want 503", rec.Code)
	}
	for _, uid := range []string{"u1", "u2"} {
		st, _ := p.Status(uid)
		if !st.Cooling || st.CoolKind != "soft_rate" {
			t.Fatalf("uid=%s must be in soft_rate cooldown: %+v", uid, st)
		}
		if st.SoftStreak != 1 {
			t.Errorf("uid=%s soft_streak=%d want 1 (one WAF hit each, no stacking)", uid, st.SoftStreak)
		}
		if d := time.Duration(st.CoolRemaining) * time.Second; d < 45*time.Second || d > 75*time.Second {
			t.Errorf("uid=%s cool=%v want in [45s,75s] (IP state must not extend account cooldown)", uid, d)
		}
		if !strings.Contains(st.Reason, "waf") {
			t.Errorf("uid=%s reason=%q want waf marker", uid, st.Reason)
		}
	}
}
