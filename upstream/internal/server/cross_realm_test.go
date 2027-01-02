package server

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
	"workbuddy2api/internal/pool"
	"workbuddy2api/internal/redisstore"
	"workbuddy2api/internal/session"
	"workbuddy2api/internal/upstream"
)

func newCrossRealmTestHandler(t *testing.T, mode string) (*Handler, *pool.Pool) {
	t.Helper()
	auth.SetGlobalEnabled(true)
	t.Cleanup(func() { auth.SetGlobalEnabled(true) })
	p := testPoolWith(
		&auth.Auth{UID: "u-cn", AccessToken: "at-cn", Domain: "www.codebuddy.cn", ExpiresAt: 9999999999},
		&auth.Auth{UID: "u-gl", AccessToken: "at-gl", Domain: "www.workbuddy.ai", ExpiresAt: 9999999999},
	)
	dynamicModelsCache.Lock()
	prevIDs := dynamicModelsCache.ids
	prevFetched := dynamicModelsCache.fetched
	dynamicModelsCache.ids = []upstream.ModelInfo{
		{ID: "deepseek-v4.1-flash"},
		{ID: "cn-only-model"},
	}
	dynamicModelsCache.fetched = time.Now()
	dynamicModelsCache.Unlock()
	t.Cleanup(func() {
		dynamicModelsCache.Lock()
		dynamicModelsCache.ids = prevIDs
		dynamicModelsCache.fetched = prevFetched
		dynamicModelsCache.Unlock()
	})

	up := &upstream.Client{
		HTTP: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if strings.Contains(r.URL.Host, "workbuddy.ai") || strings.Contains(r.URL.Host, "fake.global") {
				return &http.Response{
					StatusCode: 200,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(`{"data":{"models":[{"id":"deepseek-v4.1-flash"},{"id":"global-only-model"}]}}`)),
				}, nil
			}
			return &http.Response{StatusCode: 404, Body: io.NopCloser(strings.NewReader(""))}, nil
		})},
		ChatBaseGlobal:    "https://fake.global",
		BillingBaseGlobal: "https://fake.global",
		GlobalEnabled:     true,
	}
	h := NewHandler(Config{
		Pool:          p,
		Upstream:      up,
		GlobalEnabled: true,
		CrossRealm:    mode,
	})
	h.WarmCatalogs()
	return h, p
}

func TestResolveEffectiveModelCrossRealm(t *testing.T) {
	hOff, _ := newCrossRealmTestHandler(t, "off")
	if r, b, m := hOff.ResolveEffectiveModel("deepseek-v4.1-flash"); r != "cn" || b != "deepseek-v4.1-flash" || m != "" {
		t.Fatalf("off: got (%q,%q,%q)", r, b, m)
	}

	hMerge, p := newCrossRealmTestHandler(t, "merge")
	if r, b, m := hMerge.ResolveEffectiveModel("deepseek-v4.1-flash"); r != "" || b != "deepseek-v4.1-flash" || m != "merge" {
		t.Fatalf("merge both: got (%q,%q,%q)", r, b, m)
	}
	if r, b, m := hMerge.ResolveEffectiveModel("cn-only-model"); r != "cn" || b != "cn-only-model" || m != "" {
		t.Fatalf("merge cn-only: got (%q,%q,%q)", r, b, m)
	}
	if r, b, m := hMerge.ResolveEffectiveModel("global-only-model"); r != "global" || b != "global-only-model" || m != "" {
		t.Fatalf("merge global-only: got (%q,%q,%q)", r, b, m)
	}
	if r, b, m := hMerge.ResolveEffectiveModel("cn:deepseek-v4.1-flash"); r != "cn" || b != "deepseek-v4.1-flash" || m != "" {
		t.Fatalf("explicit cn: got (%q,%q,%q)", r, b, m)
	}
	if r, b, m := hMerge.ResolveEffectiveModel("global:deepseek-v4.1-flash"); r != "global" || b != "deepseek-v4.1-flash" || m != "" {
		t.Fatalf("explicit global: got (%q,%q,%q)", r, b, m)
	}
	// merge 模式下 CN 冷却时能选到 global 号
	p.CooldownSoftRate("u-cn", time.Minute, time.Time{}, "test")
	acct := hMerge.pickForEffectiveRealm(nil, "deepseek-v4.1-flash", "", "merge")
	if acct == nil || acct.UID != "u-gl" {
		t.Fatalf("merge fallback pick=%v want u-gl", acct)
	}
	p.Release("u-gl")

	hFirst, pFirst := newCrossRealmTestHandler(t, "cn_first")
	a1 := hFirst.pickForEffectiveRealm(nil, "deepseek-v4.1-flash", "", "cn_first")
	if a1 == nil || a1.UID != "u-cn" {
		t.Fatalf("cn_first pick=%v want u-cn", a1)
	}
	pFirst.Release("u-cn")
	pFirst.CooldownSoftRate("u-cn", time.Minute, time.Time{}, "test")
	a2 := hFirst.pickForEffectiveRealm(nil, "deepseek-v4.1-flash", "", "cn_first")
	if a2 == nil || a2.UID != "u-gl" {
		t.Fatalf("cn_first overflow pick=%v want u-gl", a2)
	}
	pFirst.Release("u-gl")
}

func TestCrossRealmStickyAndCNFirstReassignment(t *testing.T) {
	hFirst, pFirst := newCrossRealmTestHandler(t, "cn_first")
	sess := session.New(session.Config{
		TTL:        time.Minute,
		GCInterval: time.Minute,
		Store:      redisstore.Noop{},
		Available:  pFirst.AvailableUIDs,
		AvailableForModel: func(model string) []string {
			realm, bare, crossMode := hFirst.ResolveEffectiveModel(model)
			if crossMode == "cn_first" {
				if cn := pFirst.AvailableUIDsForModelRealm(bare, "cn"); len(cn) > 0 {
					return cn
				}
				return pFirst.AvailableUIDsForModelRealm(bare, "global")
			}
			return pFirst.AvailableUIDsForModelRealm(bare, realm)
		},
		PickForModel: func(model string, candidates []string) string {
			_, bare := resolveModel(model)
			return pFirst.WeightedPickAmong(candidates, bare)
		},
	})
	uid1, ok := sess.ResolveForModel("conv-1", "deepseek-v4.1-flash")
	if !ok || uid1 != "u-cn" {
		t.Fatalf("initial sticky=%q ok=%v want u-cn", uid1, ok)
	}
	// CN 账号进入软冷却后，sticky 重分配必须无缝溢出到 global
	pFirst.CooldownSoftRate("u-cn", time.Minute, time.Time{}, "test")
	uid2, ok := sess.ResolveForModel("conv-1", "deepseek-v4.1-flash")
	if !ok || uid2 != "u-gl" {
		t.Fatalf("reassigned sticky=%q ok=%v want u-gl", uid2, ok)
	}
	// 同请求内 tried 排除 CN 时，pickForEffectiveRealm 也必须跳过 CN 切到 global
	if acct := hFirst.pickForEffectiveRealm(map[string]bool{"u-cn": true}, "deepseek-v4.1-flash", "", "cn_first"); acct == nil || acct.UID != "u-gl" {
		t.Fatalf("tried-skip pick=%v want u-gl", acct)
	}
}

func TestCrossRealmHotPathDoesNotBlockOnSlowCatalog(t *testing.T) {
	auth.SetGlobalEnabled(true)
	t.Cleanup(func() { auth.SetGlobalEnabled(true) })
	p := testPoolWith(
		&auth.Auth{UID: "u-cn", AccessToken: "at-cn", Domain: "www.codebuddy.cn", ExpiresAt: 9999999999},
		&auth.Auth{UID: "u-gl", AccessToken: "at-gl", Domain: "www.workbuddy.ai", ExpiresAt: 9999999999},
	)
	slow := false
	releaseSlow := make(chan struct{})
	up := &upstream.Client{
		HTTP: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if slow {
				// Both probes share one gate. Only the test may close it.
				select {
				case <-releaseSlow:
				case <-time.After(800 * time.Millisecond):
				}
			}
			return &http.Response{
				StatusCode: 200,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"data":{"models":[{"id":"deepseek-v4.1-flash"}]}}`)),
			}, nil
		})},
		ChatBaseGlobal:    "https://fake.global",
		BillingBaseGlobal: "https://fake.global",
		GlobalEnabled:     true,
	}
	h := NewHandler(Config{
		Pool:          p,
		Upstream:      up,
		GlobalEnabled: true,
		CrossRealm:    "merge",
	})
	dynamicModelsCache.Lock()
	prevIDs := dynamicModelsCache.ids
	prevFetched := dynamicModelsCache.fetched
	dynamicModelsCache.ids = []upstream.ModelInfo{{ID: "deepseek-v4.1-flash"}}
	dynamicModelsCache.fetched = time.Now()
	dynamicModelsCache.Unlock()
	t.Cleanup(func() {
		dynamicModelsCache.Lock()
		dynamicModelsCache.ids = prevIDs
		dynamicModelsCache.fetched = prevFetched
		dynamicModelsCache.Unlock()
	})
	h.WarmCatalogs()

	// 让 CN 缓存过期并把上游置为慢响应：热路径必须立即使用旧快照返回，绝不等待慢探测
	dynamicModelsCache.Lock()
	dynamicModelsCache.fetched = time.Now().Add(-2 * time.Hour)
	dynamicModelsCache.Unlock()
	slow = true
	t.Cleanup(func() {
		close(releaseSlow)
		// Let the background refresh finish before restoring the cache.
		deadline := time.Now().Add(3 * time.Second)
		for h.cnCatalogRefreshing.Load() || h.glCatalogRefreshing.Load() {
			if time.Now().After(deadline) {
				t.Fatal("background catalog refresh did not finish")
			}
			time.Sleep(time.Millisecond)
		}
	})
	start := time.Now()
	r, b, m := h.ResolveEffectiveModel("deepseek-v4.1-flash")
	elapsed := time.Since(start)
	if r != "" || b != "deepseek-v4.1-flash" || m != "merge" {
		t.Fatalf("stale snapshot resolve=(%q,%q,%q)", r, b, m)
	}
	if elapsed > 100*time.Millisecond {
		t.Fatalf("hot path blocked for %v (>100ms)", elapsed)
	}
}

// TestCNFirstStickyKeepsGlobalOverflowBinding cn_first 溢出到 global 后，粘性会话
// 必须稳定命中该 global 账号；下一请求在 Handler 路径上直接用 sticky 校验
// 不再因静态 realm=cn 被误解绑。
func TestCNFirstStickyKeepsGlobalOverflowBinding(t *testing.T) {
	hFirst, pFirst := newCrossRealmTestHandler(t, "cn_first")
	store := newBindStore()
	sess := session.New(session.Config{
		TTL:        time.Minute,
		GCInterval: time.Minute,
		Store:      store,
		AvailableForModel: func(model string) []string {
			realm, bare, crossMode := hFirst.ResolveEffectiveModel(model)
			if crossMode == "cn_first" {
				if cn := pFirst.AvailableUIDsForModelRealm(bare, "cn"); len(cn) > 0 {
					return cn
				}
				return pFirst.AvailableUIDsForModelRealm(bare, "global")
			}
			return pFirst.AvailableUIDsForModelRealm(bare, realm)
		},
		PickForModel: func(model string, candidates []string) string {
			_, bare := ResolveModel(model)
			return pFirst.WeightedPickAmong(candidates, bare)
		},
	})
	hFirst.cfg.Session = sess
	// CN 冷却后，首绑应自动溢出到 global。
	pFirst.CooldownSoftRate("u-cn", time.Minute, time.Time{}, "test")
	uid, ok := sess.ResolveForModel("conv-global", "deepseek-v4.1-flash")
	if !ok || uid != "u-gl" {
		t.Fatalf("sticky overflow bind=%q ok=%v want u-gl", uid, ok)
	}
	// handler 的生效 realm 与粘性校验必须允许 global 账号命中而不解绑。
	if got := hFirst.stickyEffectiveRealm(nil, "deepseek-v4.1-flash", "", "cn_first"); got != "global" {
		t.Fatalf("stickyEffectiveRealm=%q want global when cn unavailable", got)
	}
	if acct := pFirst.PickByUIDForModelRealm("u-gl", "deepseek-v4.1-flash", "global"); acct == nil || acct.UID != "u-gl" {
		t.Fatalf("global sticky lookup failed: %+v", acct)
	}
	// 请求日志/绑定路径：同一会话再解析仍固定 global，不来回跳号。
	for i := 0; i < 3; i++ {
		got, ok := sess.ResolveForModel("conv-global", "deepseek-v4.1-flash")
		if !ok || got != "u-gl" {
			t.Fatalf("round %d sticky=%q ok=%v want u-gl", i, got, ok)
		}
	}
	// CN 恢复后，stickyEffectiveRealm 回到 cn（cn_first 优先）。
	pFirst.Cooldown("u-cn", pool.CoolSoft, 0, "test")
	if got := hFirst.stickyEffectiveRealm(nil, "deepseek-v4.1-flash", "", "cn_first"); got != "cn" {
		t.Fatalf("stickyEffectiveRealm=%q want cn after recovery", got)
	}
}
