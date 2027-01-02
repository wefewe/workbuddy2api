package main

import (
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"workbuddy2api/internal/pool"
	"workbuddy2api/internal/upstream"
)

// issue #379：面板改 config.json 的 proxies 段后，上游不重启也要能解析新线路；
// 解析失败时保留旧表。
func TestReloadProxyConfig(t *testing.T) {
	t.Setenv("WB2A_PROXIES", "")
	upstream.ConfigureProxies(nil)
	t.Cleanup(func() { upstream.ConfigureProxies(nil) })

	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	write(`{"proxies":{"route-a":"socks5h://user:pass@a.example:1080"}}`)
	if !reloadProxyConfig(path) {
		t.Fatal("首次热重载失败")
	}
	if names := upstream.RouteNames(); len(names) != 1 || names[0] != "route-a" {
		t.Fatalf("线路表不对：%v", names)
	}
	tr, err := upstream.TransportFor("route-a")
	if err != nil {
		t.Fatal(err)
	}
	u, err := tr.Proxy(&http.Request{URL: &url.URL{Scheme: "https", Host: "api.example"}})
	if err != nil || u == nil || u.Host != "a.example:1080" {
		t.Fatalf("route-a 代理不对：%v %v", u, err)
	}

	// 改地址：必须重建 transport，不能复用旧代理连接池。
	write(`{"proxies":{"route-a":"http://b.example:8080"}}`)
	if !reloadProxyConfig(path) {
		t.Fatal("第二次热重载失败")
	}
	tr2, err := upstream.TransportFor("route-a")
	if err != nil {
		t.Fatal(err)
	}
	u2, err := tr2.Proxy(&http.Request{URL: &url.URL{Scheme: "https", Host: "api.example"}})
	if err != nil || u2 == nil || u2.Host != "b.example:8080" {
		t.Fatalf("改地址后代理没更新：%v %v", u2, err)
	}

	// 坏配置：返回失败，旧线路仍在（不能把正在服务的表清空）。
	write(`{"proxies":`)
	if reloadProxyConfig(path) {
		t.Fatal("坏配置应返回 false")
	}
	if names := upstream.RouteNames(); len(names) != 1 || names[0] != "route-a" {
		t.Fatalf("坏配置把旧线路表清空了：%v", names)
	}
}

// 面板在权重非 100 / 停用线路时会写对象形；上游必须也能读，否则整份配置解析失败。
func TestProxyTableAcceptsObjectAndString(t *testing.T) {
	var cfg struct {
		Proxies ProxyTable `json:"proxies"`
	}
	raw := `{"proxies":{"a":"http://a.example:8080",` +
		`"b":{"url":"socks5h://user:pass@b.example:1080","weight":30},` +
		`"off":{"url":"http://off.example:8080","enabled":false}}}`
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		t.Fatalf("对象形线路表解析失败：%v", err)
	}
	if got := cfg.Proxies["a"]; got != "http://a.example:8080" {
		t.Errorf("字符串形地址不对：%q", got)
	}
	if got := cfg.Proxies["b"]; got != "socks5h://user:pass@b.example:1080" {
		t.Error("对象形地址不对")
	}
	if _, ok := cfg.Proxies["off"]; ok {
		t.Error("停用的线路仍被加载")
	}
}

func TestReloadLastRouteDisabledAndRestored(t *testing.T) {
	t.Setenv("WB2A_PROXIES", "")
	t.Cleanup(func() { upstream.ConfigureProxies(nil) })
	path := filepath.Join(t.TempDir(), "config.json")
	load := func(value string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(`{"proxies":{"only":`+value+`}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if !reloadProxyConfig(path) {
			t.Fatal("重载失败")
		}
	}
	checkDisabled := func() {
		t.Helper()
		if len(upstream.RouteNames()) != 0 {
			t.Fatal("最后一条线路已停用，应清空线路表")
		}
		if tr, err := upstream.TransportFor("only"); err == nil || tr != nil {
			t.Fatal("绑定停用线路不得沿用旧连接或改为直连")
		}
	}
	load(`"http://original.example:8080"`)
	first, err := upstream.TransportFor("only")
	if err != nil || first == nil {
		t.Fatal("新线路不可用")
	}
	load(`{"url":"http://original.example:8080","enabled":false}`)
	checkDisabled()
	load(`{"url":"http://new.example:8080","enabled":true}`)
	restored, err := upstream.TransportFor("only")
	if err != nil || restored == nil || restored == first {
		t.Fatal("重新启用时应创建新连接池")
	}
	t.Setenv("WB2A_PROXIES", `{"only":{"url":"http://env.example:8080","enabled":false}}`)
	load(`"http://original.example:8080"`)
	checkDisabled()
}

func TestInvalidProxyConfigHidesAddress(t *testing.T) {
	t.Setenv("WB2A_PROXIES", "")
	path := filepath.Join(t.TempDir(), "config.json")
	for _, value := range []string{
		`{"url":"http://user:secret@host:badport"}`,
		`{"url":"http://user:secret@"}`,
		`{"url":"http://user:secret@host","enabled":"false"}`,
	} {
		cfg := `{"proxies":{"ok":"http://ok.example:80","broken":` + value + `}}`
		if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil || strings.Contains(err.Error(), "secret") {
			t.Fatal("无效配置应返回不含代理凭据的错误")
		}
	}
}

func TestPanelProxyTemplatesDoNotPreventStartup(t *testing.T) {
	t.Setenv("WB2A_PROXIES", "")
	t.Cleanup(func() { upstream.ConfigureProxies(nil) })
	path := filepath.Join(t.TempDir(), "config.json")
	cfg := `{"proxies":{
		"legacy":"socks5://demo_{account}:secret@gw.example:10000",
		"encoded":{"url":"socks5://demo_%7baccount%7D:secret@gw.example:10000","weight":30},
		"normal":"http://user:pw%7Baccount%7D@ok.example:80"
	}}`
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if !reloadProxyConfig(path) || strings.Join(upstream.RouteNames(), ",") != "normal" {
		t.Fatal("模板不能影响普通线路加载，也不能误判密码里的字面值")
	}
	for _, name := range []string{"legacy", "encoded"} {
		if tr, err := upstream.TransportFor(name); err == nil || tr != nil {
			t.Fatalf("上游不能直接使用模板线路 %s 或回落直连", name)
		}
	}
}

func TestProxyReloadAlsoAppliesAccountRouting(t *testing.T) {
	t.Setenv("WB2A_PROXIES", "")
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{"account_routing":{"strategy":"priority_fill","affinity":false,"affinity_ttl_seconds":60,"failover":"fail_closed"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if !reloadProxyConfig(path) {
		t.Fatal("reload failed")
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	p := pool.New("")
	defer p.Close()
	applyAccountRouting(cfg, p, nil)
	strategy, failover := p.AccountRouting()
	if strategy != "priority_fill" || failover != "fail_closed" {
		t.Fatalf("policy not applied: %s/%s", strategy, failover)
	}
}

func TestReloadProxyConfigHotUpdatesInferenceDirect(t *testing.T) {
	t.Setenv("WB2A_PROXIES", "")
	t.Setenv("WB2A_INFERENCE_DIRECT", "")
	upstream.ConfigureInferenceDirect(false)
	t.Cleanup(func() {
		upstream.ConfigureProxies(nil)
		upstream.ConfigureInferenceDirect(false)
	})
	path := filepath.Join(t.TempDir(), "config.json")
	write := func(body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if !reloadProxyConfig(path) {
			t.Fatalf("reload failed for %s", body)
		}
	}
	write(`{"proxies":{"route-a":"http://a.example:80"},"upstream":{"inference_direct":true}}`)
	if !upstream.InferenceDirectEnabled() {
		t.Fatal("hot reload did not enable inference direct")
	}
	write(`{"proxies":{"route-a":"http://a.example:80"},"upstream":{"inference_direct":false}}`)
	if upstream.InferenceDirectEnabled() {
		t.Fatal("hot reload did not disable inference direct")
	}
	// Malformed reload must keep the previous switch and routes.
	write(`{"proxies":{"route-a":"http://a.example:80"},"upstream":{"inference_direct":true}}`)
	if err := os.WriteFile(path, []byte(`{"upstream":`), 0o600); err != nil {
		t.Fatal(err)
	}
	if reloadProxyConfig(path) {
		t.Fatal("broken config must not reload")
	}
	if !upstream.InferenceDirectEnabled() {
		t.Fatal("failed reload must keep old inference_direct state")
	}
}
