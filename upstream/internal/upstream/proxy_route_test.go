package upstream

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"workbuddy2api/internal/auth"
)

// 账号级出口线路（issue #210）。
//
// 面板早就能给账号绑线路（auths/*.json 顶层 proxy 写线路名），但上游此前完全不读：
// 出站只有 ProxyFromEnvironment（进程级），于是「每个号一条出口」只是界面上看起来
// 生效，真正的对话流量还是全池共用宿主出口 IP。多号同 IP 正是平台最容易关联的特征。
func TestTransportForRoute(t *testing.T) {
	ConfigureProxies(map[string]string{
		"route-a": "socks5h://user:pass@a.example:1080",
		"route-b": "http://b.example:8080",
	})
	t.Cleanup(func() { ConfigureProxies(nil) })

	// 空名 = 默认（进程级环境代理），不是错误
	def, err := TransportFor("")
	if err != nil || def == nil {
		t.Fatalf("空线路名应返回默认 Transport：%v", err)
	}

	a, err := TransportFor("route-a")
	if err != nil {
		t.Fatalf("route-a: %v", err)
	}
	u, perr := a.Proxy(&http.Request{URL: &url.URL{Scheme: "https", Host: "api.example"}})
	if perr != nil || u == nil {
		t.Fatalf("route-a 没配置代理：%v", perr)
	}
	if u.Scheme != "socks5" {
		t.Errorf("socks5h 应归一成 socks5（Go 的 socks5 拨号本身远端解析），got %q", u.Scheme)
	}
	if u.Host != "a.example:1080" {
		t.Errorf("代理地址不对：%q", u.Host)
	}

	// 同一条线路必须复用同一个 Transport（连接池分开缓存，出口才不会串）
	again, _ := TransportFor("route-a")
	if again != a {
		t.Error("同一线路名两次取到不同 Transport —— 连接池会分裂，出口可能串")
	}
	b, _ := TransportFor("route-b")
	if b == a {
		t.Error("不同线路拿到了同一个 Transport —— 连接池共用会让 A 的空闲连接给 B 用，出口串")
	}
	if u2, _ := b.Proxy(&http.Request{URL: &url.URL{Scheme: "https", Host: "x"}}); u2 == nil || u2.Host != "b.example:8080" {
		t.Errorf("route-b 的代理不对：%v", u2)
	}
}

func TestTransportForUnknownRouteFails(t *testing.T) {
	ConfigureProxies(map[string]string{"route-a": "http://a.example:8080"})
	t.Cleanup(func() { ConfigureProxies(nil) })

	_, err := TransportFor("route-z")
	if err == nil {
		t.Fatal("未知线路必须报错 —— 静默直连会让用户以为已经隔离")
	}
	if !strings.Contains(err.Error(), "route-z") {
		t.Errorf("错误里要带线路名，便于对照 config.json：%v", err)
	}

	// 一条线路都没配时，错误要说清「上游没有线路表」而不是「未知线路」
	ConfigureProxies(nil)
	_, err = TransportFor("route-a")
	if err == nil || !strings.Contains(err.Error(), "proxies") {
		t.Errorf("空线路表时应提示去配 proxies 段：%v", err)
	}
}

func TestCacheRouteTransportAfterReload(t *testing.T) {
	const old = "http://old.example:80"
	const fresh = "http://new.example:80"
	ConfigureProxies(map[string]string{"route": old})
	t.Cleanup(func() { ConfigureProxies(nil) })
	// 模拟旧调用已读到地址、还没缓存时，另一个协程先重载了线路表。
	for _, table := range []map[string]string{nil, {"route": fresh}} {
		ConfigureProxies(table)
		if tr, err := cacheRouteTransport("route", old, newTransport()); err == nil || tr != nil {
			t.Fatal("旧线路已移除或更换地址，不能缓存过期的连接池")
		}
	}
	first, err := TransportFor("route")
	if err != nil || first == nil {
		t.Fatal("新配置应可加载")
	}
	again, err := cacheRouteTransport("route", fresh, newTransport())
	if err != nil || again != first {
		t.Fatal("并发创建连接池只应保留同一份")
	}
}

func TestInvalidRouteDoesNotExposeCredentials(t *testing.T) {
	ConfigureProxies(map[string]string{
		"port": "http://user:secret@host:badport",
		"host": "http://user:secret@:8080",
	})
	t.Cleanup(func() { ConfigureProxies(nil) })
	for _, name := range []string{"port", "host"} {
		if tr, err := TransportFor(name); err == nil || tr != nil || strings.Contains(err.Error(), "secret") {
			t.Fatalf("%s 地址非法，必须返回不含凭据的错误", name)
		}
	}
}

func TestTransportForRejectsBadAddress(t *testing.T) {
	ConfigureProxies(map[string]string{
		"bad-scheme": "ftp://x.example:21",
		"no-host":    "socks5://",
	})
	t.Cleanup(func() { ConfigureProxies(nil) })
	for name := range map[string]bool{"bad-scheme": true, "no-host": true} {
		if _, err := TransportFor(name); err == nil {
			t.Errorf("%s 应报错（地址非法）", name)
		}
	}
}

func TestClientForUsesAccountRoute(t *testing.T) {
	ConfigureProxies(map[string]string{"route-a": "http://a.example:8080"})
	t.Cleanup(func() { ConfigureProxies(nil) })

	c := New()
	// 没绑线路 → 复用原 client（行为一字不变）
	plain, err := c.clientFor(&auth.Auth{UID: "u1"}, false)
	if err != nil || plain != c.HTTP {
		t.Fatalf("未绑线路应沿用共享 client：%v", err)
	}
	// 绑了线路 → 换 Transport，且代理指向该线路
	bound, err := c.clientFor(&auth.Auth{UID: "u2", ProxyName: "route-a"}, false)
	if err != nil {
		t.Fatalf("绑线路取 client 失败：%v", err)
	}
	tr, ok := bound.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("Transport 类型不对：%T", bound.Transport)
	}
	u, _ := tr.Proxy(&http.Request{URL: &url.URL{Scheme: "https", Host: "api"}})
	if u == nil || u.Host != "a.example:8080" {
		t.Errorf("绑定的线路没生效：%v", u)
	}
	// 未知线路 → 明确报错（且错误里带账号标签，排障时知道是哪个号）
	if _, err := c.clientFor(&auth.Auth{UID: "u3", Nickname: "坏号", ProxyName: "nope"}, true); err == nil {
		t.Error("未知线路必须报错")
	}
}
