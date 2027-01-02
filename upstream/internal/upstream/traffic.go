package upstream

import (
	"context"
	"fmt"
	"net/http"
	"sync/atomic"
	"time"
)

// trafficClass 区分上游出站的两类流量。
//
//   - trafficInference：模型生成（聊天 / 图片 / 视频生成）请求。开启
//     upstream.inference_direct 后强制直连，忽略账号 proxy 绑定与进程级环境代理，
//     避免 SOCKS5 握手拖慢 TTFT；直连失败不回退代理。
//   - trafficAccount：账号任务/查询请求（签到、活跃上报、旅行、成长任务、token 刷新、
//     积分/账号信息、模型目录探测、web search、视频任务查询等）。始终沿用账号 proxy 绑定；
//     线路不可用或代理不可达时直接失败（fail-closed），不静默直连。
//
// 默认开关关闭时两类都走旧行为（全部使用账号绑定/环境代理），老部署升级零变化。
type trafficClass uint8

const (
	trafficAccount trafficClass = iota
	trafficInference
)

// inferenceDirect 是运行期开关（config: upstream.inference_direct /
// env: WB2A_INFERENCE_DIRECT）。用原子变量便于配置热重载无需重建 Client。
var inferenceDirect atomic.Bool

// ConfigureInferenceDirect 设置「推理直连」开关（默认 false = 全部沿用账号代理）。
func ConfigureInferenceDirect(on bool) {
	inferenceDirect.Store(on)
}

// InferenceDirectEnabled 报告当前是否开启推理直连。
func InferenceDirectEnabled() bool {
	return inferenceDirect.Load()
}

type inferenceRouteKey struct{}

// PinInferenceRoute snapshots the inference switch for one incoming request.
// Account tasks never read this value, including billing checks and video polls.
func PinInferenceRoute(ctx context.Context) (context.Context, bool) {
	direct := InferenceDirectEnabled()
	return context.WithValue(ctx, inferenceRouteKey{}, direct), direct
}

// newDirectTransport 构造无代理 Transport：Proxy 显式为 nil，因此既不会读取
// HTTP_PROXY/HTTPS_PROXY，也不会复用任何账号线路的连接池。
// 除 Proxy 外与 newTransport 的参数保持一致（TLS 握手超时、h2 开关、keepalive）。
func newDirectTransport() *http.Transport {
	tr := newTransport()
	tr.Proxy = nil
	return tr
}

func (c *Client) headerTimeout() time.Duration {
	if c.HeaderTimeout > 0 {
		return c.HeaderTimeout
	}
	if c.HTTP != nil && c.HTTP.Timeout > 0 {
		return c.HTTP.Timeout
	}
	return responseHeaderTimeout
}

// A route's underlying transport changes whenever the proxy table reloads.
// Never mutate a shared transport or clone a new connection pool per request.
type routeTimeout struct {
	base    *http.Transport
	timeout time.Duration
}

func (c *Client) routeTransport(name string) (*http.Transport, error) {
	base, err := TransportFor(name)
	if err != nil {
		return nil, err
	}
	target := c.headerTimeout()
	if base.ResponseHeaderTimeout == target {
		return base, nil
	}
	key := routeTimeout{base, target}
	routes.mu.Lock()
	defer routes.mu.Unlock()
	if name != DirectRouteName && routes.cache[name] != base {
		return nil, fmt.Errorf("出口线路已变更，请重试")
	}
	if tr := routes.timed[key]; tr != nil {
		return tr, nil
	}
	tr := base.Clone()
	tr.ResponseHeaderTimeout = target
	if routes.timed == nil {
		routes.timed = make(map[routeTimeout]*http.Transport)
	}
	routes.timed[key] = tr
	return tr, nil
}

// directClient 返回本 Client 复用的直连客户端（聊天无总时长上限；其余沿用
// HTTP 超时）。每个 Client 独立持有一份直连 Transport，和账号线路缓存、
// 默认共享 client 的连接池互不混用。首次请求时惰性创建，确保 main 已写入
// HeaderTimeout / HTTP.Timeout 等配置。
func (c *Client) directClient(chat bool) *http.Client {
	c.directMu.Lock()
	defer c.directMu.Unlock()
	if c.directTr == nil {
		c.directTr = newDirectTransport()
		c.directTr.ResponseHeaderTimeout = c.headerTimeout()
	}
	if chat {
		if c.directChat == nil {
			c.directChat = &http.Client{Timeout: 0, Transport: c.directTr}
		}
		return c.directChat
	}
	if c.directHTTP == nil {
		timeout := 120 * time.Second
		if c.HTTP != nil && c.HTTP.Timeout > 0 {
			timeout = c.HTTP.Timeout
		}
		c.directHTTP = &http.Client{Timeout: timeout, Transport: c.directTr}
	}
	return c.directHTTP
}
