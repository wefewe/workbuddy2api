package main

// config.json 的 proxies 段热重载（issue #379）。
//
// 面板「设置 → 代理」把线路表写进上游 config.json；上游此前只在启动时
// ConfigureProxies 一次。于是「加线路 → 点测试（面板发出）→ 请求模型」这条最常见的
// 操作里，测试是通的、聊天却报错：线路名不在启动快照里，上游按设计明确失败
// （不静默直连），而错误路径几乎不留日志。重启容器能解决，但每改一次线路都要求
// 用户记得重启，不该是配置的默认成本。
//
// 与固定名册共用内容指纹轮询。每次只读取、验证一次配置，避免一次重载读取
// 到两个版本的内容，或漏掉同大小且保留时间戳的原子替换。

import (
	"log"

	"workbuddy2api/internal/pool"
	"workbuddy2api/internal/session"
	"workbuddy2api/internal/upstream"
)

// reloadProxyConfig 读一次配置并注入线路表；返回是否成功。
func reloadProxyConfig(path string) bool {
	cfg, err := Load(path)
	if err != nil {
		log.Print("WARN: 出口线路表热重载跳过，保留当前配置")
		return false
	}
	applyProxyRoutes(cfg)
	return true
}

func applyProxyRoutes(cfg *Config) {
	upstream.ConfigureProxies(cfg.Proxies)
	upstream.ConfigureInferenceDirect(cfg.Upstream.InferenceDirect)
	log.Printf("出口线路已更新，共 %d 条，推理直连=%t", len(upstream.RouteNames()), cfg.Upstream.InferenceDirect)
}

// applyAccountRouting injects the account routing strategy/affinity policy from
// config.json into the pool and session router (hot reloaded with the file).
func applyAccountRouting(cfg *Config, p *pool.Pool, sess *session.Router) {
	if p != nil {
		p.SetDispatchPolicy(cfg.Pool.SingleAccount, cfg.Pool.ActiveAccountLimit, cfg.AccountRoutingStrategy, cfg.AccountRoutingFailover)
	}
	if sess != nil {
		sess.SetPolicy(cfg.AccountRoutingAffinity, cfg.AccountRoutingTTL)
	}
	log.Printf("[account_routing] strategy=%s affinity=%t ttl=%s failover=%s",
		cfg.AccountRoutingStrategy, cfg.AccountRoutingAffinity, cfg.AccountRoutingTTL, cfg.AccountRoutingFailover)
}
