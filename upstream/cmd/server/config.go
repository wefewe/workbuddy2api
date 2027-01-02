// config.go 加载 JSON 配置 + 环境变量覆盖。
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"workbuddy2api/internal/config"
	"workbuddy2api/internal/prompt"
	"workbuddy2api/internal/upstream"
)

// Config 顶层配置。
type Config struct {
	Listen    string `json:"listen"`     // ":7863"
	APIKey    string `json:"api_key"`    // 空 = 不鉴权
	AuthDir   string `json:"auth_dir"`   // ./auths
	StateFile string `json:"state_file"` // ./data/state.json

	// Proxies 账号级出口线路表：线路名 → 代理地址（http / https / socks5 / socks5h）。
	//
	// 面板会给账号绑一条线路（auths/*.json 顶层 `proxy` 写的是**线路名**），这个名字
	// 在这里解析成地址；线路名查不到时上游**明确报错、不静默直连**（静默直连等于
	// 「以为隔离了其实没隔离」，见 upstream.TransportFor）。
	Proxies ProxyTable `json:"proxies"`

	// ReasoningAsContent 思考通道兜底（issue #135）：国际版 deepseek 思考模式下
	// 答案只出现在 reasoning_content、content 恒空，只看 content 的客户端会看到
	// 空回复。开启后，**整轮既无正文也无工具调用**时把思考原文同时作为 content
	// 下发；正常轮次零改动。
	//
	// 默认 true（空回复比重复更难接受）。代价：同时渲染两个字段的客户端会把同一
	// 段话显示两遍 —— 遇到就设 `"reasoning_as_content": false`，或环境变量
	// WB2A_REASONING_AS_CONTENT=0。指针类型用于区分「没写」与「显式 false」。
	ReasoningAsContent *bool `json:"reasoning_as_content"`

	Server struct{} `json:"server"` // 已退役段：max_body_mb 移除后无字段；旧配置该段下任意键因 JSON 未知字段而自然忽略

	Cooldown struct {
		// hard_credit / err_threshold / err_cooldown 三个历史键已退役：
		// 硬冷却固定为次日 04:00（CooldownUntilTomorrow4AM），连续错误语义并入熔断器。
		// 旧 config 中的这些键因 JSON 未知字段而自然忽略，不报错。
		SoftRate string `json:"soft_rate"` // "600s"，软限流冷却基数
		// SoftRateMax 软冷却指数退避的封顶，默认 "2h"。
		// 空值回落默认，非法值报错（处理风格同 soft_rate）。
		SoftRateMax string `json:"soft_rate_max"` // "2h"
		// CreditExhausted 积分耗尽后的冷却时长（如 "10m"）。空 = 旧行为：硬冷却到次日 04:00
		// （等签到恢复）。配了就只退出这一小段，到期回到候选池（issue #78）。
		CreditExhausted string `json:"credit_exhausted"`
	} `json:"cooldown"`

	Schedule config.Schedule `json:"schedule"`

	// Admin 运维管理端点开关（issue #138/#118）。默认**关闭**：管理能力默认不暴露，
	// 避免「开了网关就等于开了账号管理面」。开启后
	// /admin/accounts/{uid}/{disable,enable,revive} 可用；鉴权与 /status 同源
	// （withAuth + 同一个 api_key，不另立管理密钥）。
	Admin struct {
		Enabled bool `json:"enabled"` // 默认 false
	} `json:"admin"`

	Global struct {
		// Enabled global realm 路由开关。缺省 true：Realm() 正常把 realm=global/
		// domain=workbuddy.ai 的账号判为 global 并路由 global base/路径。
		// 显式 "enabled": false 关闭（逃生门，纯 CN 锁定：即便 auth 写了 realm=global
		// 也不路由，auth.Realm() 双保险的第一道闸）。纯 CN 部署行为不变：CN 账号
		// 恒判 cn，global base 只在 realm=global 的账号上被使用。
		Enabled bool `json:"enabled"`
		// ChatBase / BillingBase 国际版上游 base 覆盖；空 = 回落内置默认
		// https://www.workbuddy.ai（D5，internal/upstream.defaultGlobalBase）。
		ChatBase    string `json:"chat_base"`
		BillingBase string `json:"billing_base"`
	} `json:"global"`

	// Models 模型访问控制。裸名作用于两域，cn:/global: 只作用于对应域。
	Models struct {
		Hidden  []string `json:"hidden"`  // 黑名单：列表隐藏 + 点名拒绝
		Allowed []string `json:"allowed"` // 白名单：空=不启用；非空时仅允许列表内模型
	} `json:"models"`

	Upstream struct {
		// TimeoutSeconds 短 RPC（refresh/checkin/balance/FetchModels）总时长上限，默认 120。
		TimeoutSeconds int `json:"timeout_seconds"`
		// HeaderTimeoutSeconds 聊天 SSE 首字节前（响应头）上限；<=0 回落 TimeoutSeconds。
		HeaderTimeoutSeconds int `json:"header_timeout_seconds"`
		// IdleTimeoutSeconds 聊天 SSE 流中空闲上限（活跃吐数据续命不掐）；<=0 回落默认 300。
		IdleTimeoutSeconds int `json:"idle_timeout_seconds"`
		// UserAgent 出站 User-Agent 显式覆盖（非空时全路径生效，优先于 ua_style）。
		// 全部出站请求生效：chat/refresh/checkin/balance/report/travel/FetchModels。
		// issue #42 深挖：官网「使用端」列基于出站请求 UA 的服务端归因，官方 WorkBuddy
		// 桌面 UA 为单段 `WorkBuddy/<version>`。默认值已对齐官方桌面端，用户仍可配完全
		// 自定义值改写。
		UserAgent string `json:"user_agent"`
		// UAStyle 默认 UA 形态："desktop"（缺省）= 官方桌面端单段式
		// `WorkBuddy/<ver>`（global 为 `WorkBuddy AI/<ver>`）；"cli" = 官方 CLI
		// 三段式 `WorkBuddy/<ver> <platform>/<ver> CLI/<cliVer>`（issue #497）。
		// 仅影响默认 UA；显式 user_agent 仍最高优先，billing/checkin 恒单段。
		UAStyle string `json:"ua_style"`
		// ClientVersion WorkBuddy 客户端版本段（出站 UA 的 `WorkBuddy/<ver>` 与白名单
		// 头组 X-IDE-Version 的取值）。空 = 内置默认（对齐官方 5.11.3 分发包）；
		// 显式配置（如升级后的桌面包版本）则随配置走。
		ClientVersion string `json:"client_version"`
		// CliVersion 出站 UA 中 `CLI/<ver>` 段的版本。空 = 内置默认（对齐官方内置 CLI
		// 2.63.2）；仅在 ua_style=cli 时使用，显式配置则随配置走。
		CliVersion string `json:"cli_version"`

		// DeviceToken 设备风控 Token（X-Device-Token 头）全局兜底。
		// 容器内无桌面端 Turing SDK，这是把外部生成的 token 注入的入口；空 = 不注入。
		// 每号覆盖优先级：auths 文件 device_token > 本全局值 > DeviceTokenFile（文件兜底）。
		DeviceToken string `json:"device_token"`
		// DeviceTokenFile 宿主落盘的 device token 文件路径（可选，空 = 不读文件）。
		// 读取频率限 5 分钟一次缓存，>1KB 或读失败则忽略（优雅降级不注入）。
		DeviceTokenFile string `json:"device_token_file"`
		// ClientName 用量归属头 X-Product/X-IDE-Name/X-IDE-Type 的取值。
		// 空（缺省）= "WorkBuddy"：伪造官方桌面端指纹（X-IDE-* 四头 + X-Agent-Purpose，
		// 上游用量归因不再出现 client/agentPurpose 为空的网关特征）。
		// 显式配 "SaaS" 还原旧行为（仅 X-Product="SaaS"，不设 X-IDE-*）。
		ClientName string `json:"client_name"`
		// PassthroughIP 是否透传客户端 IP（X-Forwarded-For/X-Real-IP 首段）给上游。
		// 缺省 false（反代安全边界：不把内网/代理 IP 暴露给上游）；true 才透传。
		PassthroughIP bool `json:"passthrough_ip"`
		// GzipBody chat 请求体超过阈值时用 gzip 压缩后再发上游（issue #297）。
		// 缺省 true：服务器出口带宽窄时（实测 1Mbps）3MB 上下文可省 20s+ 首字节；
		// 小于阈值（64KB）的请求不压缩，短对话零开销。排障可显式配 false。
		GzipBody bool `json:"gzip_body"`
		// HTTP2 出站启用 HTTP/2（issue #392）。默认 false：现行 HTTP/1.1 路径经过
		// 长流/代理/WAF 验证；开启前请确认 SSE 长流与线路代理在目标网络可用。
		HTTP2 bool `json:"http2"`
		// DeviceHeaders 账号级稳定设备头开关（issue #516）："hub"（默认）注入
		// X-Machine-ID / X-Session-ID；"off" 完全不注入，用于 A/B 排查风控。
		DeviceHeaders string `json:"device_headers"`
		// InferenceDirect 推理流量直连开关（默认 false，旧行为：全部走账号绑定代理）。
		// true 时模型生成请求（聊天/图片/视频）强制直连，忽略账号 proxy 绑定与进程级
		// HTTP_PROXY/HTTPS_PROXY；账号任务/查询仍走账号线路且代理失败 fail-closed。
		InferenceDirect bool `json:"inference_direct"`
	} `json:"upstream"`

	Features struct {
		// SanitizeBlacklistFingerprints 出站请求体黑名单指纹脱敏（默认 true；false 完全还原）。
		SanitizeBlacklistFingerprints bool `json:"sanitize_blacklist_fingerprints"`
		// SanitizeExtraFeatures 运行期追加的特征预检串：任一命中即进入净化。
		// 上游黑名单是逐词扩充的（GUI 句 → workspace root → 后续还会加），
		// 放配置里就不必为每个新词重编译镜像；空 = 只用内置静态表。
		SanitizeExtraFeatures []string `json:"sanitize_extra_features"`
		// SanitizeExtraRewrites 运行期追加的逐字替换对，格式 [["原串","替换串"], …]。
		// 只做精确替换（大小写敏感），与 sanitize_extra_features 配套使用：
		// 通常把新增词先加进 features 保证进入净化分支，再加进 rewrites 做实际改写。
		SanitizeExtraRewrites [][2]string `json:"sanitize_extra_rewrites"`
	} `json:"features"`

	Prompt promptConfig `json:"prompt"`

	// PromptText 解析后的系统提示词文本（custom/append 模式使用）。
	PromptText string `json:"-"`

	Upstash struct {
		URL   string `json:"url"`   // 空 = 纯内存模式；支持完整 rediss:// URL 或 https://xxx.upstash.io host
		Token string `json:"token"` // url 非完整连接串时用于组装 rediss://default:<token>@<host>:6379
	} `json:"upstash"`

	Pool struct {
		// 大上下文请求的逐请求轮换（本地增强，默认关闭）：只有
		// large_request_cooldown > 0 时才生效。请求体 ≥ large_request_bytes 时放弃
		// 会话粘性、按请求换号，并在窗口内不再复用同号。前缀缓存按账号存放，轮换会让
		// 长上下文的缓存整段失效，所以默认 "0s"（关闭），风控现场再显式打开。
		LargeRequestBytes    int    `json:"large_request_bytes"`    // 默认 2097152（2 MiB）；<=0 关闭
		LargeRequestCooldown string `json:"large_request_cooldown"` // 默认 "0s"（关闭）；>0 才启用轮换
		// 大请求预算（推荐策略）：滑动窗口内某号承接的大请求达到该条数后，下一条大请求
		// 不再给它（会话迁移到别的号），窗口滑过后自动恢复。默认 6；<=0 关闭预算机制。
		// 与 large_request_cooldown 互斥：预算 > 0 时走预算，否则按 cooldown 走逐请求轮换。
		LargeRequestBudget int `json:"large_request_budget"`
		// LargeRequestBudgetWindow 预算的滑动窗口，默认 "120s"。
		LargeRequestBudgetWindow string `json:"large_request_budget_window"`
		SingleAccount            bool   `json:"single_account"`       // 每个版本固定一个接单账号，默认关，支持热加载
		ActiveAccountLimit       int    `json:"active_account_limit"` // 每个版本固定接单人数上限，0 关闭，单账号模式优先
		CrossRealm               string `json:"cross_realm"`          // 跨域负载均衡："off"（默认）/ "merge" / "cn_first"
		CreditFloor              int64  `json:"credit_floor"`         // 保底积分（issue #364）：低于该值的账号只作最后候选，0 = 关闭
		MaxInFlight              int    `json:"max_in_flight"`        // 单账号最大在途请求数，0 = 不限
		MaxInFlightGlobal        int    `json:"max_in_flight_global"` // global 域单账号在途上限（WAF 403 风控分档），0 = 回落 max_in_flight
		BreakerThreshold         int    `json:"breaker_threshold"`    // 连续失败次数触发熔断，默认 3
		BreakerCooldown          string `json:"breaker_cooldown"`     // 基础熔断时长，默认 "30m"
		BreakerCooldownMax       string `json:"breaker_cooldown_max"` // 指数退避封顶，默认 "6h"
		// 连败降权（issue #114「累计错误率高/连续失败 N 次的账号移出候选池一段时间」）：
		// ErrClient/传输层这类「不罚号」失败连续计数，达阈临时出池。与冷却/熔断
		// 并存取更长者不叠加。默认 5 次 / 10m。
		DegradeThreshold   int     `json:"degrade_threshold"`    // 连败次数触发降权，默认 5
		DegradeCooldown    string  `json:"degrade_cooldown"`     // 降权时长（固定，非指数退避），默认 "10m"
		DegradeCooldownMax string  `json:"degrade_cooldown_max"` // 降权时长的上限钳制，默认 "2h"（仅当 cooldown 超该值才钳制）
		IdleWeightPerHour  float64 `json:"idle_weight_per_hour"` // 闲置补偿：每小时未用 +0.5 权重
		IdleWeightMax      float64 `json:"idle_weight_max"`      // 闲置补偿封顶，默认 5.0
		// ExpiringSoon 快过期积分窗口（如 "168h"=7天）：签到查余额时，到期时间在此窗口内
		// 的积分被标记为"快过期"，选号优先消耗（issue:积分过期）。空/0 = 禁用分桶。
		ExpiringSoon string `json:"expiring_soon"`
		// ExpiringFirst 仅在首次分配时优先消耗最早到期的积分。默认关闭。
		ExpiringFirst bool `json:"expiring_first"`
		// CostExploreInterval costTier 条件探索窗口（issue #136 方案 a′）：tier 0
		// 垄断层存在且 tier 1 有成员时，距上次探索 ≥ 窗口则本次 pick 生效层切
		// tier 1-only（探索=搭车改道，零新增上游请求；成功即毕业，失败走既有
		// 错误策略）。默认 "30m"（≤48 次/天/模型）；"0" 关停（完全回到现状行为）；
		// 空值回落默认。
		CostExploreInterval string `json:"cost_explore_interval"`
	} `json:"pool"`

	SessionSticky struct {
		Enabled    bool   `json:"enabled"`     // 默认 true
		TTL        string `json:"ttl"`         // 会话绑定 TTL，默认 "30m"
		GCInterval string `json:"gc_interval"` // 会话 GC 周期，默认 "5m"
	} `json:"session_sticky"`

	// AccountRouting 账号路由编排网关策略（面板 settings.account_routing 镜像；
	// 旧 config 缺省段时按 tier_fallback + 加权轮询 + 30m 亲和，与升级前一致）。
	AccountRouting struct {
		Strategy           string `json:"strategy"`             // round_robin / weighted_round_robin / priority_fill
		Affinity           *bool  `json:"affinity"`             // 缺省 true
		AffinityTTLSeconds *int   `json:"affinity_ttl_seconds"` // 缺省沿用 session_sticky.ttl，0 停用
		Failover           string `json:"failover"`             // tier_fallback / fail_closed
	} `json:"account_routing"`

	// 解析后
	SoftRateDur                 time.Duration `json:"-"`
	SoftRateMaxDur              time.Duration `json:"-"`
	CreditExhaustedDur          time.Duration `json:"-"`
	BreakerCooldownDur          time.Duration `json:"-"`
	BreakerCooldownMaxD         time.Duration `json:"-"`
	DegradeCooldownDur          time.Duration `json:"-"`
	DegradeCooldownMaxD         time.Duration `json:"-"`
	SessionTTL                  time.Duration `json:"-"`
	AccountRoutingStrategy      string        `json:"-"`
	AccountRoutingAffinity      bool          `json:"-"`
	AccountRoutingTTL           time.Duration `json:"-"`
	AccountRoutingFailover      string        `json:"-"`
	LargeRequestCooldownDur     time.Duration `json:"-"`
	LargeRequestBudgetWindowDur time.Duration `json:"-"`
	SessionGCInterval           time.Duration `json:"-"`
	ExpiringSoonDur             time.Duration `json:"-"`
	// CostExploreIntervalDur 解析后的 costTier 探索窗口（issue #136）；0 = 关停。
	CostExploreIntervalDur time.Duration `json:"-"`
}

// Default 默认配置。
func Default() *Config {
	c := &Config{
		Listen:    ":7863",
		APIKey:    "",
		AuthDir:   "./auths",
		StateFile: "./data/state.json",
	}
	c.Cooldown.SoftRate = "600s"
	c.Cooldown.SoftRateMax = "2h"
	// 排程段默认值由 internal/config 集中维护（cmd/server 与 cmd/activity 共用，
	// 消除 issue #49 的默认值漂移）。
	c.Schedule = config.DefaultSchedule()
	c.Upstream.TimeoutSeconds = 120
	// HeaderTimeoutSeconds/IdleTimeoutSeconds 默认 0（未设置态），回落见 normalize()。
	c.Upstream.HeaderTimeoutSeconds = 0
	c.Upstream.IdleTimeoutSeconds = 0
	// Global.Enabled 缺省 true（纯 CN 行为不变：CN 账号恒判 cn，global base 不被使用）；
	// ChatBase/BillingBase 缺省空（回落内置默认）。
	c.Global.Enabled = true
	// 出站指纹默认伪造官方 WorkBuddy 桌面端：UA 单段式 + X-IDE-* 头组
	// （upstream.Client 的 attributionClientName 空值也回落 WorkBuddy，双保险）；
	// 显式 client_name="SaaS" 还原旧行为。
	c.Upstream.ClientName = "WorkBuddy"
	// UA 形态默认 desktop（官方桌面端单段式）；显式 "cli" 才回退三段式。
	c.Upstream.UAStyle = "desktop"
	// 大请求体压缩默认开：省的是本机出口带宽（issue #297 实测 1Mbps 出口下 3MB 差 20s+）。
	c.Upstream.GzipBody = true
	c.Upstream.DeviceHeaders = "hub"
	c.Features.SanitizeBlacklistFingerprints = true
	reasoningFallback := true
	c.ReasoningAsContent = &reasoningFallback
	c.Prompt.Mode = "passthrough" // 缺省 passthrough：默认透传客户端原始 system；显式配置 custom 仍可覆盖回替换
	c.Pool.MaxInFlight = 3
	// MaxInFlightGlobal 缺省 2：global 域 WAF 风控更紧，压低单号并发（WAF 403
	// 修复 P1-1）；0/负数 normalize 回落。显式 0 需配 -1 之外的方式关闭分档
	// ——这里约定 0 = 未设置回落默认 2（与 max_in_flight 的 0=不限语义不同，
	// 分档键的 0 没有合理语义，回退分档默认最稳）。
	c.Pool.MaxInFlightGlobal = 2
	c.Pool.BreakerThreshold = 3
	c.Pool.BreakerCooldown = "30m"
	c.Pool.BreakerCooldownMax = "6h"
	c.Pool.DegradeThreshold = 5
	c.Pool.DegradeCooldown = "10m"
	c.Pool.DegradeCooldownMax = "2h"
	c.Pool.IdleWeightPerHour = 0.5
	c.Pool.IdleWeightMax = 5.0
	c.Pool.ExpiringSoon = "168h" // 快过期窗口默认 7 天：官方活动奖励积分多在两周内过期
	// costTier 探索默认 30m（issue #136：垄断破除 + 搭车改道零新增请求）；"0" 关停。
	c.Pool.CostExploreInterval = "30m"
	c.SessionSticky.Enabled = true
	c.SessionSticky.TTL = "30m"
	c.SessionSticky.GCInterval = "5m"
	c.AccountRouting.Strategy = "weighted_round_robin"
	c.AccountRouting.Affinity = nil
	c.AccountRouting.Failover = "tier_fallback"
	return c
}

// Load 从文件读，再用 WB2A_* env 覆盖。
func Load(path string) (*Config, error) {
	if path == "" {
		return decodeConfig(nil)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	return decodeConfig(raw)
}

// decodeConfig 让启动和热加载验证同一份文件内容。nil 表示纯默认值加环境变量。
func decodeConfig(raw []byte) (*Config, error) {
	c := Default()
	if raw != nil {
		if err := json.Unmarshal(raw, c); err != nil {
			return nil, fmt.Errorf("parse config: %w", err)
		}
		if err := validatePoolFlags(raw); err != nil {
			return nil, err
		}
		if err := validatePromptShape(raw, "config"); err != nil {
			return nil, err
		}
	}
	if err := applyEnv(c); err != nil {
		return nil, err
	}
	if err := c.normalize(); err != nil {
		return nil, err
	}
	return c, nil
}

func applyEnv(c *Config) error {
	if v := os.Getenv("WB2A_LISTEN"); v != "" {
		c.Listen = v
	}
	if v := os.Getenv("WB2A_API_KEY"); v != "" {
		c.APIKey = v
	}
	if v := os.Getenv("WB2A_AUTH_DIR"); v != "" {
		c.AuthDir = v
	}
	if v := os.Getenv("WB2A_STATE_FILE"); v != "" {
		c.StateFile = v
	}
	if v := os.Getenv("WB2A_SOFT_RATE"); v != "" {
		c.Cooldown.SoftRate = v
	}
	if v := os.Getenv("WB2A_SOFT_RATE_MAX"); v != "" {
		c.Cooldown.SoftRateMax = v
	}
	if v := os.Getenv("WB2A_CREDIT_EXHAUSTED"); v != "" {
		c.Cooldown.CreditExhausted = v
	}
	if v := strings.TrimSpace(os.Getenv("WB2A_REASONING_AS_CONTENT")); v != "" {
		on := !(v == "0" || strings.EqualFold(v, "false") || strings.EqualFold(v, "off"))
		c.ReasoningAsContent = &on
	}
	if v := strings.TrimSpace(os.Getenv("WB2A_PROXIES")); v != "" {
		var table ProxyTable
		if err := json.Unmarshal([]byte(v), &table); err == nil {
			c.Proxies = table
		}
	}
	if v := os.Getenv("WB2A_TIMEOUT_SECONDS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			c.Upstream.TimeoutSeconds = n
		}
	}
	if v := os.Getenv("WB2A_HEADER_TIMEOUT_SECONDS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			c.Upstream.HeaderTimeoutSeconds = n
		}
	}
	if v := os.Getenv("WB2A_IDLE_TIMEOUT_SECONDS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			c.Upstream.IdleTimeoutSeconds = n
		}
	}
	if v := os.Getenv("WB2A_USER_AGENT"); v != "" {
		c.Upstream.UserAgent = v
	}
	if v := os.Getenv("WB2A_UA_STYLE"); v != "" {
		c.Upstream.UAStyle = v
	}
	if v := os.Getenv("WB2A_DEVICE_TOKEN"); v != "" {
		c.Upstream.DeviceToken = v
	}
	if v := os.Getenv("WB2A_DEVICE_TOKEN_FILE"); v != "" {
		c.Upstream.DeviceTokenFile = v
	}
	if v := os.Getenv("WB2A_CLIENT_NAME"); v != "" {
		c.Upstream.ClientName = v
	}
	if v := os.Getenv("WB2A_CLIENT_VERSION"); v != "" {
		c.Upstream.ClientVersion = v
	}
	if v := os.Getenv("WB2A_CLI_VERSION"); v != "" {
		c.Upstream.CliVersion = v
	}
	if v := os.Getenv("WB2A_PASSTHROUGH_IP"); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			c.Upstream.PassthroughIP = b
		}
	}
	if v := os.Getenv("WB2A_GZIP_BODY"); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			c.Upstream.GzipBody = b
		}
	}
	if v := os.Getenv("WB2A_HTTP2"); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			c.Upstream.HTTP2 = b
		}
	}
	if v := strings.TrimSpace(os.Getenv("WB2A_DEVICE_HEADERS")); v != "" {
		c.Upstream.DeviceHeaders = v
	}
	if v := strings.TrimSpace(os.Getenv("WB2A_INFERENCE_DIRECT")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("WB2A_INFERENCE_DIRECT must be a boolean")
		}
		c.Upstream.InferenceDirect = b
	}
	if v := os.Getenv("WB2A_SANITIZE_FINGERPRINTS"); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			c.Features.SanitizeBlacklistFingerprints = b
		}
	}
	if v := os.Getenv("WB2A_PROMPT_MODE"); v != "" {
		c.Prompt.Mode = v
	}
	if v := os.Getenv("WB2A_PROMPT_FILE"); v != "" {
		c.Prompt.File = v
	}
	if v := strings.TrimSpace(os.Getenv("WB2A_CROSS_REALM")); v != "" {
		c.Pool.CrossRealm = v
	}
	if v := os.Getenv("WB2A_EXPIRING_SOON"); v != "" {
		c.Pool.ExpiringSoon = v
	}
	if v := os.Getenv("WB2A_ADMIN_ENABLED"); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			c.Admin.Enabled = b
		}
	}
	return nil
}

func (c *Config) normalize() error {
	var err error
	if c.SoftRateDur, err = time.ParseDuration(c.Cooldown.SoftRate); err != nil {
		return fmt.Errorf("cooldown.soft_rate: %w", err)
	}
	// 空值回落默认 2h（Default() 已置值；此兜底覆盖显式 "" 与 Default() 被绕过的场景）。
	if c.Cooldown.SoftRateMax == "" {
		c.Cooldown.SoftRateMax = "2h"
	}
	if c.SoftRateMaxDur, err = time.ParseDuration(c.Cooldown.SoftRateMax); err != nil {
		return fmt.Errorf("cooldown.soft_rate_max: %w", err)
	}
	// 出口线路表：名字与地址都去空白；scheme 只认 http/https/socks5/socks5h。
	// 这里**启动即校验**：地址写错时让上游起不来（带明确提示），比跑起来以后每个
	// 请求都失败容易发现得多；线路名查不到（账号引用了不存在的名字）则在用时明确报错。
	if c.ReasoningAsContent == nil {
		on := true
		c.ReasoningAsContent = &on
	}
	if len(c.Proxies) > 0 {
		clean := make(map[string]string, len(c.Proxies))
		for name, addr := range c.Proxies {
			n := strings.TrimSpace(name)
			v := strings.TrimSpace(addr)
			if n == "" || v == "" {
				continue
			}
			u, err := url.Parse(v)
			if err != nil {
				// url.Parse 的错误包含原始地址，可能带有认证信息。
				return fmt.Errorf("proxies[%s]: 地址格式错误", n)
			}
			switch strings.ToLower(u.Scheme) {
			case "http", "https", "socks5", "socks5h":
			default:
				return fmt.Errorf("proxies[%s]: 不支持的协议 %q（只能是 http/https/socks5/socks5h）", n, u.Scheme)
			}
			if u.Hostname() == "" {
				return fmt.Errorf("proxies[%s]: 地址缺少主机名", n)
			}
			if u.Port() == "" {
				return fmt.Errorf("proxies[%s]: 地址缺少端口", n)
			}
			if n == upstream.DirectRouteName {
				return fmt.Errorf("proxies[%s]: 该名称保留给账号级直连，不能配置为代理线路", n)
			}
			clean[n] = v
		}
		c.Proxies = clean
	}

	// 积分耗尽后的冷却时长（issue #78）：空 = 保持「硬冷却到次日 04:00」的旧行为；
	// 填了必须是正时长（负值会让冷却立即到期，等于没冷却 —— 与其静默放行，不如报错）。
	if v := strings.TrimSpace(c.Cooldown.CreditExhausted); v == "" {
		c.CreditExhaustedDur = 0
	} else {
		d, perr := time.ParseDuration(v)
		if perr != nil {
			return fmt.Errorf("cooldown.credit_exhausted: %w", perr)
		}
		if d <= 0 {
			return fmt.Errorf("cooldown.credit_exhausted: must be a positive duration, got %q", v)
		}
		c.CreditExhaustedDur = d
	}
	if c.BreakerCooldownDur, err = time.ParseDuration(c.Pool.BreakerCooldown); err != nil {
		return fmt.Errorf("pool.breaker_cooldown: %w", err)
	}
	if c.BreakerCooldownMaxD, err = time.ParseDuration(c.Pool.BreakerCooldownMax); err != nil {
		return fmt.Errorf("pool.breaker_cooldown_max: %w", err)
	}
	if c.DegradeCooldownDur, err = time.ParseDuration(c.Pool.DegradeCooldown); err != nil {
		return fmt.Errorf("pool.degrade_cooldown: %w", err)
	}
	if c.DegradeCooldownMaxD, err = time.ParseDuration(c.Pool.DegradeCooldownMax); err != nil {
		return fmt.Errorf("pool.degrade_cooldown_max: %w", err)
	}
	if c.Pool.LargeRequestCooldown == "" {
		c.Pool.LargeRequestCooldown = "0s" // 空 = 关闭逐请求轮换（默认）
	}
	if c.LargeRequestCooldownDur, err = time.ParseDuration(c.Pool.LargeRequestCooldown); err != nil {
		return fmt.Errorf("pool.large_request_cooldown: %w", err)
	}
	if c.Pool.LargeRequestBudgetWindow == "" {
		c.Pool.LargeRequestBudgetWindow = "120s"
	}
	if c.LargeRequestBudgetWindowDur, err = time.ParseDuration(c.Pool.LargeRequestBudgetWindow); err != nil {
		return fmt.Errorf("pool.large_request_budget_window: %w", err)
	}
	if c.Pool.LargeRequestBudget == 0 {
		c.Pool.LargeRequestBudget = 6
	}
	if c.Pool.LargeRequestBytes == 0 {
		c.Pool.LargeRequestBytes = 2 << 20
	}
	if c.Pool.CreditFloor < 0 {
		c.Pool.CreditFloor = 0
	}
	switch strings.ToLower(strings.TrimSpace(c.Pool.CrossRealm)) {
	case "", "off":
		c.Pool.CrossRealm = "off"
	case "merge":
		c.Pool.CrossRealm = "merge"
	case "cn_first":
		c.Pool.CrossRealm = "cn_first"
	default:
		return fmt.Errorf("pool.cross_realm: 不支持的模式 %q（只能是 off/merge/cn_first）", c.Pool.CrossRealm)
	}
	if c.SessionTTL, err = time.ParseDuration(c.SessionSticky.TTL); err != nil {
		return fmt.Errorf("session_sticky.ttl: %w", err)
	}
	if c.SessionGCInterval, err = time.ParseDuration(c.SessionSticky.GCInterval); err != nil {
		return fmt.Errorf("session_sticky.gc_interval: %w", err)
	}
	switch strings.ToLower(strings.TrimSpace(c.AccountRouting.Strategy)) {
	case "", "weighted_round_robin":
		c.AccountRoutingStrategy = "weighted_round_robin"
	case "round_robin", "priority_fill":
		c.AccountRoutingStrategy = strings.ToLower(strings.TrimSpace(c.AccountRouting.Strategy))
	default:
		return fmt.Errorf("account_routing.strategy: 不支持的值 %q（只能是 round_robin/weighted_round_robin/priority_fill）", c.AccountRouting.Strategy)
	}
	c.AccountRoutingAffinity = c.SessionSticky.Enabled && (c.AccountRouting.Affinity == nil || *c.AccountRouting.Affinity)
	c.AccountRoutingTTL = c.SessionTTL
	if c.AccountRoutingTTL <= 0 {
		c.AccountRoutingTTL = 30 * time.Minute // legacy session.New default
	}
	if ttl := c.AccountRouting.AffinityTTLSeconds; ttl != nil {
		if *ttl < 0 || *ttl > 86400 {
			return fmt.Errorf("account_routing.affinity_ttl_seconds: 需在 0~86400 之间")
		}
		c.AccountRoutingTTL = time.Duration(*ttl) * time.Second
	}
	switch strings.ToLower(strings.TrimSpace(c.AccountRouting.Failover)) {
	case "", "tier_fallback":
		c.AccountRoutingFailover = "tier_fallback"
	case "fail_closed":
		c.AccountRoutingFailover = "fail_closed"
	default:
		return fmt.Errorf("account_routing.failover: 不支持的值 %q（只能是 tier_fallback/fail_closed）", c.AccountRouting.Failover)
	}
	if c.Pool.BreakerThreshold <= 0 {
		c.Pool.BreakerThreshold = 3
	}
	// 连败降权参数缺省归一（非法/未设置回落默认，与 breaker_threshold 同风格）。
	if c.Pool.DegradeThreshold <= 0 {
		c.Pool.DegradeThreshold = 5
	}
	if c.Pool.DegradeCooldown == "" {
		c.Pool.DegradeCooldown = "10m"
	}
	if c.Pool.DegradeCooldownMax == "" {
		c.Pool.DegradeCooldownMax = "2h"
	}
	// global 在途分档：0/负数视为未设置回落默认 2（WAF 403 修复 P1-1）。
	if c.Pool.MaxInFlightGlobal <= 0 {
		c.Pool.MaxInFlightGlobal = 2
	}
	if c.Pool.IdleWeightPerHour <= 0 {
		c.Pool.IdleWeightPerHour = 0.5
	}
	if c.Pool.IdleWeightMax <= 0 {
		c.Pool.IdleWeightMax = 5.0
	}
	// 缺省时 Default 已设置 168h。显式留空与 "0" 一样关闭临期分桶。
	if c.Pool.ExpiringSoon == "" {
		c.Pool.ExpiringSoon = "0"
	}
	if c.ExpiringSoonDur, err = time.ParseDuration(c.Pool.ExpiringSoon); err != nil {
		return fmt.Errorf("pool.expiring_soon: %w", err)
	}
	if c.ExpiringSoonDur < 0 {
		c.ExpiringSoonDur = 0 // 负值视为禁用，避免 upstream 判定窗口反转
	}
	// costTier 探索窗口（issue #136）：空值回落默认 30m（Default 已置；此兜底覆盖
	// 显式 ""）；"0" 是合法值（关停，完全回到现状行为），不回落；负值钳 0 同关停
	// （"−5m" 无合理语义）。
	if c.Pool.CostExploreInterval == "" {
		c.Pool.CostExploreInterval = "30m"
	}
	if c.CostExploreIntervalDur, err = time.ParseDuration(c.Pool.CostExploreInterval); err != nil {
		return fmt.Errorf("pool.cost_explore_interval: %w", err)
	}
	if c.CostExploreIntervalDur < 0 {
		c.CostExploreIntervalDur = 0
	}
	if c.Upstream.TimeoutSeconds <= 0 {
		c.Upstream.TimeoutSeconds = 120
	}
	// header 缺省回落 timeout（保"首字节前换号"既有语义）；idle 缺省走内置大值。
	// 任务书约定：0 一律视为"未设置"走默认，真正的"禁用"留待后续（避免歧义）。
	if c.Upstream.HeaderTimeoutSeconds <= 0 {
		c.Upstream.HeaderTimeoutSeconds = c.Upstream.TimeoutSeconds
	}
	if c.Upstream.IdleTimeoutSeconds <= 0 {
		c.Upstream.IdleTimeoutSeconds = 300
	}
	// UA 形态（issue #497）：缺省/desktop = 官方桌面端单段式；cli = 旧三段式。
	// 与 prompt.mode 同样采用 fail-fast：拼错的值不静默回落，避免用户以为切到了
	// CLI 形态却仍发桌面 UA。
	switch style := strings.ToLower(strings.TrimSpace(c.Upstream.UAStyle)); style {
	case "", "desktop":
		c.Upstream.UAStyle = "desktop"
	case "cli":
		c.Upstream.UAStyle = "cli"
	default:
		return fmt.Errorf("upstream.ua_style: %q 不是合法值（desktop / cli）", c.Upstream.UAStyle)
	}
	if !strings.HasPrefix(c.Listen, ":") && !strings.Contains(c.Listen, ":") {
		c.Listen = ":" + c.Listen
	}
	// fail-fast（设计 supplement §4.1）：admin.enabled=true 且 api_key 为空 = 未鉴权的
	// mutation 端点（disable/revive 是可用性操作，风险高于 /status 读泄漏），拒绝启动。
	// 校验放 applyEnv 之后：env 覆盖（WB2A_ADMIN_ENABLED / WB2A_API_KEY）与 config
	// 两条入口最终状态一致拦截。
	if c.Admin.Enabled && strings.TrimSpace(c.APIKey) == "" {
		return fmt.Errorf("admin.enabled=true 但 api_key 为空：请设置 api_key 或将 admin.enabled 置 false")
	}
	// 排程段归一（空数组回落默认、ActivityReportCount 归一、小时范围校验）
	// 由 internal/config 统一实现，cmd/server 与 cmd/activity 共用同一份语义。
	if err := c.Schedule.Normalize(); err != nil {
		return err
	}
	return c.normalizePrompt()
}

type promptConfig struct {
	// passthrough（默认）保留客户端 system，custom 替换，append 追加。
	Mode   string       `json:"mode"`
	File   string       `json:"file"`
	Models prompt.Rules `json:"models,omitempty"`
}

// encoding/json 会忽略字符串上的 null、按大小写折叠匹配结构体字段，
// 并合并重复对象。启动和热重载都须在安装新规则前排除这些歧义。
// 只展开提示词段，模型 ID 按原样区分大小写，旧配置的无关字段继续忽略。
func validatePromptShape(raw []byte, section string) error {
	if section == "prompt" && !utf8.Valid(raw) {
		return fmt.Errorf("prompt: expected UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if open, err := dec.Token(); err != nil || open != json.Delim('{') {
		return fmt.Errorf("%s: expected an object", section)
	}
	seen := make(map[string]bool)
	for dec.More() {
		token, err := dec.Token()
		if err != nil {
			return err
		}
		key := token.(string) // 已通过完整 JSON 解析，此处是对象的键。
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return err
		}
		next := ""
		switch section {
		case "config":
			if !strings.EqualFold(key, "prompt") {
				continue
			}
			if key != "prompt" {
				return fmt.Errorf("prompt: expected lowercase field name")
			}
			next = "prompt"
		case "prompt":
			switch key {
			case "models":
				next = "prompt.models"
			case "mode", "file":
			default:
				if strings.EqualFold(key, "models") || strings.EqualFold(key, "mode") || strings.EqualFold(key, "file") {
					return fmt.Errorf("prompt: expected lowercase field names")
				}
				continue
			}
		case "prompt.models":
			next = "prompt.models.*"
		case "prompt.models.*":
			if key != "mode" && key != "text" {
				return fmt.Errorf("prompt.models: expected only mode and text")
			}
		}
		if seen[key] || bytes.Equal(value, []byte("null")) {
			return fmt.Errorf("%s: duplicate or null prompt field", section)
		}
		seen[key] = true
		if next != "" {
			if err := validatePromptShape(value, next); err != nil {
				return err
			}
		}
	}
	return nil
}

// normalizePrompt 校验 prompt.mode 并按 file 加载提示词文本（custom/append 模式）。
//
// mode 非法（非 custom/append/passthrough）启动报错，避免静默回落到某一分支；
// custom/append 模式下 file 非空但不可读 → 报错（fail fast）；file 空 → 回落到
// prompt.Degraded 中性兜底（issue #498：不再有随二进制分发的人设文本）。
// passthrough 模式不加载文本（透传客户端原始 system，文本在降级时用 prompt.Degraded）。
func (c *Config) normalizePrompt() error {
	if err := c.Prompt.Models.Validate(); err != nil {
		return err
	}
	switch m := strings.ToLower(strings.TrimSpace(c.Prompt.Mode)); m {
	case "", "passthrough":
		c.Prompt.Mode = "passthrough" // 缺省 passthrough：默认透传客户端原始 system
	case "custom":
		c.Prompt.Mode = "custom"
	case "append":
		c.Prompt.Mode = "append"
	default:
		return fmt.Errorf("prompt.mode: %q 不是合法值（custom / append / passthrough）", c.Prompt.Mode)
	}
	if c.Prompt.Mode == "custom" || c.Prompt.Mode == "append" {
		text, err := prompt.Load(c.Prompt.Mode, c.Prompt.File)
		if err != nil {
			return err
		}
		if strings.TrimSpace(c.Prompt.File) == "" {
			// 不静默：issue #498 的抱怨之一就是「回落到内置文本却没有任何日志」。
			log.Printf("[WARN] prompt.mode=%s 但 prompt.file 为空，使用中性兜底提示词（不再内置人设）", c.Prompt.Mode)
		}
		c.PromptText = text
	}
	return nil
}
