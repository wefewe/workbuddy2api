// Package server 暴露 OpenAI 兼容 HTTP 接口，内部驱动 pool 挑号 + upstream 转发。
package server

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"workbuddy2api/internal/auth"
	"workbuddy2api/internal/logfmt"
	"workbuddy2api/internal/pool"
	"workbuddy2api/internal/prompt"
	"workbuddy2api/internal/session"
	"workbuddy2api/internal/upstream"
)

// Config handler 依赖。
type Config struct {
	Pool *pool.Pool
	// LargeRequestBytes 大上下文请求阈值（本地增强）：请求体 ≥ 该字节数时
	// 放弃会话粘性、逐请求轮换号池，并在 LargeRequestCooldown 窗口内不再复用
	// 同一个号 —— 避免短时间内把大量大请求压到单号（上游把该形态判为异常使用）。
	// 默认 2 MiB（≈52 万 token）：低于实测封号画像的 61–65 万 token —— 这类请求仍会
	// 被摊开，而不至于把正常长对话也切碎、丢掉上游前缀缓存；<=0 关闭该策略。
	LargeRequestBytes int
	// LargeRequestCooldown 大请求的「同号禁用窗口」：窗口内不再把大请求给同一个号。
	LargeRequestCooldown time.Duration
	// LargeRequestBudget 大请求预算：窗口内某号承接大请求达到该条数后才让出下一条；
	// 粘性保持不变，只在超预算时迁移会话（推荐策略）。<=0 关闭预算机制。
	LargeRequestBudget int
	// LargeRequestBudgetWindow 预算的滑动窗口。
	LargeRequestBudgetWindow time.Duration
	// CreditFloor 保底积分（issue #364）：低于该值的账号只作最后候选；0 = 关闭。
	CreditFloor int64
	Upstream    *upstream.Client
	APIKey      string // 空 = 不鉴权
	MaxRotate   int    // 单请求最多换号次数，默认 3
	// Session 会话粘性路由器（可选；nil = 关闭粘性，纯 Pick 轮换）。
	Session *session.Router
	// StickyCount 返回当前粘性会话绑定数（供 /status）；nil 时报告 0。
	StickyCount func() int
	// RedisMode 观测字段（"upstash" / "noop"），供 /status 透出。
	RedisMode    string
	SoftCooldown time.Duration // 429/限流文案软冷却基数，默认 600s（连续触发指数退避，封顶 soft_rate_max）
	RefreshSkew  time.Duration // token 提前刷新窗口，默认 10m

	// PromptMode 可选 passthrough（默认透传）、custom（替换）、append（追加）。
	PromptMode string
	// PromptText 为 custom / append 模式的系统提示词。
	PromptText string
	ModelRules *prompt.ModelRules
	// PromptReload 仅在已启动配置文件监听时为真。运行状态只公开能力和失败标记。
	PromptReload bool

	// CrossRealm 裸模型跨域负载均衡模式："off"（默认，裸名走 cn）/ "merge"（双域合池）/ "cn_first"（国内优先溢出国际）。
	CrossRealm string

	// GlobalEnabled global realm 路由开关（config global.enabled，缺省 true）。
	// handler 侧第三道闸（与 main 注入 auth 开关、upstream.GlobalEnabled 呼应）：
	// false（显式逃生门）时即便 auth realm=global 也不提供 global: 模型名
	// （modelList 不列 global 名单）。
	GlobalEnabled bool

	// ModelsHidden / ModelsAllowed 模型黑名单与白名单（config models.hidden/allowed）。
	// 裸名作用于两域，cn:/global: 只作用于对应域；Allowed 为空表示不启用。
	ModelsHidden  []string
	ModelsAllowed []string

	// AdminEnabled 运维管理端点开关（config admin.enabled，默认 false）。
	// 关闭时 /admin/* 一律 404（而非 403——不向外暴露"这里存在管理面"）。
	AdminEnabled bool
}

// notFoundCooldown 上游 404 的固定短冷却时长。
// 与 SoftCooldown 分流的原因：404 是上游**偶发**路径缺失，不是"本账号在限流"，
// 若共用 soft_rate（600s 起 + 指数升级），一次偶发 404 会把好账号罚 10 分钟并逐次加倍。
// 故固定 60s 防雪崩即可，不随 soft_rate 配置、也不参与软退避指数。
const notFoundCooldown = 60 * time.Second

// wafCooldownBase WAF 403 软冷却基数（任务书 P0-1 建议 60s 起；抖动 ±25% 后落
// [45s,75s]，实际进入 CooldownSoftRate 后再按 softStreak 指数、封顶 soft_rate_max）。
// 与 SoftCooldown 分流的原因：WAF 403 是 IP/指纹维频控（WAF 403 报告 §6），信号比
// 429「账号级限流」轻（账号本身健康、直连 200 实证），但比 404 重（带粘性会连环）；
// 60s 级的快速避让已足够让频控窗口滑过，指数升级由 CooldownSoftRate 既有机制接管。
// 抖动复用 backoff.go jitterDur（单一来源，不重复造轮子）。
const wafCooldownBase = 60 * time.Second

// upstreamRestrictionCooldown 上游「账号异常行为」风控限制的软冷却时长。
// 这类限制可申诉、会自行解除（现场观测同一账号数小时后恢复 200），
// 而凭证本身有效 —— 因此只把它移出轮换，不 Disable、不清凭证。
const upstreamRestrictionCooldown = 45 * time.Minute

// ServiceName 网关身份标识。经 /healthz 响应体 service 字段与 X-Service 头同时透出：
// 宿主（如 workbuddy-switch 托管网关子进程）探测同端口的旧服务/其他服务时，对方即使
// 返回 2xx 也不带本标识，宿主据此可识别"假成功"。
const ServiceName = "workbuddy2api"

// dumpReqMinBytes WB2A_DUMP_REQ 调试落盘的"大请求"固定阈值（4MB）。原判断是
// 「超过 max_body_mb 上限一半」，max_body_mb 移除后改为固定值，语义不变：
// 小探针（{"input":"hi"} 之类）不落盘，避免覆盖真正要看的对话请求。
const dumpReqMinBytes = 4 << 20

// Handler 主路由。
type Handler struct {
	cfg Config
	mux *http.ServeMux
	// wafIP 只汇总独立请求的 WAF 403，用于区分账号和出口网络故障。
	wafIP      wafIPGate
	busyModels modelBackoff

	// largeUsed 最近承接过大上下文请求的号（uid → 时刻），见 LargeRequestBytes。
	largeMu   sync.Mutex
	largeUsed map[string][]time.Time

	cnCatalogRefreshing atomic.Bool
	glCatalogRefreshing atomic.Bool

	// 视频任务台账与重启后的有界探测器。
	videoLedger *videoTaskStore
	videoProbe  taskProber

	// 模型访问控制快照（启动时归一化；聊天、模型列表与媒体入口共用）。
	modelHidden    map[string]struct{}
	modelAllowed   map[string]struct{}
	modelAllowlist bool
}

// largeExclusions 返回「LargeRequestCooldown 窗口内已承接过大请求」的号集合，
// 顺手清掉过期项。窗口内这些号不再参与大请求选号 —— 这就是逐请求轮换。
func (h *Handler) largeExclusions(now time.Time) map[string]bool {
	if h.cfg.LargeRequestBytes <= 0 {
		return nil // 策略关闭：不排除任何号
	}
	budgetMode := h.cfg.LargeRequestBudget > 0 && h.cfg.LargeRequestBudgetWindow > 0
	rotateMode := !budgetMode && h.cfg.LargeRequestCooldown > 0
	if !budgetMode && !rotateMode {
		return nil
	}
	window := h.cfg.LargeRequestBudgetWindow
	if !budgetMode {
		window = h.cfg.LargeRequestCooldown
	}
	h.largeMu.Lock()
	defer h.largeMu.Unlock()
	if len(h.largeUsed) == 0 {
		return nil
	}
	out := make(map[string]bool, len(h.largeUsed))
	for uid, stamps := range h.largeUsed {
		kept := stamps[:0]
		for _, at := range stamps {
			if now.Sub(at) < window {
				kept = append(kept, at)
			}
		}
		if len(kept) == 0 {
			delete(h.largeUsed, uid)
			continue
		}
		h.largeUsed[uid] = kept
		if budgetMode {
			// 预算模式：只有窗口内已用满预算的号才让出。
			if len(kept) >= h.cfg.LargeRequestBudget {
				out[uid] = true
			}
			continue
		}
		out[uid] = true // legacy 轮换：窗口内用过即排除
	}
	return out
}

// noteLargeUse 登记某号刚承接了一次大请求（无论成败，避免紧接着再压给它）。
func (h *Handler) noteLargeUse(uid string, now time.Time) {
	if uid == "" {
		return
	}
	h.largeMu.Lock()
	if h.largeUsed == nil {
		h.largeUsed = make(map[string][]time.Time)
	}
	h.largeUsed[uid] = append(h.largeUsed[uid], now)
	h.largeMu.Unlock()
}

// NewHandler 构建 handler。
func NewHandler(cfg Config) *Handler {
	if cfg.MaxRotate <= 0 {
		cfg.MaxRotate = 3
	}
	if cfg.SoftCooldown <= 0 {
		cfg.SoftCooldown = 600 * time.Second // 软限流基数（连续触发按指数退避放大）
	}
	if cfg.LargeRequestBudgetWindow <= 0 {
		cfg.LargeRequestBudgetWindow = 120 * time.Second
	}
	if cfg.LargeRequestBudget == 0 {
		cfg.LargeRequestBudget = 6
	}
	if cfg.Pool != nil {
		cfg.Pool.SetCreditFloor(cfg.CreditFloor)
	}
	if cfg.LargeRequestBytes == 0 {
		cfg.LargeRequestBytes = 2 << 20 // 2 MiB ≈ 52 万 token：只切接近封号画像量级的超大上下文
	}
	// LargeRequestCooldown <= 0 = 关闭逐请求轮换（默认）。这里不做缺省兜底：
	// 轮换与上游按账号存放的前缀缓存互斥，代价见 chatCompletions 的触发处注释。
	if cfg.RefreshSkew <= 0 {
		cfg.RefreshSkew = 10 * time.Minute
	}
	if cfg.PromptMode == "" {
		cfg.PromptMode = "passthrough" // 缺省 passthrough：透传客户端原始 system
	}
	allowed, allowlist := normalizeAllowedModels(cfg.ModelsAllowed)
	h := &Handler{
		cfg:            cfg,
		mux:            http.NewServeMux(),
		largeUsed:      make(map[string][]time.Time),
		videoLedger:    newVideoTaskStore(),
		videoProbe:     newTaskProber(videoProbeConfig),
		modelHidden:    normalizeHiddenModels(cfg.ModelsHidden),
		modelAllowed:   allowed,
		modelAllowlist: allowlist,
	}
	h.mux.HandleFunc("POST /v1/chat/completions", h.withAuth(h.chatCompletions))
	// 媒体生成端点：与 chat 同鉴权面，但走独立上游通道与计费时机。
	h.mux.HandleFunc("POST /v1/images/generations", h.withAuth(func(w http.ResponseWriter, r *http.Request) { h.images(w, r, false) }))
	h.mux.HandleFunc("POST /v1/images/edits", h.withAuth(func(w http.ResponseWriter, r *http.Request) { h.images(w, r, true) }))
	h.mux.HandleFunc("POST /v1/videos", h.withAuth(h.videos))
	h.mux.HandleFunc("POST /v1/videos/generations", h.withAuth(h.videos))
	h.mux.HandleFunc("POST /v1/videos/tasks", h.withAuth(h.videoTasks))
	h.mux.HandleFunc("GET /v1/videos/{task_id}", h.withAuth(h.videoTask))
	h.mux.HandleFunc("GET /v1/videos/{task_id}/content", h.withAuth(h.videoContent))
	// agenttool web search 透传（0057）：与 chat 同鉴权面；账号池轮转 +
	// 15001 搜索配额软冷却（见 tool_search.go）。
	h.mux.HandleFunc("POST /v1/tools/search", h.withAuth(h.toolSearch))
	h.mux.HandleFunc("POST /v1/tools/search/{realm}", h.withAuth(h.toolSearch))
	h.mux.HandleFunc("GET /v1/models", h.withAuth(h.models))
	h.mux.HandleFunc("GET /status", h.withAuth(h.status))
	h.mux.HandleFunc("GET /v1/stats", h.withAuth(h.stats))
	h.mux.HandleFunc("POST /v1/stats/reset", h.withAuth(h.statsReset))
	// 运维管理端点（默认关闭，config admin.enabled 开启后生效）。
	// 路径用 {uid} 通配而非查询参数：uid 是账号身份，放进路径便于审计与直观。
	// 条件注册而非 handler 内 404（设计 supplement §2.3）：未注册的路由对未鉴权
	// 探测回 mux 默认纯文本 404、对 GET 探测无 405+Allow 头，与真 404 完全不可
	// 区分——路由一旦注册，"带 key 得 401 / GET 得 405 / JSON 信封 404" 三者都会
	// 暴露管理面存在。
	if cfg.AdminEnabled {
		h.mux.HandleFunc("GET /admin/cache-guard", h.withAuth(h.adminCacheGuard))
		h.mux.HandleFunc("PUT /admin/cache-guard", h.withAuth(h.adminCacheGuard))
		h.mux.HandleFunc("POST /admin/cache-guard/resume", h.withAuth(h.adminCacheGuard))
		h.mux.HandleFunc("POST /admin/accounts/{uid}/disable", h.withAuth(h.adminAccountDisable))
		h.mux.HandleFunc("POST /admin/accounts/{uid}/enable", h.withAuth(h.adminAccountEnable))
		h.mux.HandleFunc("POST /admin/accounts/{uid}/revive", h.withAuth(h.adminAccountRevive))
		h.mux.HandleFunc("POST /admin/accounts/{uid}/refresh-risk", h.withAuth(h.adminRefreshRisk))
		h.mux.HandleFunc("POST /admin/accounts/{uid}/refresh-risk/clear", h.withAuth(h.adminClearRefreshRisk))
		h.mux.HandleFunc("POST /admin/accounts/{uid}/refresh-risk/success", h.withAuth(h.adminRefreshRiskSuccess))
		h.mux.HandleFunc("POST /admin/accounts/{uid}/models/{model}/available", h.withAuth(h.adminModelAvailable))
	}
	h.mux.HandleFunc("GET /healthz", h.healthz)
	return h
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mux.ServeHTTP(w, r)
}

func (h *Handler) withAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if h.cfg.APIKey != "" {
			authz := r.Header.Get("Authorization")
			// 常量时间比较（发现 7）：!= 短路时序随前缀长度变化，公网暴露下
			// 理论上可逐字节探测 key 前缀；ConstantTimeCompare 消除该信号。
			provided := strings.TrimPrefix(authz, "Bearer ")
			if !strings.HasPrefix(authz, "Bearer ") ||
				subtle.ConstantTimeCompare([]byte(provided), []byte(h.cfg.APIKey)) != 1 {
				writeOpenAIError(w, http.StatusUnauthorized, "invalid_api_key", "missing or invalid API key")
				return
			}
		}
		next(w, r)
	}
}

func (h *Handler) healthz(w http.ResponseWriter, r *http.Request) {
	total, healthy, _, _, _ := h.cfg.Pool.CountsDetailed()
	// 用 ServableNow 判定：healthy>0 但全占满在途时 chat 会 503，探活必须同口径，
	// 否则负载均衡器会把流量持续打进无法受理的实例。
	status := http.StatusOK
	if !h.cfg.Pool.ServableNow() {
		status = http.StatusServiceUnavailable
	}
	// realm_servable 域可服务维度：不改判活语义（存在性探活保持不变），
	// 只新增 CN/global 各自可达性供双域部署运维观察（任一域不可用单独告警）。
	realmServable := map[string]bool{
		"cn":     h.cfg.Pool.ServableForRealm("cn"),
		"global": h.cfg.Pool.ServableForRealm("global"),
	}
	// 恒无鉴权（负载均衡/编排探活只需 2xx/503 语义），身份靠 service 字段 + X-Service 头双保险。
	w.Header().Set("X-Service", ServiceName)
	writeJSON(w, status, map[string]any{
		"healthy":        healthy,
		"total":          total,
		"service":        ServiceName,
		"realm_servable": realmServable,
	})
}

func (h *Handler) status(w http.ResponseWriter, r *http.Request) {
	sticky := 0
	if h.cfg.StickyCount != nil {
		sticky = h.cfg.StickyCount()
	}
	redisMode := h.cfg.RedisMode
	if redisMode == "" {
		redisMode = "noop"
	}
	// cost_explore 探索台账（issue #136 §5 可观测性）：累计探索事件数 + 各
	// (域, 模型) 的最近探索时刻（键 "realm|model"）。与 accounts[].model_costs
	// 行对照即可读出「探索→毕业」全链路（单一事实来源，不做双表示）。零回归只增键。
	exploreEvents, exploreLast := h.cfg.Pool.CostExploreStatus()
	snapshot := h.cfg.Pool.StatusSnapshot()
	// realm_totals 按域分组的计数汇总（双 realm 并存时运维一眼看到各域可用性）：
	// 只新增字段，既有 total/healthy/cooling/disabled/in_flight_full 汇总键不变（零回归）。
	writeJSON(w, http.StatusOK, map[string]any{
		"accounts":            h.accountStatuses(snapshot.Accounts),
		"single_account":      snapshot.Single,
		"active_accounts":     snapshot.Active,
		"prompt_reload":       h.cfg.PromptReload && h.cfg.ModelRules != nil,
		"prompt_reload_error": h.cfg.PromptReload && h.cfg.ModelRules != nil && h.cfg.ModelRules.ReloadFailed(),
		"total":               snapshot.Counts.Total,
		"healthy":             snapshot.Counts.Healthy,
		"cooling":             snapshot.Counts.Cooling,
		"disabled":            snapshot.Counts.Disabled,
		"in_flight_full":      snapshot.Counts.InFlightFull,
		"realm_totals": map[string]pool.StatusCounts{
			"cn":     snapshot.CN,
			"global": snapshot.Global,
		},
		"sticky_sessions": sticky,
		"redis_mode":      redisMode,
		// 生成类请求是否直连（运行期实际生效值，已合并配置/环境覆盖）。
		"inference_direct": upstream.InferenceDirectEnabled(),
		// cost_explore 事件与 per-model 时间戳（时间值由 encoding/json 写 RFC3339）。
		"cost_explore": map[string]any{
			"events_total": exploreEvents,
			"per_model":    exploreLast,
		},
	})
}

// dynamicModelsCache 动态模型缓存。
var dynamicModelsCache struct {
	sync.RWMutex
	ids      []upstream.ModelInfo
	fetched  time.Time // 最近一次成功拉取时间
	lastFail time.Time // 最近一次拉取失败时间（负缓存）
}

const (
	dynamicModelsTTL        = time.Hour
	modelsFetchFailCooldown = 5 * time.Minute
)

// models 返回模型列表：纯动态（缓存 1h），失败/无号返回空列表（无静态兜底）。
func (h *Handler) models(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"object": "list",
		"data":   h.modelList(),
	})
}

// globalModels 国际版（global realm）模型名名单（PLAN §7.2 附录 21 名）——已删。
// 纯动态化后 handler 不再持有任何静态名单：无 global 账号 / 探测失败 → 空列表。

// fmtCreditsPrefix 从上游 credits 原文提取倍率并格式化为 "[x0.05 credit]"。
// 上游格式不统一："x0.05 credits" / "x0.29" / "x0.00 credits" 等，
// 统一提取 x数字 部分，去 "credits" 后缀。
func fmtCreditsPrefix(raw string) string {
	s := strings.TrimSpace(raw)
	// 去掉 "credits" 后缀
	s = strings.TrimSuffix(s, "credits")
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	return "[" + s + " credit]"
}

// addListingCompat 补上第三方模型目录客户端要读的能力字段（issue #156：Magpie）。
//
// 它们不看我们自己的 supports_images / reasoning_supported_efforts，只看
// `modalities.input` 里有没有 "image"、以及 `supported_reasoning_levels` 里每项的
// `effort`。我们的字段是既有约定（面板与别的客户端在用），所以这里**只增不改**：
// 两边同时输出，谁都能读。模型 ID 上的 cn:/global: 前缀保持不变 —— 它区分版本，
// 不能为了目录兜底而抹掉。
func addListingCompat(entry map[string]any) map[string]any {
	if entry["supports_images"] == true {
		entry["modalities"] = map[string]any{"input": []string{"text", "image"}}
	}
	var efforts []string
	switch raw := entry["reasoning_supported_efforts"].(type) {
	case []string:
		efforts = raw
	case []any:
		for _, v := range raw {
			if s, ok := v.(string); ok {
				efforts = append(efforts, s)
			}
		}
	}
	if len(efforts) > 0 {
		levels := make([]map[string]any, 0, len(efforts))
		for _, e := range efforts {
			levels = append(levels, map[string]any{"effort": e})
		}
		entry["supported_reasoning_levels"] = levels
	}
	return entry
}

// applyModelInfoFields 把上游模型对象全字段（ModelInfo）按「空值省略」写出规则
// 合入 /v1/models 条目：name/description/credits/tags/vendor/能力旗标/
// max_allowed_size/reasoning_effort/reasoning_summary。CN 动态分支与 global
// 探测命中分支共用（两域模型对象同构），保证输出字段集一致。
// 不覆盖 id/object/created/owned_by 及调用方先前写好的基础字段；上游未下发的
// 字段（零值）整体省略——不编造。
func applyModelInfoFields(entry map[string]any, mi upstream.ModelInfo) map[string]any {
	if mi.Name != "" {
		entry["name"] = mi.Name
	}
	if mi.Description != "" {
		// 积分倍率前缀：从 "x0.05 credits" / "x0.29" 等格式提取纯数字，
		// 统一为 "[x0.05 credit]" 前缀拼入 description，方便下游面板直接展示。
		if mi.Credits != "" {
			entry["description"] = fmtCreditsPrefix(mi.Credits) + " " + mi.Description
		} else {
			entry["description"] = mi.Description // descriptionZh 中文描述
		}
	}
	if mi.Credits != "" {
		entry["credits"] = mi.Credits // 积分倍率原文（如 "x0.05"），仅展示
	}
	if len(mi.Tags) > 0 {
		entry["tags"] = mi.Tags
	}
	if mi.Vendor != "" {
		entry["vendor"] = mi.Vendor
	}
	if mi.IsDefault {
		entry["is_default"] = true
	}
	if mi.SupportsImages || mi.ImagesDeclared {
		entry["supports_images"] = mi.SupportsImages
	}
	if mi.SupportsReasoning || mi.ReasoningDeclared {
		entry["supports_reasoning"] = mi.SupportsReasoning
	}
	if mi.SupportsToolCall || mi.ToolCallDeclared {
		entry["supports_tool_call"] = mi.SupportsToolCall
	}
	if mi.MaxAllowedSize > 0 {
		entry["max_allowed_size"] = mi.MaxAllowedSize
	}
	if entry["supports_reasoning"] == false {
		return entry
	}
	if mi.OnlyReasoning {
		entry["only_reasoning"] = true
	}
	if mi.ReasoningEffort != "" {
		entry["reasoning_effort"] = mi.ReasoningEffort
	}
	if mi.ReasoningSummary != "" {
		entry["reasoning_summary"] = mi.ReasoningSummary
	}
	return entry
}

// 远端明确关闭推理时，不能再用历史档位或静态表宣称支持。
func addListingEfforts(entry map[string]any, realm, id string, remote []string, defaultEffort string) {
	if entry["supports_reasoning"] == false {
		return
	}
	efforts, def := upstream.EffortListing(realm, id, remote, defaultEffort)
	if len(efforts) > 0 {
		entry["reasoning_supported_efforts"] = efforts
		if def != "" {
			entry["reasoning_default_effort"] = def
		}
	}
}

// generationModelEntries 把被 nonChatModel 剔出对话列表的图片/视频模型单列。
// 只使用最近一次目录解析的旁路留存，不额外请求上游，也不编造上下文能力。
func (h *Handler) generationModelEntries() []map[string]any {
	if h.cfg.Upstream == nil {
		return nil
	}
	realms := []string{"cn"}
	if h.cfg.GlobalEnabled {
		realms = append(realms, "global")
	}
	var out []map[string]any
	for _, realm := range realms {
		for _, mi := range h.cfg.Upstream.GenerationModels(realm) {
			kind := mi.GenerationKind
			if kind != "image" && kind != "video" {
				continue
			}
			if !h.allowedModel(realm, mi.ID) || h.hiddenModel(realm, mi.ID) {
				continue
			}
			entry := map[string]any{
				"id":       realm + ":" + mi.ID,
				"object":   "model",
				"created":  1753600000,
				"owned_by": "workbuddy",
			}
			if kind == "video" {
				entry["video_generation"] = true
				entry["modalities"] = map[string]any{
					"input":  []string{"text"},
					"output": []string{"video"},
				}
			} else {
				entry["image_generation"] = true
				entry["modalities"] = map[string]any{
					"input":  []string{"text", "image"},
					"output": []string{"image"},
				}
			}
			out = append(out, applyModelInfoFields(entry, mi))
		}
	}
	return out
}

// modelList 动态获取模型列表并包装成 OpenAI 格式（含 context_length）。
// CN 模型输出统一加 "cn:" 前缀（gateway 路由协议，与 resolveModel 对称）。
// 纯动态：动态拉取失败/无号 → 该域空列表，无静态兜底；
// global.enabled=false（显式逃生门）时只列 CN（global 名单不出现）。
func (h *Handler) modelList() []map[string]any {
	out := make([]map[string]any, 0)
	for _, mi := range h.fetchDynamicModels() {
		if !h.allowedModel("cn", mi.ID) || h.hiddenModel("cn", mi.ID) {
			continue
		}
		entry := map[string]any{
			"id":       "cn:" + mi.ID,
			"object":   "model",
			"created":  1753600000,
			"owned_by": "workbuddy",
		}
		// context_length / max_output_tokens 四级查找（upstream.context_catalog +
		// model_catalog）：上游动态值（maxInputTokens/maxOutputTokens）权威 → 静态
		// 种子表 → model.json 本地缓存 → models.dev 按需拉取（异步不阻塞本次响应，
		// 拉到后写 model.json 供下次命中）→ 1M 兜底 / max_output_tokens 省略。
		// 上游零值不再透出假 131072（误导 Codex/ZCode 等按 context_length 提前
		// 截断、白白丢上下文）。
		entry["context_length"] = upstream.ContextWindowListingV4(mi.ID, mi.ContextWindow, h.cfg.Upstream.HTTP)
		if mo, ok := upstream.MaxOutputTokensListingV4(mi.ID, mi.MaxTokens, h.cfg.Upstream.HTTP); ok {
			entry["max_output_tokens"] = mo
		}
		// 上游模型对象全字段透出（name/描述/标签/倍率/能力旗标等，空值省略）。
		entry = applyModelInfoFields(entry, mi)
		// P0：effort 能力透出——远端 supportedEfforts 权威，缺失落到 CN 静态兜底表
		// （issue #84 客户端可发现档位，不再盲传）。无档位→省略字段（非空数组）。
		addListingEfforts(entry, "cn", mi.ID, mi.Efforts, mi.DefaultEffort)
		addListingCompat(entry)
		out = append(out, entry)
	}
	// global 模型名单：仅 GlobalEnabled=true 时列出（逃生门）。
	// 名单 = 探测结果（fetchGlobalModels 纯动态，失败/无号 → 空）；无 global 账号时
	// 空名单且零上游调用。
	if h.cfg.GlobalEnabled {
		// global 域 effort 能力三级查找：探测下发桶（权威）→ 静态兜底表 → 省略。
		// 先 fetchGlobalModels（内部探测并落 effort 桶），再按 id 取快照。
		globalIDs, _ := h.fetchGlobalModels()
		// 同一次探测已经更新完整模型目录；这里只取快照，避免释放租约后再次出站。
		globalInfos := map[string]upstream.ModelInfo{}
		for _, mi := range h.cfg.Upstream.GlobalModelInfosSnapshot() {
			globalInfos[mi.ID] = mi
		}
		globalEfforts, globalDefaults := h.cfg.Upstream.GlobalEffortSnapshot()
		for _, id := range globalIDs {
			if !h.allowedModel("global", id) || h.hiddenModel("global", id) {
				continue
			}
			entry := map[string]any{
				"id":       "global:" + id,
				"object":   "model",
				"created":  1753600000,
				"owned_by": "workbuddy",
			}
			// context_length / max_output_tokens 四级查找（upstream.model_catalog，
			// 与 CN 动态分支同口径）：探测富条目真实值权威 → 静态种子表 →
			// model.json 缓存 → models.dev 按需拉取（异步）→ 1M 兜底/省略。
			// 裸 ID 条目（窄表探测）也经种子表补齐，不再裸 131072。
			var remoteCtx, remoteOut int64
			if mi, ok := globalInfos[id]; ok {
				entry = applyModelInfoFields(entry, mi)
				remoteCtx, remoteOut = mi.ContextWindow, mi.MaxTokens
			}
			entry["context_length"] = upstream.ContextWindowListingV4(id, remoteCtx, h.cfg.Upstream.HTTP)
			if mo, ok := upstream.MaxOutputTokensListingV4(id, remoteOut, h.cfg.Upstream.HTTP); ok {
				entry["max_output_tokens"] = mo
			}
			addListingEfforts(entry, "global", id, globalEfforts[id], globalDefaults[id])
			addListingCompat(entry)
			out = append(out, entry)
		}
	}
	out = append(out, h.generationModelEntries()...)
	return out
}

// 单账号模式下，目录请求也要持有主号租约。避免后台预热还未结束，账号
// 就被移除或停用并切换到其他身份。
func (h *Handler) catalogAccount(realm string) (*auth.Auth, func()) {
	p := h.cfg.Pool
	a := p.PickExcludingForRealm(nil, "", realm)
	if a == nil {
		return nil, nil
	}
	release := func() {}
	if p.FixedAccountsEnabled() {
		release = p.Lease(a)
		if release == nil {
			return nil, nil
		}
	}
	if !p.CanDispatch(a, "") {
		release()
		return nil, nil
	}
	return a, release
}

// fetchGlobalModels 返回 global 模型名单（纯动态探测结果）及被探测账号。
// 与 fetchDynamicModels（CN 侧）同语义不同归位：缓存/失败回落封在 upstream.FetchGlobalModels
// （内部 1h + 5min 负缓存）。本方法只负责"何时探测"：
//   - 池中无 global 账号 → 空名单 + nil 账号（不发起上游调用）；
//   - 有 global 账号 → 单账号 Pick（global 域谓词），交 upstream 探测。
//
// 返回的账号说明本次目录的来源；富字段只从对应的缓存快照中读取。
// GlobalEnabled=false 时 modelList 已不进入本分支（逃生门在调用方 gate）。
func (h *Handler) fetchGlobalModels() ([]string, *auth.Auth) {
	acct, release := h.catalogAccount("global")
	if acct == nil {
		return nil, nil
	}
	defer release()
	return h.cfg.Upstream.FetchGlobalModels(acct), acct
}

// rewriteModel 把 outbound chat body 的 model 字段替换为 bare（保留其余字段原样）。
// 仅当 bare != 原 model 时由 chatCompletions 调用；body 不可解析时原样返回（不二次错误化）。
func rewriteModel(body []byte, bare string) []byte {
	if len(body) == 0 || bare == "" {
		return body
	}
	var obj map[string]any
	if err := json.Unmarshal(body, &obj); err != nil {
		return body
	}
	if cur, ok := obj["model"].(string); !ok || cur == bare {
		return body
	}
	obj["model"] = bare
	out, err := json.Marshal(obj)
	if err != nil {
		return body
	}
	return out
}

// fetchDynamicModels 从池中任一健康 CN 账号拉模型列表（含 contextWindow/maxTokens），缓存 1h。
// 拉取失败记录时间戳进入 5min 负缓存，冷却期内直接返回 nil（纯动态，无静态表兜底），
// 避免反复打上游。
// 只从 CN realm 账号拉取（PickExcludingForRealm(nil,"","cn")）：全局账号的模型列表
// 未必与 CN 一致，动态模型表只服务 CN 前缀（global 走独立探测）。
func (h *Handler) fetchDynamicModels() []upstream.ModelInfo {
	dynamicModelsCache.RLock()
	if len(dynamicModelsCache.ids) > 0 && time.Since(dynamicModelsCache.fetched) < dynamicModelsTTL {
		out := dynamicModelsCache.ids
		dynamicModelsCache.RUnlock()
		return out
	}
	// 失败负缓存：冷却期内不再请求上游。
	if !dynamicModelsCache.lastFail.IsZero() && time.Since(dynamicModelsCache.lastFail) < modelsFetchFailCooldown {
		dynamicModelsCache.RUnlock()
		return nil
	}
	dynamicModelsCache.RUnlock()

	acct, release := h.catalogAccount("cn")
	if acct == nil {
		return nil
	}
	defer release()
	infos, err := h.cfg.Upstream.FetchModels(acct)
	if err != nil || len(infos) == 0 {
		// 拉取失败只进负缓存（5min lastFail），不 NoteError（P1-6/发现 6）：
		// NoteError 喂的是 chat 熔断器，models 端点偶发 5xx 跨界惩罚 chat 通道
		// 健康的账号；models 拉取失败 ≠ 账号 chat 不可用。
		dynamicModelsCache.Lock()
		dynamicModelsCache.lastFail = time.Now()
		dynamicModelsCache.Unlock()
		return nil
	}
	dynamicModelsCache.Lock()
	dynamicModelsCache.ids = infos
	dynamicModelsCache.fetched = time.Now()
	dynamicModelsCache.lastFail = time.Time{} // 成功则清空负缓存
	dynamicModelsCache.Unlock()
	return infos
}

func (h *Handler) chatCompletions(w http.ResponseWriter, r *http.Request) {
	// 请求体无大小上限（max_body_mb 已移除）：完整读入，超限类问题交由上游自然返回
	// 错误（其响应经既有错误分类链路透出，信息量更大）。#41 的截断防御语义保留在
	// 读错误路径——移除预拦截后，截断只可能来自客户端自己断流，读 body 出错就地 400，
	// 不把半截 JSON 喂上游 unmarshal 报 unexpected EOF 冤枉罚号。
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request", "read body: "+err.Error())
		return
	}
	// 调试开关：设置 WB2A_DUMP_REQ 即把上游侧收到的原始请求体落盘，供离线二分定位指纹命中行。
	// 仅在排查上游指纹拦截时开启；不设置时零开销、不落盘。
	// 只落"大请求"（≥4MB 固定阈值，原 max_body_mb/2 语义的接替）：小探针
	// （{"input":"hi"} 之类）会覆盖掉真正要看的对话请求。
	if os.Getenv("WB2A_DUMP_REQ") != "" && len(body) >= dumpReqMinBytes {
		if err := os.WriteFile("/app/data/last_request.json", body, 0o600); err != nil {
			log.Printf("ERR: [server] dump req: %v", err)
		}
	}
	var peek *struct {
		Stream     bool   `json:"stream"`
		Model      string `json:"model"`
		ToolChoice any    `json:"tool_choice"`
	}
	if err := json.Unmarshal(body, &peek); err != nil || peek == nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request", "invalid chat request")
		return
	}
	if err := upstream.ValidateToolChoice(peek.ToolChoice, body); err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_tool_choice", err.Error())
		return
	}

	// realm 前缀解析（D6）：model 名可能带 "[realm:]" 前缀。剥出 realm + bareModel，
	// bareModel 用于选号/粘性/账本/出站 body 重写（前缀是网关侧路由协议，上游只认裸名）。
	// 裸名 → ("cn", 原串)，CN 现状零回归。
	realm, bareModel, crossMode := h.ResolveEffectiveModel(peek.Model)
	single := h.cfg.Pool.FixedAccountsEnabled()
	routeChanged := false
	if single {
		realm = h.cfg.Pool.SingleRealm(realm)
		crossMode = ""
	}

	// 请求级统计：出口即打一行表格日志（任何路径都会走到）。
	st := newChatStat(time.Now(), body, peek.Stream)
	defer st.done()

	if !h.allowedModel(realm, bareModel) {
		st.status = http.StatusBadRequest
		writeOpenAIError(w, http.StatusBadRequest, "model_unavailable", "model is not in the gateway allowlist, try another model")
		return
	}
	if h.hiddenModel(realm, bareModel) {
		st.status = http.StatusBadRequest
		writeOpenAIError(w, http.StatusBadRequest, "model_unavailable", "model is hidden by gateway configuration, try another model")
		return
	}

	inferenceCtx, direct := upstream.PinInferenceRoute(r.Context())
	tried := map[string]bool{}
	var lastErr error
	var lastTransportFailure bool
	// 会话粘性：从请求体提取会话键并解析绑定号（找不到/无效则 stickyUID 为空，走普通轮换）。
	// 按模型解析：同一个会话可能换模型，绑定号若在当前模型上被 6004 限额（对其他模型
	// 仍可用），必须重分配——否则会被钉在这个号上反复失败。
	// 提取与下方会话头族的聚合键共用同一结果，故**不受粘性开关影响**：粘性未启用
	// （Session==nil）时聚合键仍应是会话级，而不是退化成轮级。
	sessKey := session.ExtractKey(body)
	// stickyKey 是**粘性专用**键，与 sessKey（会话头族聚合用）分开：
	// sessKey 为空时（OpenAI 兼容客户端——dsh / Codex 等既无 conversationId 也无
	// metadata）用首条 user 消息派生会话级 fallback 键，使粘性仍能生效。
	// 不能直接改 sessKey：那会连带改变上游头族轮级复合键（sessKey 入键）的聚合
	// 语义，属于另一条链路的契约。
	stickyKey := sessKey
	if stickyKey == "" {
		stickyKey = session.StickyFallbackKey(body)
	}
	stickyUID := ""
	if !h.cfg.Pool.SingleAccountEnabled() && h.cfg.Session != nil && stickyKey != "" {
		// 传给 ResolveForModel 的是**完整**模型名（peek.Model，含 realm 前缀）。
		// 粘性命中校验走 injected AvailableForModel 闭包 → 闭包内部 resolveModel 剥前缀
		// 得 realm+bare，再按 realm 过滤可用集合。若传已剥前缀的 bareModel，闭包对裸名
		// 恒剥出 realm=cn，跨 realm 粘性会话会被错误钉回 CN 集合；完整前缀才能让
		// 闭包正确过滤到 global 集合（见 cmd/server/wiring.go realmAwareAvailableForModel）。
		// 模型名也参与成本账本与选号过滤，不能用 "-" 占位污染模型键。
		if uid, ok := h.cfg.Session.ResolveForModel(stickyKey, peek.Model); ok {
			stickyUID = uid
		}
	}

	// 轮级聚合键：按 body 里最后一条 user 消息派生（同轮内所有上游调用同键，
	// 换 user 消息换键）。#170 起带会话键的客户端也统一走轮级（与官方桌面 CLI 的
	// X-Conversation-Request-ID 轮级语义对齐），故不再限 sessKey=="" 才计算；
	// sessKey 由调用侧以复合键方式入键（防不同会话同轮文本互撞）。
	// 必须在下方 prompt.Rewrite / rewriteModel 之前取——改写会动 messages 内容。
	turnKey := session.TurnKey(body)

	// gateway_hint 判定所需的请求形态（image_url part）：在改写前取（与 turnKey
	// 同理）。11133「模型不支持图片」指向的前提。
	reqHasImage := hasImagePart(body)

	// 在途租约：成功选中即占名额；函数出口（含成功 return 与 panic）统一释放。
	var release func()
	releaseHeld := func() {
		if release != nil {
			release()
			release = nil
		}
	}
	defer releaseHeld()
	// unbindSticky 解绑当前会话粘性号（stickyUID 非空时）。供「粘性号不可用/被抢」与 fail 共用。
	// 幂等：stickyUID 已空则空操作；不会误解绑其他轮的绑定。仅当 Session != nil 时 stickyUID 才会非空。
	unbindSticky := func() {
		if stickyUID != "" {
			h.cfg.Session.Unbind(stickyKey)
			stickyUID = ""
		}
	}
	// fail 在轮转失败分支统一：释放租约 + 若失败号正是粘性号则解绑（下次请求重新分配）。
	fail := func(uid string) {
		releaseHeld()
		if stickyUID != "" && uid == stickyUID {
			unbindSticky()
		}
	}

	// 只按用户配置在派发前处理一次提示词。服务端拒绝不改变本次或后续请求内容。
	promptMode, promptText := h.cfg.ModelRules.Resolve(peek.Model, bareModel, h.cfg.PromptMode, h.cfg.PromptText)
	if promptMode == "custom" && promptText != "" {
		body = prompt.Rewrite(body, promptText)
	} else if promptMode == "append" && promptText != "" {
		body = prompt.Append(body, promptText)
	}

	// outbound model 名重写为 bareModel（D6）：realm 前缀是网关侧路由协议，
	// 上游不认前缀（global 账号也请求裸模型名）。裸名时 bareModel==peek.Model 恒等。
	if bareModel != peek.Model {
		body = rewriteModel(body, bareModel)
	}

	// 会话头族（issue #35 / #170）：后台按 X-Conversation-Request-ID 聚合请求，官方
	// 客户端一次 user send 内所有 tool call/重试/换号复用同一个 ID。**统一轮级**
	// （对齐官方桌面 CLI：TraceStartHook 每次 USER_PROMPT_SUBMIT 清空重生成
	// conversationRequestId，同轮内复用、跨轮必换；官方云链路 lfConvReqId 的会话级
	// 是服务端指令，走本网关的客户端不属于该形态）。此处**轮转循环外**生成一次，
	// 循环内每次出站原样复用 → 换号/重试/降级全部同 ID，后台不再碎片化（此前网关
	// 一个都不发，上游按 HTTP 请求逐条记账，同一对话几十上百个 RequestID）。
	//   - conversationID：body 提取（透传客户端原值，缺省空串——不伪造，见
	//     ResolveConversationID；官方后台不校验一致，空会话则不建立聚合键）；
	//   - conversationRequestID：入站 X-Conversation-Request-ID 透传优先（客户端已
	//     有自己的对话轮 ID 则以客户端为准）。派生分两态：
	//     * turnKey 非空（有末条 user 消息）→ 带会话键客户端走 TurnRequestID(
	//       sessKey+":"+turnKey) 复合键（会话段入键保证不同会话同轮文本不互撞，
	//       轮级粒度对齐官方 CLI）；无会话键客户端走既有 TurnRequestID(turnKey)
	//       纯轮级键（存量会话键值零漂移）。
	//     * turnKey 为空（残留空态：无 user 消息/无可签名内容）→ sessKey 非空时
	//       回落 RequestIDForKey(sessKey)（会话级兜底，好于请求级随机）；sessKey
	//       也空走 NewMessageID 请求级（TurnRequestID 空键行为）——轮转内捕获
	//       一次即共享。
	//   - messageID 在 ChatHeaders 内每条消息生成（消息级独立，无需外部可见）。
	//   - conversationID：客户端给了就透传原值；**没给时派生一个同会话稳定的值**
	//     （issue #193：上游对部分账号灰度启用渠道校验，缺 X-Conversation-ID 即判
	//     11-128「conversation id missing」，被灰度到的账号每次被选中都失败）。
	//     派生锚点见 session.ConversationIDForHeaders 的注释；只补**头**、不往 body
	//     里塞 conversationId —— #193 的剥离实测证明校验对象是头，body 那个字段不是
	//     必填项。
	chatMeta := upstream.ChatMeta{ConversationID: session.ConversationIDForHeaders(body, sessKey)}
	if v := r.Header.Get("X-Conversation-Request-ID"); v != "" {
		chatMeta.ConversationRequestID = v
	} else if turnKey != "" && sessKey != "" {
		// 轮级复合键：sessKey 入键防跨会话同轮文本互撞。
		chatMeta.ConversationRequestID = session.TurnRequestID(sessKey + ":" + turnKey)
	} else if turnKey != "" {
		// 无会话键客户端：纯轮级键（既有兜底语义不变，存量会话键值零漂移）。
		chatMeta.ConversationRequestID = session.TurnRequestID(turnKey)
	} else if sessKey != "" {
		// 残留空态兜底：无轮可聚合时维持会话级聚合（同会话恒同值）。
		chatMeta.ConversationRequestID = session.RequestIDForKey(sessKey)
	} else {
		// 无会话键也无轮级键：请求级随机（轮转内捕获一次即共享）。
		chatMeta.ConversationRequestID = session.TurnRequestID("")
	}
	chatMeta.TraceID = r.Header.Get("X-Trace-ID")

	// 大上下文请求的逐请求轮换（本地增强，默认关闭）。触发面：上游把「单号短时间
	// 承接大量超大上下文」判为异常使用行为（11140）。代价：前缀缓存按账号存放，
	// 换号后整段 prompt 必然 miss。实测同一个 300 KB 请求体连发两次，开轮换时
	// 命中 0，不轮换时第二次命中全部前缀。因此默认不轮换，只有现场确实出现风控
	// 时才把 large_request_cooldown 设成 > 0 显式打开。
	// 大请求两种策略，二选一：
	//   budget（默认，推荐）：粘性照旧；只有「窗口内已接满预算」的号让出这一条大请求，
	//     命中后会话随之迁移（一次迁移，之后继续命中新号的前缀缓存）；
	//   rotate（legacy，需 large_request_cooldown>0 且未启用预算）：逐请求换号。
	largeReq := h.cfg.LargeRequestBytes > 0 && len(body) >= h.cfg.LargeRequestBytes
	budgetMode := largeReq && h.cfg.LargeRequestBudget > 0 && h.cfg.LargeRequestBudgetWindow > 0
	rotateMode := largeReq && !budgetMode && h.cfg.LargeRequestCooldown > 0
	if rotateMode {
		unbindSticky()
	}
	var hotAccounts map[string]bool
	if budgetMode || rotateMode {
		hotAccounts = h.largeExclusions(time.Now())
	}

	var guard creditChecks
	modelBlocksCleared := false
	for i := 0; i < h.cfg.MaxRotate; i++ {
		// 选号：粘性号优先（PickByUIDForModel 已校验该模型可用性 + 在途未满），否则普通轮换。
		var acct *auth.Auth
		single = single || h.cfg.Pool.FixedAccountsEnabled()
		if single && len(tried) > 0 && !routeChanged {
			break
		}
		if !h.cfg.Pool.SingleAccountEnabled() && stickyUID != "" && !(budgetMode && hotAccounts[stickyUID]) {
			// 粘性校验与普通选号使用同一生效 realm：cn_first 溢出到 global 时，
			// 粘在 global 的会话不能因静态 realm=cn 被误解绑；cn 可用时 CN 粘性
			// 也只在 cn 内比较优先级，不被另一域更高优先级账号抢走。
			stickyRealm := h.stickyEffectiveRealm(tried, bareModel, realm, crossMode)
			acct = h.cfg.Pool.PickByUIDForModelRealm(stickyUID, bareModel, stickyRealm)
			if acct == nil || (stickyRealm != "" && acct.NativeRealm() != stickyRealm) {
				acct = nil
				// 粘性号在当前模型不可用（冷却/占满/该模型被 6004 限额）或 realm 不符 → 解绑。
				unbindSticky()
			}
		}
		if acct == nil {
			// 模型感知 + realm 感知选号：模型非空时启用 6004 模型级冷却豁免
			// （healthyForModel），realm 谓词过滤跨域账号。
			pickTried := tried
			if rotateMode || budgetMode {
				if extra := hotAccounts; len(extra) > 0 {
					pickTried = make(map[string]bool, len(tried)+len(extra))
					for k, v := range tried {
						pickTried[k] = v
					}
					for k := range extra {
						pickTried[k] = true
					}
				}
			}
			acct = h.pickForEffectiveRealm(pickTried, bareModel, realm, crossMode)
			if acct == nil && (rotateMode || budgetMode) {
				// 所有号都在大请求窗口内：退化普通轮换，避免直接 503。
				acct = h.pickForEffectiveRealm(tried, bareModel, realm, crossMode)
			}
		}
		if acct == nil {
			// 11102 可能来自短暂的模型目录故障。当前版本无可用账号时，允许在首次
			// 出站前清理一次旧负缓存。保留本次新收到的拒绝、其他版本的同名模型
			// 记录和上游明确设置的恢复时间（#332）。
			if !single && len(tried) == 0 && !modelBlocksCleared && bareModel != "" && len(h.cfg.Pool.AvailableUIDsForModelRealm(bareModel, realm)) == 0 {
				if n := h.cfg.Pool.ClearModelBlocksForRealm(bareModel, realm); n > 0 {
					modelBlocksCleared = true
					i-- // 本地缓存清理不占用一次上游请求名额。
					log.Printf("WARN: [server] model=%s: all accounts blocked by 11102 negative cache, cleared %d and retrying (suspect transient upstream)", bareModel, n)
					continue
				}
			}
			st.status = http.StatusServiceUnavailable
			break
		}
		dispatchRealm := acct.NativeRealm()
		if h.modelBusy(w, st, dispatchRealm, bareModel, nil) {
			return
		}
		tried[acct.UID] = true

		// 占用在途名额：Pick 已跳过满额账号，此处 CAS 兜底并发抢名额的竞态。
		release = h.cfg.Pool.Lease(acct)
		if release == nil {
			// 若被抢的正是粘性号，立即解绑并回落普通轮换，避免下一轮仍撞同一个
			// 满载粘性号再浪费一次粘性命中往返（语义与 fail()/粘性命中-nil 的解绑一致）。
			if stickyUID != "" && acct.UID == stickyUID {
				unbindSticky()
			}
			if single || !rotateBackoff(i, r.Context()) {
				// 客户端已断连：换号重试无意义，终止轮转走末端错误透传。
				break
			}
			continue // 最后一个名额被并发抢走 → 换号
		}

		// 只在独立请求的预检阶段续期。原请求遭拒后就此结束，不重新派发。
		if failure := h.prepareSession(acct, bareModel, true); failure != nil {
			st.uid, st.nick = acct.UID, acct.Nickname
			if failure.unbind {
				fail(acct.UID)
			} else {
				releaseHeld()
			}
			st.status = failure.write(w, false)
			return
		}

		if !guard.allow(r.Context(), h, acct, bareModel, body) {
			if guard.refusal.RequestRejected() {
				guard.reportPreflightFailure(w, st)
				return
			}
			fail(acct.UID)
			if single || !guard.more(r.Context()) {
				break
			}
			i-- // No generation was attempted.
			continue
		}
		// 续期或余额检查期间，另一个在途请求可能刚收到等待指示。
		if h.modelBusy(w, st, dispatchRealm, bareModel, nil) {
			return
		}
		st.uid = acct.UID
		// 同步昵称：请求流水行只写 uid8 时无法直观看是哪一号，昵称随本次选号带入日志行。
		st.nick = acct.Nickname
		if rotateMode || budgetMode {
			h.noteLargeUse(acct.UID, time.Now())
		}

		// 客户端 IP 透传（仅 PassthroughIP 开启）：按请求取首段作为参数传入 ChatStream，
		// 不再读写共享字段——并发请求各自携带独立 IP，互不串扰（issue：ClientIP 竞态）。
		var clientIP string
		if h.cfg.Upstream.PassthroughIP {
			clientIP = upstream.ExtractClientIP(r)
		}
		// 传 r.Context()：客户端断连/请求取消立即中断在途上游调用并释放租约，
		// 不再让"幽灵请求"占满账号在途名额直到 IdleTimeout。
		if !h.cfg.Pool.CanDispatch(acct, bareModel) {
			fail(acct.UID)
			break
		}
		single = single || h.cfg.Pool.FixedAccountsEnabled()
		dispatch := h.cfg.Upstream.ChatStreamContext
		ctx := inferenceCtx
		var trace dispatchTrace
		// An explicitly selected route is never a hint to try a different
		// exit. Only the existing pre-connect, named-to-named handoff is safe.
		fixedRoute := direct || acct.ProxyName != ""
		if direct {
			st.line = upstream.DirectRouteName
		}
		if single || fixedRoute {
			dispatch = h.cfg.Upstream.ChatStreamOnce
			ctx = trace.watch(ctx)
		}
		origin := captureIdentity(acct)
		observation := h.cfg.Pool.BeginCacheObservation(acct)
		rc, status, respBody, terr := dispatch(ctx, acct, body, clientIP, chatMeta)
		// 分类信封一次成型：upstream 已在错误路径返回 *upstream.Error（Kind +
		// Retry-After 头解析，见 ChatStreamContext 注释）。传输层错误（非 *Error）走
		// 抖动换号分支；防御分支（terr 为 nil 但 status>=400，如 ErrNone 兜底）回落
		// HTTPError 以保留相同的分类及脱敏语义。
		var uerr *upstream.Error
		if errors.As(terr, &uerr) {
			status = uerr.Status
		}
		if uerr == nil && terr != nil {
			// 网络层抖动：只换号，不喂熔断计数（传输层错误对连续失败连坐熔断过于严苛）。
			// 连败兜底（issue #114）：喂连败计数——连不上上游是「不知道原因的失败」，
			// 连败 N 次临时出池，单次/偶发不罚（NoteFailures 内部达阈才动作）。
			// 上游 client 已打 transport error 日志。
			st.status = http.StatusServiceUnavailable
			lastErr, lastTransportFailure = terr, true
			if single && !direct && !routeChanged && i+1 < h.cfg.MaxRotate && status == 0 && r.Context().Err() == nil &&
				trace.notConnected(terr) && h.cfg.Pool.ReplaceDisconnected(acct, bareModel, upstream.RouteNames()) {
				routeChanged = true
				realm = acct.NativeRealm()
				crossMode = ""
				fail(acct.UID)
				lastErr = nil
				continue
			}
			h.cfg.Pool.NoteFailures(acct.UID, origin.scope)
			fail(acct.UID)
			if single || fixedRoute || !rotateBackoff(i, r.Context()) {
				break // ctx 取消：终止轮转（传输层错误换号退避，WAF P0-2）
			}
			continue
		}
		if uerr == nil && status >= 400 {
			uerr = upstream.HTTPError(status, nil, string(respBody))
			respBody = []byte(upstream.SafeErrorBody(string(respBody)))
		}
		if uerr != nil {
			kind := uerr.Kind
			if uerr.RequestRejected() {
				st.status = writeRequestRejection(w, uerr)
				return
			}
			if upstream.StopAuthDispatch(kind) {
				h.noteAuthFailure(acct, uerr, false, origin)
				fail(acct.UID)
				st.status = http.StatusServiceUnavailable
				writeAuthFailure(w, uerr)
				return
			}
			if status < 400 {
				status = http.StatusBadGateway
			}
			st.status = status
			if kind == upstream.ErrContentBlocked {
				// 内容命中网关内容防火墙：立即回客户端，**不轮转**——换任何账号都会撞同一
				// 审核，轮转纯属浪费时间。不罚账号（ErrContentBlocked 分支无冷却/熔断/NoteError）。
				// error-passthrough：message 装上游 body 原文（code/msg/requestId 原样，
				// 任务书授权上游错误码/账号语义对客户端可见），不再改写成网关固定文案。
				h.applyErrorPolicy(acct.UID, kind, string(respBody), bareModel, uerr, origin.scope)
				fail(acct.UID)
				msg := string(respBody)
				if strings.TrimSpace(msg) == "" {
					// 空 body 兜底：无上游原文可透传，保留可读分类文案（不编造原文）。
					msg = "content blocked by upstream content firewall"
				}
				writeOpenAIErrorHint(w, http.StatusBadRequest, "content_blocked", msg,
					h.hintOf(upstream.ErrContentBlocked, string(respBody), bareModel, reqHasImage, uerr))
				st.status = http.StatusBadRequest
				return
			}
			// 11115「prompt is too long」：立即透传上游原文回客户端，**不罚号不轮转**
			// ——上下文超限是请求的问题（同一 body 换任何号都超限，白扔健康号配额；
			// 与 WAF IP fail-fast 同哲学：确定与账号无关的错误直接终止轮转）。
			// applyErrorPolicy ErrPromptTooLong 分支零动作（不冷却/不熔断/不 NoteError，
			// 不喂连败），fail 只释放租约。error-passthrough：message 装上游 body 原文
			// （code/msg/requestId 原样，含真实 token 数与上限值——上游原文是最有价值
			// 的错误信息，客户端必须看到，禁止固定词覆盖）。
			if kind == upstream.ErrPromptTooLong {
				h.applyErrorPolicy(acct.UID, kind, string(respBody), bareModel, uerr, origin.scope)
				fail(acct.UID)
				writeOpenAIErrorHint(w, http.StatusBadRequest, "prompt_too_long", promptTooLongMessage(string(respBody)),
					h.hintOf(upstream.ErrPromptTooLong, string(respBody), bareModel, reqHasImage, uerr))
				st.status = http.StatusBadRequest
				return
			}
			// 图片格式/数据无效：立即透传上游原文回客户端，不罚号不轮转。
			// 同一 body 换账号仍是同样的解析结果，轮转只会放大无效请求。
			if kind == upstream.ErrImageInvalid {
				h.applyErrorPolicy(acct.UID, kind, string(respBody), bareModel, uerr, origin.scope)
				fail(acct.UID)
				msg := string(respBody)
				if strings.TrimSpace(msg) == "" {
					msg = "image request was rejected by upstream"
				}
				writeOpenAIErrorHint(w, http.StatusBadRequest, "image_invalid", msg,
					h.hintOf(upstream.ErrImageInvalid, string(respBody), bareModel, reqHasImage, uerr))
				st.status = http.StatusBadRequest
				return
			}
			// 11101 unsupported content type（input_audio / video 等）：请求内容决定，
			// 同 body 换任何账号都是同一个解析错误。首遇 400 透传原文，不轮转、不罚号
			// （issue #530：此前按 ErrBadParams 轮完整池，最后把 400 包装成 503）。
			if kind == upstream.ErrUnsupportedContent {
				h.applyErrorPolicy(acct.UID, kind, string(respBody), bareModel, uerr, origin.scope)
				fail(acct.UID)
				msg := string(respBody)
				if strings.TrimSpace(msg) == "" {
					msg = "request contains a content type this model does not accept"
				}
				writeOpenAIErrorHint(w, http.StatusBadRequest, "unsupported_content", msg,
					h.hintOf(kind, string(respBody), bareModel, reqHasImage, uerr))
				st.status = http.StatusBadRequest
				return
			}
			// 11151「对话里有空消息」：请求内容的问题（同一 body 换任何号都一样）。
			// 以前它落通用 4xx → 只换号不罚号，轮一圈后拿 503 收场（issue #203：客户端
			// 看到「服务暂时不可用」，而真实原因只是某条消息内容为空）。这里直接 400 +
			// 上游原文（含 code/requestId，客户端按它自查），不罚号、不轮转。
			if kind == upstream.ErrEmptyMessage {
				h.applyErrorPolicy(acct.UID, kind, string(respBody), bareModel, uerr, origin.scope)
				fail(acct.UID)
				msg := string(respBody)
				if strings.TrimSpace(msg) == "" {
					msg = "a message in the conversation has empty content"
				}
				writeOpenAIErrorHint(w, http.StatusBadRequest, "empty_message", msg,
					h.hintOf(kind, string(respBody), bareModel, reqHasImage, uerr))
				st.status = http.StatusBadRequest
				return
			}
			// 11148 is deterministic for this request body. Return immediately without
			// rotating accounts or incrementing account failure counters.
			if kind == upstream.ErrToolCallMismatch {
				fail(acct.UID)
				writeOpenAIErrorHint(w, http.StatusBadRequest, "tool_call_mismatch",
					string(respBody), h.hintOf(kind, string(respBody), bareModel, reqHasImage, uerr))
				st.status = http.StatusBadRequest
				return
			}
			// 上游明确声明 retry_policy.retry=false 的参数错误：换账号不会改变
			// 请求体，立即 400 透传原文，不轮转、不罚号（issue #577）。
			if kind == upstream.ErrBadParams && upstream.RetryDisabled(respBody) {
				h.applyErrorPolicy(acct.UID, kind, string(respBody), bareModel, uerr, origin.scope)
				fail(acct.UID)
				msg := string(respBody)
				if strings.TrimSpace(msg) == "" {
					msg = "request parameters were rejected by the upstream service"
				}
				writeOpenAIErrorHint(w, http.StatusBadRequest, "invalid_request", msg,
					h.hintOf(kind, string(respBody), bareModel, reqHasImage, uerr))
				st.status = http.StatusBadRequest
				return
			}
			// 11133「Invalid request parameters」：上游对**请求本身**的拒绝（如 Kimi 系
			// 模型要求工具 schema 里 enum 必须带 type，缺了整单 400）。同一 body 换任何
			// 账号都会得到同一个 400 —— 轮转只会把无效请求放大 MaxRotate 倍，而
			// ErrClient 默认策略里的 NoteFailures 还会把健康账号的连败计数喂高、临时
			// 踢出池（现场实测：一次连续探测把 healthy 从 19 打到 7）。
			// 因此这里 fail-fast：400 + 上游原文，不轮转、不罚号（本分支不进
			// applyErrorPolicy，ErrClient 的 NoteFailures 不会执行）。
			if kind == upstream.ErrClient && strings.Contains(string(respBody), "11133") {
				fail(acct.UID)
				msg := string(respBody)
				if strings.TrimSpace(msg) == "" {
					msg = "request parameters were rejected by the model provider"
				}
				writeOpenAIErrorHint(w, http.StatusBadRequest, "invalid_request", msg,
					h.hintOf(kind, string(respBody), bareModel, reqHasImage, uerr))
				st.status = http.StatusBadRequest
				return
			}
			if kind == upstream.ErrSoftRate {
				// 即使池里另有可用账号，也要向客户端保留当前请求的等待指示。
				if at := rateReset(string(respBody), uerr); !at.IsZero() {
					uerr.RetryAfter = time.Until(at)
				}
			}
			// 非认证业务错误保留经上游层脱敏的完整响应，不丢失分类或等待依据。
			if len(respBody) > 0 {
				uerr.Msg = string(respBody)
			}
			if h.modelBusy(w, st, dispatchRealm, bareModel, uerr) {
				return
			}
			lastErr = uerr
			h.applyErrorPolicy(acct.UID, kind, string(respBody), bareModel, uerr, origin.scope)
			fail(acct.UID)
			// 网关已拒绝这次请求，保留软冷却和跨请求诊断，不再换账号重发。
			if kind == upstream.ErrWafBlock {
				h.wafIP.noteWaf(acct.UID)
				break
			}
			if single || fixedRoute || uerr.StopsReplay() || uerr.Status < 400 || !rotateBackoff(i, r.Context()) {
				break // ctx 取消：终止轮转（分类错误换号退避，WAF P0-2）
			}
			continue
		}
		// HTTP 200 可能只有错误帧。读完响应后才记成功、解除 11102 负缓存和写粘性。
		noteSuccess := func(usage map[string]any, complete bool) {
			if complete {
				h.cfg.Pool.ObserveCache(observation, usage)
			}
			h.cfg.Pool.NoteSuccessFor(acct, origin.current)
			if h.cfg.Pool.AuthByUID(acct.UID) != acct || !origin.current() {
				return
			}
			h.cfg.Pool.BlockModelClear(acct.UID, bareModel, origin.scope)
			h.cfg.Pool.NoteModelSuccess(acct.UID, bareModel, origin.scope)
			if !h.cfg.Pool.SingleAccountEnabled() && stickyKey != "" && h.cfg.Session != nil && !rotateMode {
				h.cfg.Session.Bind(stickyKey, acct.UID)
			}
		}
		if peek.Stream {
			// 流式：透传结束后立即关闭上游 body，避免 defer 在轮转场景下堆积 fd。
			st.status = http.StatusOK
			stats := newChatStatsReaderSince(rc, st.start)
			// gateway_hint（SSE）：成功状态 200 已开流，中途 error 帧透传时附加
			// hint 字段（hintFn 惰性求值——正常流零开销，只有真撞到 error 帧才
			// 组装请求上下文做判定）。
			var firstResponse http.ResponseWriter
			var usage map[string]any
			sErr := upstream.StreamWithUsage(w, stats, upstream.ChatRetryAfter(rc), upstream.FrameHintFunc(func() upstream.HintContext {
				return h.hintContext(bareModel, reqHasImage)
			}), func(first *upstream.Error) bool {
				if first.Kind.Throttled() || first.RequestRejected() {
					firstResponse = w
					return true
				}
				return false
			}, &usage)
			if sErr == nil {
				noteSuccess(usage, true)
			} else if errors.As(sErr, &uerr) {
				if uerr.RequestRejected() {
					rc.Close()
					st.ttfb = stats.TTFB()
					st.status = writeRequestRejection(firstResponse, uerr)
					return
				}
				// 已开流时只记录失败，不重发请求或重复写入错误。
				if !h.modelBusy(firstResponse, st, dispatchRealm, bareModel, uerr) {
					st.status = h.noteChatFrameError(acct, bareModel, uerr, origin)
					fail(acct.UID)
					if firstResponse != nil {
						// 还没有写入任何帧，复用非流式 429 响应及等待时间，不再派发。
						rc.Close()
						lastErr = uerr
						break
					}
				}
			} else if upstream.IsEmptyStreamError(sErr) {
				// 上游 200 但空流（0 有效帧）：StreamHint 已写 error 帧 + [DONE]
				// 兜底（HTTP 头已发出只能 200），但这是上游缺陷不是成功——日志/
				// 状态收敛到 502 观测，与非流式 Aggregate 空流→502 upstream_parse
				// 同语义（此前 `_ =` 吞错把失败流记成 200，运维看到假成功）。
				// 只认 IsEmptyStreamError：客户端断连的写失败不误标（人已走，
				// 502 观测没有意义）。
				st.status = http.StatusBadGateway
				log.Printf("WARN: [server] stream acct=%s model=%s: empty upstream stream (200+0 frames)", logfmt.Label(acct.UID, acct.Nickname), bareModel)
			} else if upstream.IsTruncatedStreamError(sErr) {
				// 上游 200 但流中途断掉（转发过内容帧、无 finish_reason、无 [DONE]）：
				// StreamHint 已在 [DONE] 之前补一条 error 帧（客户端由此判失败而非
				// 「完成」）。这里同样把日志/状态收敛到 502 —— 不这么做，日志里留下
				// 的是一条 tok=... 的假成功，正是本问题此前查不出来的原因。
				st.status = http.StatusBadGateway
				log.Printf("WARN: [server] stream acct=%s model=%s: upstream truncated (no finish_reason/[DONE])", logfmt.Label(acct.UID, acct.Nickname), bareModel)
			}
			st.ttfb = stats.TTFB()
			// usage 缺失时保留 chatStat.toks 的 -1 哨兵（观测缺失 → 显示 "-"），
			// 不写入零值——否则「没观测到 usage」被伪造成「测得 0 token」，
			// 与非流式走 completionTokens 返回 -1 的口径不一致。
			toks, hasUsage := stats.Tokens()
			if hasUsage {
				st.toks = toks
			}
			// metrics 采集：token 三段 + 缓存三段 + 真实扣费（供 /v1/stats）。
			// 与成本账本同源同口径（都读末帧 usage），故此处一并带出，避免二次解析。
			st.hasUsage = hasUsage
			st.prompt = stats.PromptTokens()
			st.cacheHit, st.cacheMiss, st.cacheWr = stats.CacheTokens()
			if credit, ok := stats.Credit(); ok {
				st.credit = credit
				st.hasCredit = true
			}
			// 成本账本：末帧 usage 带 credit 与 token 总数时记录实测单价，
			// 供下次选号把免费/便宜的号排在前面。
			if credit, ok := stats.Credit(); ok {
				if sErr == nil {
					h.cfg.Pool.NoteModelCost(acct.UID, bareModel, credit, stats.TotalTokens(), origin.scope)
				} else {
					h.cfg.Pool.NoteInterruptedCost(acct.UID, bareModel, credit, origin.scope)
				}
			} else if hasUsage {
				// R9(c) 防护观测：usage 存在但 credit 缺失（如 global SSE 末帧未带 credit）。
				// 不算合法成本观测（缺失≠0），仅记一条 WARN 协助排障，绝不写入账本。
				log.Printf("WARN: [server] stream usage without credit acct=%s model=%s (no cost observation)", logfmt.Label(acct.UID, acct.Nickname), bareModel)
			}
			rc.Close()
			return
		}
		var complete bool
		resp, err := upstream.AggregateWithCompletion(rc, &complete)
		rc.Close()
		if err != nil {
			if errors.As(err, &uerr) {
				if uerr.RequestRejected() {
					st.status = writeRequestRejection(w, uerr)
					return
				}
				if h.modelBusy(w, st, dispatchRealm, bareModel, uerr) {
					return
				}
				st.status = h.noteChatFrameError(acct, bareModel, uerr, origin)
				fail(acct.UID)
				if upstream.IsAuthFailure(uerr.Kind) {
					writeAuthFailure(w, uerr)
					return
				}
				if st.status == http.StatusTooManyRequests || st.status == http.StatusServiceUnavailable {
					lastErr = uerr
					break
				}
				writeOpenAIErrorHint(w, st.status, uerr.Kind.String(), uerr.Msg,
					h.hintOf(uerr.Kind, uerr.Msg, bareModel, reqHasImage, uerr))
				return
			}
			// 上游流解析失败：客户端还没看到任何输出，回 502 并告知原因。
			writeOpenAIError(w, http.StatusBadGateway, "upstream_parse", err.Error())
			st.status = http.StatusBadGateway
			return
		}
		usage, _ := resp["usage"].(map[string]any)
		noteSuccess(usage, complete)
		writeJSON(w, http.StatusOK, resp)
		st.status = http.StatusOK
		st.toks = completionTokens(resp)
		// 成本账本（非流式）：从聚合响应的 usage 取 credit 与 token 总数。
		if credit, total, ok := usageCreditTotal(resp); ok {
			h.cfg.Pool.NoteModelCost(acct.UID, bareModel, credit, total, origin.scope)
		}
		// metrics 采集（非流式）：与流式同口径，从同一份 usage 带出。
		fillStatFromUsage(st, resp)
		return
	}
	if guard.reportPreflightFailure(w, st) {
		return
	}
	if guard.denied > 0 && lastErr == nil {
		st.status = http.StatusServiceUnavailable
		st.reserveDenied = true
		guard.reserveUnavailable(w)
		return
	}
	// 认证失败已单独处理。限流和排队返回 429，其余暂不可用返回 503。
	// 保留去敏后的业务诊断信息，并按当前版本与模型补充匿名不可用原因。
	status := http.StatusServiceUnavailable
	code := "no_healthy_account"
	msg := "all accounts are temporarily unavailable, please retry later"
	// gateway_hint（末端透传）：上游错误按 Kind + 原文 + 请求形态判定（11133/11135
	// 在 hint 层自带形态判定，ErrClient 家族也能带上 hint）；本地调度类错误
	// （无上游原文）固定 no_healthy_account hint。
	hint := upstream.NoHealthyAccountHint()
	var ue *upstream.Error
	hasUpstreamError := errors.As(lastErr, &ue)
	reason := h.availability(w, realm, bareModel, ue)
	if hasUpstreamError {
		hint = h.hintOf(ue.Kind, ue.Msg, bareModel, reqHasImage, ue)
		switch ue.Kind {
		case upstream.ErrSoftRate:
			status = http.StatusTooManyRequests
			code = "rate_limit_exceeded"
			msg = "The upstream service is rate limited. Please wait before retrying."
		case upstream.ErrUpstreamQueue:
			// 排队是全局队列，不是账号问题；仍返回 429 让客户端等待。
			status = http.StatusTooManyRequests
			code = "rate_limit_exceeded"
			msg = "upstream model is queueing: peak-hour wait list, please retry later"
		case upstream.ErrWafBlock:
			code = "waf_blocked"
			msg = "Upstream firewall rejected the request. Please wait before retrying."
			if h.wafIP.active() {
				// IP 级拦截措辞（fail-fast 终止路径）：空 body 时给出明确可读文案——
				// 网关出口 IP 被 WAF 拦截、轮转已止损、窗口 X 秒后自动解除。客户端
				// 提前重试无意义（换号不换 IP）；有上游原文时原文优先（下方统一）。
				code = "waf_ip_blocked"
				msg = "waf ip-level block: upstream firewall is blocking the gateway IP, rotation stopped; retry after the block window expires"
			}
		}
		if ue.Kind.Throttled() && ue.RetryAfter > 0 && ue.RetryAfter <= upstream.MaxRetryAfter {
			// 首帧及聚合错误只用最终的 Retry-After。旧正文可能携带冲突的
			// retry_policy 和其他请求的标识，保留固定业务码供面板区分等待原因。
			switch ue.Code {
			case "429", "6004", "6020", "14003":
				// 仅保留与实际等待头一致的重置时刻，不带回原始消息。
				if at, ok := upstream.ParseRateReset(ue.Msg); ok && at.After(time.Now()) {
					if wait, ok := upstream.ParseRetryAfter(w.Header()); ok && (time.Until(at)-wait).Abs() < 2*time.Second {
						msg += " Reset at " + at.In(upstream.SoftRateResetLoc()).Format("2006-01-02 15:04:05") + " UTC+8."
					}
				}
				public, _ := json.Marshal(map[string]string{"code": ue.Code, "msg": msg})
				msg = string(public)
			}
		} else if s := strings.TrimSpace(ue.Msg); s != "" {
			// 上游原文优先：透传 code/msg/requestId，不拼接本地前缀。
			msg = s
		}
	}
	if single && ue != nil && ue.Kind == upstream.ErrSoftRate {
		msg = "The active account is rate limited. Please wait before retrying."
	}
	if lastTransportFailure && lastErr != nil && ue == nil && reason == "" {
		reason = "upstream_unreachable"
	}
	writeOpenAIErrorReason(w, status, code, msg, hint, reason)
	st.status = status
}

// promptTooLongMessage 11115 透传 message：上游 body 原文（含真实 token 数/
// 上限值/requestId，客户端自行排查）；空 body 兜底为可读分类短文案（不编造原文）。
func promptTooLongMessage(body string) string {
	if strings.TrimSpace(body) == "" {
		return "prompt is too long"
	}
	return body
}

// rotateBackoff 轮转间指数退避 + 抖动（WAF 403 修复 P0-2，报告 §6）：
// 第 i 次轮转失败（continue 换号前）等待 backoffAfter(i)（500ms·2^i 封顶 8s，
// ±25% 抖动），ctx 取消（客户端断连/优雅停机）返回 false——调用方立即终止轮转
// （客户端已走，换号重试无意义）。退避是「换号前歇一下」让上游频控窗口滑过；
// 正常单号请求（首次成功）不经过本函数，零开销。
func rotateBackoff(i int, ctx context.Context) bool {
	d := backoffAfter(i)
	if d <= 0 {
		return ctx.Err() == nil
	}
	if !sleepCtx(ctx, d) {
		log.Printf("WARN: [server] rotate backoff aborted: ctx cancelled")
		return false
	}
	return true
}

// applyErrorPolicy 按错误分类对账号施加冷却/禁用/熔断策略（最终版状态机）。
// kind 是唯一权威分类（来自 upstream.Classify / ChatStreamContext 的 *Error 信封），
// 此处不再按原始 status 二次判断。仅在 chatCompletions 轮转循环内调用：内容拦截
// 会立即 400 返回，其余种类 continue 换号（continue 前由 rotateBackoff 退避）。
//
// 十条路径，各司其职：
//   - ErrHardCredit → CooldownUntilTomorrow4AM：即时硬冷却到次日 04:00（等签到恢复）。
//   - ErrSoftRate → 优先对齐上游重置墙钟（带「将在 … 重置」时 6004 走模型级豁免、
//     非 6004 走账号级，均不指数堆加）；无重置时间才走有界退避（soft_rate 基数起、
//     softStreak 翻倍、封顶 soft_rate_max，冷却中兜底探测不翻倍）。P1-2 后冷却时长
//     优先采信 Retry-After 头（uerr.RetryAfter，body 文案墙钟之外的头形态来源）。
//   - ErrWafBlock → 账号级软冷却（WAF 403 修复 P0-1）：**不 Disable**——WAF 403 是
//     IP/指纹维频控信号（报告 §6：双账号 403 后账号本身健康），罚过即走、到期自愈。
//     时长优先 Retry-After 头（P1-2）；缺失按 wafCooldownBase(60s) 起 · 2^softStreak
//     封顶 soft_rate_max 的既有 CooldownSoftRate 有界退避（比 429 的 soft_rate 严：
//     基数小但响应快；WAF 信号带 IP 级粘性故指数升级保底存在）。基数经 jitterDur
//     抖动（复用 backoff.go 单一抖动来源，防多账号同相位冷却到期再聚团）。
//   - ErrNotFound → Cooldown(CoolSoft, notFoundCooldown 固定 60s)：短冷却防雪崩，不随 soft_rate 退避。
//   - 认证失败由 noteAuthFailure 在调用前按发出请求时的凭据记录。
//   - ErrContentBlocked → 不罚账号，直接回 400 content_blocked，不改写或重发。
//   - ErrBadParams → 不罚账号（无冷却/熔断/NoteError，同 ErrContentBlocked 待遇），但仍轮转。
//   - ErrPromptTooLong → 11115「prompt is too long」：请求的问题不是账号的问题
//     （同一 body 换任何号都超限）。零动作（不冷却/不熔断/不 NoteError、不喂连败，
//     同 ErrContentBlocked 待遇），chatCompletions 已直接透传原文返回不轮转——
//     该分支只为文档完备，不指望走到换号路径。
//   - ErrImageInvalid → 图片格式/数据无效：请求的问题不是账号的问题（同一 body
//     换任何号都会得到相同的解析错误）。零动作（不冷却/不熔断/不 NoteError、
//     不喂连败），chatCompletions 已直接透传原文返回不轮转。
//   - ErrUnsupportedContent → 11101 不支持的内容类型（input_audio / video 等）：
//     同属请求内容决定的错误，零动作、fail-fast 透传，不轮转。
//   - ErrServer → NoteError：喂单一连续失败计数器 fails + 累计错误 errTotal，
//     达到 breakerThreshold 触发熔断（指数退避）。
//   - ErrModelBlocked → BlockModelBackoff：(账号, 模型) 11102 负缓存避让（复用 modelCooldowns
//     机制，Until=指数退避 TTL，选号侧 healthyForModel 避开，切模型即可用）。
//   - ErrFallbackModelMissing → 兼容历史分类，不罚账号。
//   - 其他（default：ErrClient/ErrNone）→ 只换号不罚（防雪崩），不喂熔断；ErrClient
//     额外喂连败计数（NoteFailures，issue #114）：未知 4xx 连败 N 次临时出池——
//     「不知道原因的兜底」，与冷却「知道原因的惩罚」并存取更长者不叠加（health
//     或门；带权威分类的错误不喂连败，防重复计罚）。ErrNone 零防御路径不喂。
//
// body 仅在 ErrSoftRate 分支用于识别上游 6004 模型级限流并解析重置时间；model 为请求
// 携带的模型名（触发 6004 时记录以便后续切模型豁免）。uerr 是 ChatStreamContext 返回的
// 分类信封（可携带 RetryAfter，P1-2）；零值/防御路径下为 nil，冷却时长回落既有计算。
//
// 恢复出口：CoolSoft/CoolHard 各自到期自动恢复；熔断按其指数退避截止到期；
// 成功（NoteSuccess）清 fails/熔断；签到解冻（ReenableIfCredits→reviveCoolingLocked）只清冷却，不动熔断。
// upstreamCodeLabel 给「禁用/冷却理由」用的短标签：优先取响应体里的**真实业务码**
// （数字，或 11-128 这种带横线的字符串），取不到再回落到 HTTP 状态。
//
// 不写死具体码是刻意的（issue #201 缺陷 1）：这条分支历史上只见过 11140，于是理由
// 里写死了它；现场实际是 `http 400 + code 11-128`，排障的人拿着 11140 去搜方向全错
// （11140 指向"UA 平台段送错"，而真实原因是渠道校验）。
func upstreamCodeLabel(body string, uerr *upstream.Error) string {
	if code := upstream.CodeOf(body); code != "" {
		if uerr != nil && uerr.Status > 0 {
			return fmt.Sprintf("code %s, http %d", code, uerr.Status)
		}
		return "code " + code
	}
	if uerr != nil && uerr.Status > 0 {
		return fmt.Sprintf("http %d", uerr.Status)
	}
	return "unknown code"
}

func (h *Handler) applyErrorPolicy(uid string, kind upstream.ErrKind, body, model string, uerr *upstream.Error, scope ...pool.ReplyScope) {
	switch kind {
	case upstream.ErrHardCredit:
		// 402 + 余额关键词即积分耗尽：同步冷却到次日 04:00（签到任务 09/21 点恢复），
		// 不需要异步核查，不再重发本次请求。
		h.cfg.Pool.CooldownUntilTomorrow4AM(uid, "余额不足", scope...)
	case upstream.ErrSoftRate:
		// 统一对齐上游重置时间（重构核心）：只要 body 带「将在 … 重置」，无论业务
		// code 是 6004 还是 11140 rate-limiting 等形态，都精确冷却到该墙钟、绝不
		// softStreak 指数堆加。
		//   - 模型级（6004）→ CooldownSoftForModel：写 modelCooldowns[model]，切模型
		//     豁免（既有 issue #31 语义）。
		//   - 账号级（非 6004）→ CooldownSoftRate：写账号级 until，不产生模型豁免
		//     （普通账号级限流不该因切模型绕过）。
		// 6004 始终按模型级冷却（即使没有解析出重置时间也走模型级有界退避），
		// 绝不回落账号级冷却而连带封掉其它模型；非 6004 才按账号级处理。
		modelLimit := model != "" && (upstream.IsModelRateLimit(body) || (uerr != nil && uerr.Code == "6004"))
		resetAt := rateReset(body, uerr)
		if modelLimit {
			h.cfg.Pool.CooldownSoftForModel(uid, h.cfg.SoftCooldown, resetAt, model, "6004 model rate limit", scope...)
			return
		}
		if !resetAt.IsZero() {
			h.cfg.Pool.CooldownSoftRate(uid, h.cfg.SoftCooldown, resetAt, "429 rate limit", scope...)
			return
		}
		// 无重置时间 → 账号级有界退避（soft_rate 基数起、softStreak 翻倍、封顶
		// soft_rate_max）；已在冷却中的兜底探测不翻倍（见 CooldownSoftRate）。
		h.cfg.Pool.CooldownSoftRate(uid, h.cfg.SoftCooldown, time.Time{}, "429 rate limit", scope...)
	case upstream.ErrWafBlock:
		// P0-1：WAF 403（无业务信封拦截形态）。软冷却复用 CooldownSoftRate 家族
		// （不新建平行冷却系统）：基数 wafCooldownBase（60s，抖动后落 [45s,75s]）、
		// softStreak 指数升级、封顶 soft_rate_max、冷却中兜底探测不翻倍——全部继承
		// 既有语义。Retry-After 头优先（P1-2，WAF 拦截页可能带该头）。不 Disable。
		if uerr != nil && uerr.RetryAfter > 0 {
			h.cfg.Pool.CooldownSoftRate(uid, jitterDur(wafCooldownBase), time.Now().Add(uerr.RetryAfter), "waf 403 block (retry-after)", scope...)
			return
		}
		h.cfg.Pool.CooldownSoftRate(uid, jitterDur(wafCooldownBase), time.Time{}, "waf 403 block", scope...)
	case upstream.ErrUpstreamQueue, upstream.ErrModelBusy:
		// 排队和模型繁忙都不应冷却、计数或禁用账号。
	case upstream.ErrNotFound:
		// 404 短冷却（软冷却），防雪崩。固定 notFoundCooldown，不随 soft_rate 退避：
		// 偶发路径缺失不是限流信号，不该按限流惩罚升级。
		h.cfg.Pool.Cooldown(uid, pool.CoolSoft, notFoundCooldown, "upstream 404", scope...)
	case upstream.ErrAccountFault:
		// 账号级授权/配额故障按 msg 分野（口径与 Classify 的 accountFaultRule 一致）：
		//   - "request illegal"（本机实测是 11-128；历史注释里的 11140 是 403 平台段
		//     错误场景）→ 账号级**授权封禁**：软冷却到期也不会自动恢复（需重新 OAuth
		//     登录），到期后重新选号只会再撞一次同样的答复、白费一次轮换——硬禁用
		//     （Disable），不再参与选号。/status 以 disabled + disabled_reason 呈现。
		//   - "conversation id missing"（同为 11-128）→ 上游**按账号灰度**启用的渠道
		//     校验（issue #193）。出站已补会话头族（session.ConversationIDForHeaders），
		//     仍撞上说明该账号被灰度到了别的口径：按账号级**软冷却**处理 —— 只换号不
		//     禁用（灰度随时可能放开，禁用会让用户白重新登录），但必须把它暂时挪出池子，
		//     否则它留在池里"显示健康、每次被选中都失败"（issue #201 缺陷 2）。
		//   - 14017（trial not activated）→ register 未完成，补完 register 后可能自愈，
		//     **保持软冷却**（禁用会让用户补完 register 后仍无法用）。
		// 这些拒绝都终止当前请求，按错误类型分别记录账号状态。
		// 大小写不敏感（与 Classify 的 marker 匹配同口径）。
		lowerBody := strings.ToLower(body)
		// **渠道校验必须判在「request illegal」之前**（用户报告 2026-10-17）：同一次
		// 渠道校验会随封套给出不同的 msg（`request illegal` / `conversation id missing`
		// / 中文「没通过渠道校验」），而按 msg 分野时 `request illegal` 那条会**硬禁用**
		// 账号 —— 于是被校验到的号在面板上显示「已禁用（需重新登录）」，用户以为凭证
		// 坏了去重扫，扫完还是被禁（凭证从来没问题）。账号本身是好的，禁用是误判。
		// 渠道校验属于本次请求，不清凭证、不标禁用。
		if uerr.RequestRejected() || upstream.IsChannelCheck(body) {
			// 错误摘要可能已脱敏，优先使用解析原始信封时得到的判据。
			return
		}
		if upstream.IsUpstreamRestriction(body) {
			// 11140 + 「账号存在异常行为，已被限制使用」= 上游账号封禁，需向腾讯申诉；
			// 重新登录不能解除，也不该在池子里反复重试。
			//
			// 0043 曾把它当「可自行恢复」做 45 分钟软冷却，但现场反馈是账号一直在
			// 「冷却中」循环、面板看不出哪个号被封（issue #376）；这里恢复为明确
			// 禁用并写清原因 —— 面板据此显示「账号被封禁」、移出重登队列、停止
			// 继续消耗请求（与 #361 的封禁展示同一口径）。
			h.cfg.Pool.Disable(uid, "account banned by upstream ("+
				upstreamCodeLabel(body, uerr)+
				", 账号存在异常行为/已被限制使用, appeal required, re-login ineffective)", scope...)
			return
		}
		if strings.Contains(lowerBody, "request illegal") {
			// 理由里带**响应自己的码**（issue #201 缺陷 1：此前写死 11140，而真实响应
			// 是 http 400 + code 11-128 —— 按 11140 去搜会把排障方向带偏）。
			h.cfg.Pool.Disable(uid, fmt.Sprintf(
				"account banned by upstream (request illegal, %s), re-login required",
				upstreamCodeLabel(body, uerr),
			), scope...)
			return
		}
		if strings.Contains(lowerBody, "conversation id missing") {
			h.cfg.Pool.Cooldown(uid, pool.CoolSoft, h.cfg.SoftCooldown,
				"channel check (conversation id missing, "+upstreamCodeLabel(body, uerr)+")", scope...)
			return
		}
		h.cfg.Pool.Cooldown(uid, pool.CoolSoft, h.cfg.SoftCooldown, "account fault (14017)", scope...)
	case upstream.ErrServer:
		// 5xx 上游故障：Classify 已把 ≥500 判为 ErrServer，在此喂熔断计数（不再手写 status>=500）。
		h.cfg.Pool.NoteError(uid, scope...)
	case upstream.ErrContentBlocked:
		// 内容策略拦截：内容问题非账号问题，不罚账号（无冷却/熔断/NoteError）。
		// chatCompletions 直接返回 400 content_blocked，不修改内容、不重发。
	case upstream.ErrEmptyMessage:
		// 11151 空消息：请求的问题（同 body 换号结果不变），零动作 —— 不冷却/不熔断/
		// 不 NoteError，由 chatCompletions 的 fail-fast 分支直接 400 透传（issue #203）。
	case upstream.ErrPromptTooLong:
		// 11115「prompt is too long」：请求的问题不是账号的问题（同一 body 换任何
		// 号都超限）。零动作（不冷却/不熔断/不 NoteError，同 ErrContentBlocked
		// 待遇），chatCompletions 已直接透传原文返回不轮转——该分支只为文档完备，
		// 不指望走到换号路径。
	case upstream.ErrImageInvalid:
		// 图片格式/数据无效：请求的问题不是账号的问题（同一 body 换任何号都会
		// 得到相同解析错误）。零动作，chatCompletions 已 fail-fast 透传。
	case upstream.ErrUnsupportedContent:
		// 11101 unsupported content type（input_audio / video 等）：同样是请求内容
		// 决定的错误（issue #530）。零动作，chatCompletions 已 fail-fast 透传。
	case upstream.ErrBadParams:
		// 请求体解析失败（400 + Unmarshal chat params failed / 11101）：发给上游的 body
		// 有问题（网关截断已由 413 消灭，剩余为客户端畸形 JSON）。换了账号照样 400，
		// 不罚账号（无冷却/熔断/NoteError，同 ErrContentBlocked 待遇）；但**仍然轮转**
		// ——不同账号可能有不同的模型权限，值得换号再试一次。
	case upstream.ErrFallbackModelMissing:
		// 保留旧错误码兼容性，当前聊天请求只走已声明的接口。
	case upstream.ErrModelBlocked:
		// 11102 表示此后端找不到模型。只记录该账号与模型的负缓存，
		// 到期时间由账号池的退避参数决定，不修改 6004 的独立重置时间。
		h.cfg.Pool.BlockModelBackoff(uid, model, upstream.ModelBlockReason, scope...)
	default:
		// 其余（ErrClient/ErrNone）：只换号不罚（防雪崩），不喂熔断。
		// ErrClient（未知 4xx）喂连败计数（issue #114）：连续 N 次该形态失败 →
		// 账号临时出池（NoteFailures 达阈降权），单次/偶发不罚（不误伤）。ErrNone
		// 到这里属防御路径（status>=400 但分类成功），语义不明不喂。
		if kind == upstream.ErrClient {
			h.cfg.Pool.NoteFailures(uid, scope...)
		}
	}
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

func writeJSON(w http.ResponseWriter, status int, v any) {
	raw, _ := json.Marshal(v)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}

func writeOpenAIError(w http.ResponseWriter, status int, code, msg string) {
	writeOpenAIErrorReason(w, status, code, msg, "", "")
}

// writeOpenAIErrorHint 同 writeOpenAIError，另在 error 对象上附加
// error.gateway_hint（hint 为空串时不带字段——未覆盖形态不编造）。
func writeOpenAIErrorHint(w http.ResponseWriter, status int, code, msg, hint string) {
	writeOpenAIErrorReason(w, status, code, msg, hint, "")
}

func writeOpenAIErrorReason(w http.ResponseWriter, status int, code, msg, hint, reason string) {
	detail := map[string]string{"message": msg, "type": "api_error", "code": code}
	if hint != "" {
		detail["gateway_hint"] = hint
	}
	if reason != "" {
		detail["reason"] = reason
	}
	writeJSON(w, status, map[string]any{"error": detail})
}

// hasImagePart 报告聊天请求体是否携带多模态 image_url part（OpenAI 兼容形态
// messages[].content[] {type:"image_url"}）。畸形/其他形态一律 false（hint 侧
// 宁缺勿滥：判不出带图就不给「模型不支持图片」指向）。
func hasImagePart(body []byte) bool {
	var peek struct {
		Messages []struct {
			Content []struct {
				Type string `json:"type"`
			} `json:"content"`
		} `json:"messages"`
	}
	if json.Unmarshal(body, &peek) != nil {
		return false
	}
	for _, m := range peek.Messages {
		for _, p := range m.Content {
			if p.Type == "image_url" {
				return true
			}
		}
	}
	return false
}

// hintContext 组装 chatCompletions 的 gateway_hint 判定上下文：请求裸模型名 +
// 是否带图 + 模型目录 supports_images 声明（目录未收录 → ModelInCatalog=false，
// 不做「不支持」判定，防查不到误判）。仅错误路径调用（成功请求零开销）。
//
// 目录查询只读既有缓存快照（cachedModelsSnapshot），**不触发上游拉取**：错误路径
// 加一次 FetchModels 网络调用既拖慢错误响应、又污染上游调用语义（错误风暴时放大
// 请求量——与 WAF IP fail-fast 的「不放大请求量」哲学相悖）。缓存冷（最近 1h 未
// 拉过）→ ModelInCatalog=false，11133 退中性 hint（宁缺勿滥，不编造能力事实）。
func (h *Handler) hintContext(bareModel string, hasImage bool) upstream.HintContext {
	ctx := upstream.HintContext{Model: bareModel, HasImage: hasImage}
	if bareModel == "" {
		return ctx
	}
	for _, mi := range cachedModelsSnapshot() {
		if mi.ID == bareModel {
			ctx.ModelInCatalog = true
			ctx.ModelSupportsImages = mi.SupportsImages
			return ctx
		}
	}
	return ctx
}

// cachedModelsSnapshot 只读模型目录缓存（TTL 内快照）；缓存冷/空 → nil。
// 不发起任何上游调用（与 fetchDynamicModels 的差异点，见 hintContext 注释）。
func cachedModelsSnapshot() []upstream.ModelInfo {
	dynamicModelsCache.RLock()
	defer dynamicModelsCache.RUnlock()
	if len(dynamicModelsCache.ids) == 0 || time.Since(dynamicModelsCache.fetched) >= dynamicModelsTTL {
		return nil
	}
	return dynamicModelsCache.ids
}

// hintOf 末端错误透传的统一 hint 入口：kind + 上游原文 + 请求上下文 →
// gateway_hint 文案（upstream.GatewayHint 单一事实来源）。uerr 为 nil 时回落
// body 原文判定（防御路径）。transport 层错误（lastErr 非 *upstream.Error 且
// 上游没回 body）→ 无 hint（不编造）。
func (h *Handler) hintOf(kind upstream.ErrKind, body, bareModel string, hasImage bool, uerr *upstream.Error) string {
	msg := body
	if uerr != nil && uerr.Msg != "" {
		msg = uerr.Msg
	}
	return upstream.GatewayHint(kind, msg, h.hintContext(bareModel, hasImage))
}

func (h *Handler) crossRealmMode() string {
	switch strings.ToLower(strings.TrimSpace(h.cfg.CrossRealm)) {
	case "merge":
		return "merge"
	case "cn_first":
		return "cn_first"
	default:
		return "off"
	}
}

func (h *Handler) dynamicModelsSnapshot() ([]upstream.ModelInfo, bool) {
	dynamicModelsCache.RLock()
	defer dynamicModelsCache.RUnlock()
	if len(dynamicModelsCache.ids) == 0 {
		return nil, false
	}
	return dynamicModelsCache.ids, time.Since(dynamicModelsCache.fetched) < dynamicModelsTTL
}

// WarmCatalogs 预热国内/国际模型目录缓存（供启动异步预热与测试使用）。
func (h *Handler) WarmCatalogs() {
	if h.cfg.Upstream == nil {
		return
	}
	_ = h.fetchDynamicModels()
	if h.cfg.GlobalEnabled {
		_, _ = h.fetchGlobalModels()
	}
}

func (h *Handler) realmHasModel(realm, bare string) bool {
	if bare == "" || h.cfg.Upstream == nil {
		return false
	}
	switch realm {
	case "cn":
		models, fresh := h.dynamicModelsSnapshot()
		if !fresh && h.cnCatalogRefreshing.CompareAndSwap(false, true) {
			go func() {
				defer h.cnCatalogRefreshing.Store(false)
				_ = h.fetchDynamicModels()
			}()
		}
		for _, mi := range models {
			if mi.ID == bare {
				return true
			}
		}
		return false
	case "global":
		if !h.cfg.GlobalEnabled {
			return false
		}
		ids, fresh := h.cfg.Upstream.GlobalModelNamesSnapshot()
		if !fresh && h.glCatalogRefreshing.CompareAndSwap(false, true) {
			go func() {
				defer h.glCatalogRefreshing.Store(false)
				_, _ = h.fetchGlobalModels()
			}()
		}
		for _, id := range ids {
			if id == bare {
				return true
			}
		}
		return false
	default:
		return false
	}
}

// ResolveEffectiveModel 解析模型应走的目标域：显式 cn:/global: 保持钉死；裸名在启用跨域合池时按两域目录判定。
func (h *Handler) ResolveEffectiveModel(model string) (realm, bare, crossMode string) {
	idx := strings.IndexByte(model, ':')
	if idx >= 0 {
		prefix := model[:idx]
		if prefix == "cn" || prefix == "global" {
			return prefix, model[idx+1:], ""
		}
	}
	bare = model
	mode := h.crossRealmMode()
	if mode == "off" || !h.cfg.GlobalEnabled || bare == "" {
		return "cn", bare, ""
	}
	cnHas := h.allowedModel("cn", bare) && !h.hiddenModel("cn", bare) && h.realmHasModel("cn", bare)
	glHas := h.allowedModel("global", bare) && !h.hiddenModel("global", bare) && h.realmHasModel("global", bare)
	switch {
	case cnHas && glHas:
		return "", bare, mode
	case glHas:
		return "global", bare, ""
	default:
		return "cn", bare, ""
	}
}

func (h *Handler) hasUntriedAvailable(tried map[string]bool, bareModel, realm string) bool {
	for _, uid := range h.cfg.Pool.AvailableUIDsForModelRealm(bareModel, realm) {
		if !tried[uid] {
			return true
		}
	}
	return false
}

// stickyEffectiveRealm 返回粘性校验使用的生效 realm，与 pickForEffectiveRealm 的
// 顺序一致：cn_first 时 cn 有未试可用账号就限定 cn，否则退到 global；其余模式
// （含 merge 的 realm==""）原样返回，保持跨域合池比较语义。
func (h *Handler) stickyEffectiveRealm(tried map[string]bool, bareModel, realm, crossMode string) string {
	if crossMode != "cn_first" {
		return realm
	}
	if h.hasUntriedAvailable(tried, bareModel, "cn") {
		return "cn"
	}
	if h.hasUntriedAvailable(tried, bareModel, "global") {
		return "global"
	}
	return ""
}

func (h *Handler) pickForEffectiveRealm(tried map[string]bool, bareModel, realm, crossMode string) *auth.Auth {
	if h.cfg.Pool.FixedAccountsEnabled() {
		return h.cfg.Pool.PickExcludingForRealm(tried, bareModel, realm)
	}
	if crossMode == "cn_first" {
		if h.hasUntriedAvailable(tried, bareModel, "cn") {
			if acct := h.cfg.Pool.PickExcludingForRealm(tried, bareModel, "cn"); acct != nil {
				return acct
			}
		}
		if h.hasUntriedAvailable(tried, bareModel, "global") {
			if acct := h.cfg.Pool.PickExcludingForRealm(tried, bareModel, "global"); acct != nil {
				return acct
			}
		}
		return h.cfg.Pool.PickExcludingForRealm(tried, bareModel, "")
	}
	return h.cfg.Pool.PickExcludingForRealm(tried, bareModel, realm)
}
