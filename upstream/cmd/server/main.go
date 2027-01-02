// main.go workbuddy2api 入口：加载配置、构建 pool、起调度器与 HTTP 服务。
package main

import (
	"context"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"workbuddy2api/internal/auth"
	"workbuddy2api/internal/pool"
	"workbuddy2api/internal/prompt"
	"workbuddy2api/internal/redisstore"
	"workbuddy2api/internal/scheduler"
	"workbuddy2api/internal/server"
	"workbuddy2api/internal/session"
	"workbuddy2api/internal/upstream"
)

// modelJSONPath 由 state.json 路径推导 model.json 路径（同目录同名换缀）：
// 两者同为数据目录持久化物（Docker ./data volume），配套而非各自配置。
// state 路径为空（纯内存测试形态）→ 空 = 禁用 model.json 落盘（内存 + 种子仍可用）。
func modelJSONPath(stateFile string) string {
	if stateFile == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(stateFile), "model.json")
}

func main() {
	cfgPath := flag.String("config", "config.json", "path to config json")
	flag.Parse()

	cfg, err := Load(*cfgPath)
	if err != nil {
		// 配置文件不存在时给一次机会用纯默认 + env
		if os.IsNotExist(err) {
			log.Printf("config %s not found, using defaults+env", *cfgPath)
			cfg, err = Load("")
		}
		if err != nil {
			log.Fatalf("load config: %v", err)
		}
	}

	// global realm 路由开关（config global.enabled，缺省 true）：注入 auth 包全局闸。
	// Realm()/IsGlobal() 先过此闸——显式 false 时恒 cn（逃生门：纯 CN 锁定的第一道闸）。
	auth.SetGlobalEnabled(cfg.Global.Enabled)

	// model.json 本地缓存接线（context_length 四级查找链第 3 级）：数据目录与
	// state.json 同风格（Docker volume 持久化路径 ./data）。首次缺失/损坏自动回落
	// 仓库种子 embed；models.dev 按需拉取成功后原子写回。
	upstream.SetModelCatalogPath(modelJSONPath(cfg.StateFile))

	// redisstore：未配置/连接失败 → Noop（纯内存模式，一切功能照常）。
	store := redisstore.New(cfg.Upstash.URL, cfg.Upstash.Token)

	p, stopWatch, err := pool.NewWatched(cfg.StateFile, cfg.AuthDir, store)
	if err != nil {
		log.Fatalf("load auths: %v", err)
	}
	defer p.Close()
	defer stopWatch()
	total, _, _, _, _ := p.CountsDetailed()
	log.Printf("loaded %d account(s) from %s", total, cfg.AuthDir)

	// 熔断器 + 在途上限 + 三因子加权调优（从 config 注入，非正值回退默认）。
	p.SetBreaker(cfg.Pool.BreakerThreshold, cfg.BreakerCooldownDur, cfg.BreakerCooldownMaxD)
	// 连败降权（issue #114）：ErrClient/传输层连败 N 次临时出池。
	p.SetDegrade(cfg.Pool.DegradeThreshold, cfg.DegradeCooldownDur, cfg.DegradeCooldownMaxD)
	p.SetMaxInFlight(cfg.Pool.MaxInFlight)
	p.SetMaxInFlightGlobal(cfg.Pool.MaxInFlightGlobal) // global 域在途分档（WAF 403 修复 P1-1，默认 2）
	p.SetSoftRateMax(cfg.SoftRateMaxDur)               // 软冷却指数退避封顶（soft_rate_max，默认 2h）
	// 账号级出口线路（issue #210）：面板绑在线路名上，这里把名字解析成地址。
	upstream.ConfigureProxies(cfg.Proxies)
	// 流量分类：推理直连开关（默认 false = 全部走账号绑定代理）。
	upstream.ConfigureInferenceDirect(cfg.Upstream.InferenceDirect)
	if cfg.Upstream.InferenceDirect {
		log.Printf("推理直连已启用（upstream.inference_direct=true）：聊天/图片/视频忽略账号代理直连；" +
			"账号任务继续走账号绑定线路（代理失败直接报错，不回退直连）")
	}
	// 出站 HTTP/2（issue #392）：默认关闭，开启后由标准库按 ALPN 协商。
	upstream.ConfigureHTTP2(cfg.Upstream.HTTP2)
	if cfg.Upstream.HTTP2 {
		log.Printf("出站 HTTP/2 已启用（upstream.http2=true）——请确认 SSE 长流与代理线路可用")
	}
	// 思考通道兜底（issue #135）：默认开启；显式关掉时打一行日志，免得"为什么
	// 只看 content 的客户端又空了"变成悬案。
	upstream.ConfigureReasoningFallback(cfg.ReasoningAsContent == nil || *cfg.ReasoningAsContent)
	if !upstream.ReasoningFallbackEnabled() {
		log.Printf("思考通道兜底已关闭：只含 reasoning_content 的回复不会再补成 content")
	}
	if names := upstream.RouteNames(); len(names) > 0 {
		log.Printf("出口线路已加载：%d 条（%s）—— 账号绑定的线路名按它解析",
			len(names), strings.Join(names, ", "))
	} else {
		log.Printf("未配置出口线路（config.json 的 proxies 段）：账号绑定的线路名会明确报错，不会静默直连")
	}
	p.SetCreditExhausted(cfg.CreditExhaustedDur) // 积分耗尽后的冷却时长（credit_exhausted，0 = 旧行为）               // 软冷却指数退避封顶（soft_rate_max，默认 2h）
	p.SetWeights(cfg.Pool.IdleWeightPerHour, cfg.Pool.IdleWeightMax)
	p.SetExpiryPolicy(cfg.ExpiringSoonDur, cfg.Pool.ExpiringFirst)
	p.SetCostExploreInterval(cfg.CostExploreIntervalDur) // costTier 探索窗口（issue #136，默认 30m；0 关停）

	// 会话粘性路由（可配关闭）。
	var sessRouter *session.Router
	redisMode := "noop"
	if _, ok := store.(redisstore.Noop); !ok {
		redisMode = "upstash"
	}
	var handlerPtr atomic.Pointer[server.Handler]
	if cfg.SessionSticky.Enabled || *cfgPath != "" {
		sessRouter = session.New(session.Config{
			TTL:        cfg.SessionTTL,
			GCInterval: cfg.SessionGCInterval,
			Store:      store,
			Available:  p.AvailableUIDs,
			AvailableForModel: func(model string) []string {
				if cur := handlerPtr.Load(); cur != nil {
					realm, bare, crossMode := cur.ResolveEffectiveModel(model)
					if crossMode == "cn_first" {
						if cn := p.AvailableUIDsForModelRealm(bare, "cn"); len(cn) > 0 {
							return cn
						}
						return p.AvailableUIDsForModelRealm(bare, "global")
					}
					return p.AvailableUIDsForModelRealm(bare, realm)
				}
				return realmAwareAvailableForModel(p)(model)
			},
			PickForModel: func(model string, candidates []string) string {
				// 与 AvailableForModel 同一生效 realm 口径：cn_first 溢出 global 时按
				// global 计算 fail_closed 最高层，merge 时 realm==""（跨域比较）。
				realm := ""
				bare := model
				if cur := handlerPtr.Load(); cur != nil {
					effectiveRealm, bareModel, crossMode := cur.ResolveEffectiveModel(model)
					realm, bare = effectiveRealm, bareModel
					if crossMode == "cn_first" {
						if len(p.AvailableUIDsForModelRealm(bare, "cn")) > 0 {
							realm = "cn"
						} else {
							realm = "global"
						}
					}
				} else {
					realm, bare = server.ResolveModel(model)
				}
				return p.WeightedPickAmongRealm(candidates, bare, realm)
			},
		})
		if cfg.AccountRoutingAffinity && cfg.AccountRoutingTTL > 0 {
			sessRouter.LoadFromStore()
		}
		sessRouter.StartGC()
		defer sessRouter.StopGC()
	}
	sessCount := func() int {
		if sessRouter != nil {
			return sessRouter.Count()
		}
		return 0
	}
	stopRoutingWatch := startRoutingConfig(*cfgPath, cfg, p, sessRouter, 2*time.Second)
	defer stopRoutingWatch()

	up := upstream.New()
	up.RefreshPaused = p.RiskPaused
	up.OnRefreshRateLimit = p.PauseRefreshRateLimitedFor
	up.OnRefreshSuccess = p.NoteRefreshSuccessFor
	// 短 RPC 总时长上限（refresh/checkin/balance/FetchModels），语义不变。
	up.HTTP.Timeout = time.Duration(cfg.Upstream.TimeoutSeconds) * time.Second
	// 聊天 SSE 首字节前（响应头）上限：cfg 已 normalize（缺省回落 timeout_seconds）。
	up.HeaderTimeout = time.Duration(cfg.Upstream.HeaderTimeoutSeconds) * time.Second
	if tr, ok := up.ChatHTTP.Transport.(*http.Transport); ok {
		tr.ResponseHeaderTimeout = up.HeaderTimeout
	}
	// 聊天 SSE 流中空闲上限（S3 空闲监控读取）。
	up.IdleTimeout = time.Duration(cfg.Upstream.IdleTimeoutSeconds) * time.Second
	up.SanitizeFingerprints = cfg.Features.SanitizeBlacklistFingerprints
	// 运行期追加的黑名单词表（features.sanitize_extra_features / _rewrites）：
	// 上游逐词扩充黑名单时改 config.json 重启即可，不必重编译镜像。
	// 空表 = 只用内置静态表（行为与旧版一致）。
	upstream.ConfigureSanitize(cfg.Features.SanitizeExtraFeatures, cfg.Features.SanitizeExtraRewrites)
	var modelRules prompt.ModelRules
	modelRules.Store(cfg.Prompt.Mode, cfg.PromptText, cfg.Prompt.Models)
	if *cfgPath != "" {
		stopPromptWatch := make(chan struct{})
		defer close(stopPromptWatch)
		go watchPromptConfig(*cfgPath, stopPromptWatch, &modelRules)
		// 配置变更时热重载词表（issue #396）：重启会断在途请求，而词表是整体替换语义。
		stopSanitizeWatch := make(chan struct{})
		defer close(stopSanitizeWatch)
		go watchSanitizeConfig(*cfgPath, stopSanitizeWatch)
	}
	if n := len(cfg.Features.SanitizeExtraFeatures); n > 0 {
		log.Printf("净化额外特征词表已加载：%d 条（config.json features.sanitize_extra_features）", n)
	}
	// 出站 UA：非空才做显式覆盖（最高优先）；空 = 按 ua_style 走默认形态。
	// desktop（缺省）= 官方桌面端单段式 `WorkBuddy/<client_version>`（global 为
	// `WorkBuddy AI/<client_version>`）；cli = 三段式
	// `WorkBuddy/<ver> <platform>/<ver> CLI/<cli_version>`。
	up.UserAgent = cfg.Upstream.UserAgent
	up.UAStyle = cfg.Upstream.UAStyle
	// 版本段（upstream.client_version / cli_version）：空 = 各走内置默认。
	up.ClientVersion = cfg.Upstream.ClientVersion
	up.CliVersion = cfg.Upstream.CliVersion
	// 设备风控头（X-Device-Token）全局兜底 + 文件读取路径；空 = 不注入。
	up.DeviceToken = cfg.Upstream.DeviceToken
	up.DeviceTokenFile = cfg.Upstream.DeviceTokenFile
	// 用量归属头（X-Product/X-IDE-*）+ 客户端 IP 透传开关（见 ChatHeaders / handler）。
	up.ClientName = cfg.Upstream.ClientName
	up.PassthroughIP = cfg.Upstream.PassthroughIP
	// 大请求体 gzip（issue #297）：>64KB 才压，短请求零开销。
	up.GzipBody = cfg.Upstream.GzipBody
	// 账号级稳定设备头开关（issue #516）：默认注入；"off" 用于 A/B 排查风控。
	up.DisableDeviceHeaders = strings.EqualFold(strings.TrimSpace(cfg.Upstream.DeviceHeaders), "off")
	// global realm 双域路由（config global 段）：base 空回落内置默认 https://www.workbuddy.ai；
	// GlobalEnabled 与 auth 包开关一致（双保险第二道闸在 upstream.globalOn）。
	up.ChatBaseGlobal = cfg.Global.ChatBase
	up.BillingBaseGlobal = cfg.Global.BillingBase
	up.GlobalEnabled = cfg.Global.Enabled

	// The private deployment identity makes the daily random offsets stable
	// across restarts, and independent of other deployments. Never log the seed.
	scheduleSeed := cfg.APIKey
	if scheduleSeed == "" {
		scheduleSeed = cfg.AuthDir
	}
	sch := scheduler.New(scheduler.Config{
		AuthDir:                cfg.AuthDir,
		StateFile:              cfg.StateFile,
		AccountDelayMinSeconds: cfg.Schedule.AccountDelayMinSeconds,
		AccountDelayMaxSeconds: cfg.Schedule.AccountDelayMaxSeconds,
		RandomDelayMinutes:     cfg.Schedule.RandomDelayMinutes,
		RandomDelaySeed:        scheduleSeed,
		Pool:                   p,
		Upstream:               up,
		CheckinHours:           cfg.Schedule.CheckinHours,
		TravelHours:            cfg.Schedule.TravelHours,
		ActivityHours:          cfg.Schedule.ActivityHours,
		KeepaliveHours:         cfg.Schedule.KeepaliveHours,
		SchoolHours:            cfg.Schedule.SchoolHours,
		CatHours:               cfg.Schedule.CatHours,
		ActivityReportCount:    cfg.Schedule.ActivityReportCount,
		ExpiringSoonWindow:     cfg.ExpiringSoonDur, // 快过期积分优先消耗（issue:积分过期）
		CheckinDisabled:        !cfg.Schedule.CheckinEnabled,
		TravelDisabled:         !cfg.Schedule.TravelEnabled,
		ActivityDisabled:       !cfg.Schedule.ActivityEnabled,
		KeepaliveDisabled:      !cfg.Schedule.KeepaliveEnabled,
		SchoolDisabled:         !cfg.Schedule.SchoolEnabled,
		CatDisabled:            !cfg.Schedule.CatEnabled,
	})
	switch {
	case !cfg.Schedule.CheckinEnabled:
		log.Printf("签到已禁用（schedule.checkin_enabled=false）")
	default:
		log.Printf("签到已启用：%v 点（签到 + 余额查询解冻）", cfg.Schedule.CheckinHours)
	}
	switch {
	case !cfg.Schedule.TravelEnabled:
		log.Printf("猫猫旅行已禁用（schedule.travel_enabled=false）")
	default:
		log.Printf("猫猫旅行已启用：%v 点（独立排程：查询状态 / 派出 / 领奖）", cfg.Schedule.TravelHours)
	}
	switch {
	case !cfg.Schedule.ActivityEnabled:
		log.Printf("活跃上报已禁用（schedule.activity_enabled=false）")
	default:
		log.Printf("活跃上报已启用：%v 点（每号 %d 条，点亮连登 + 补满领猫对话门槛）", cfg.Schedule.ActivityHours, cfg.Schedule.ActivityReportCount)
	}
	if !cfg.Schedule.KeepaliveEnabled {
		log.Printf("token 保活已禁用（schedule.keepalive_enabled=false）")
	} else {
		log.Printf("token 保活已启用：%v 点", cfg.Schedule.KeepaliveHours)
	}
	if !cfg.Schedule.SchoolEnabled {
		log.Printf("开学季任务已禁用（schedule.school_enabled=false）")
	} else {
		log.Printf("开学季任务已启用：%v 点（school_open_day_2026.py ALL --run --yes）", cfg.Schedule.SchoolHours)
	}
	if !cfg.Schedule.CatEnabled {
		log.Printf("夜猫子任务已禁用（schedule.cat_enabled=false）")
	} else {
		log.Printf("夜猫子任务已启用：%v 点（task_runner.py ALL --yes --only black_cat）", cfg.Schedule.CatHours)
	}

	h := server.NewHandler(server.Config{
		CrossRealm:               cfg.Pool.CrossRealm,
		Pool:                     p,
		Upstream:                 up,
		APIKey:                   cfg.APIKey,
		Session:                  sessRouter,
		StickyCount:              sessCount,
		RedisMode:                redisMode,
		SoftCooldown:             cfg.SoftRateDur,
		LargeRequestBytes:        cfg.Pool.LargeRequestBytes,
		LargeRequestCooldown:     cfg.LargeRequestCooldownDur,
		LargeRequestBudget:       cfg.Pool.LargeRequestBudget,
		LargeRequestBudgetWindow: cfg.LargeRequestBudgetWindowDur,
		CreditFloor:              cfg.Pool.CreditFloor,
		PromptMode:               cfg.Prompt.Mode,
		PromptText:               cfg.PromptText,
		ModelRules:               &modelRules,
		PromptReload:             *cfgPath != "",
		// global realm 开关（handler 侧第三道闸：modelList 据此决定是否列 global 名单）。
		GlobalEnabled: cfg.Global.Enabled,
		// 模型白名单/黑名单：聊天、模型列表与媒体入口共用同一判定。
		ModelsHidden:  cfg.Models.Hidden,
		ModelsAllowed: cfg.Models.Allowed,
		// 运维管理端点开关（config admin.enabled，默认 false）。
		AdminEnabled: cfg.Admin.Enabled,
	})
	handlerPtr.Store(h)
	if cfg.Pool.CrossRealm != "off" {
		go h.WarmCatalogs()
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go sch.Run(ctx)

	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           h,
		ReadHeaderTimeout: 30 * time.Second,
		// ReadTimeout 覆盖整个请求读取（含 body）：防慢速 body 拖死连接。
		// max_body_mb 已移除（请求体无上限，交由上游自然响应），超大 body 成为
		// 唯一的自然约束：60s 内传不完会得到连接错误（read timeout）而非 413。
		ReadTimeout: 60 * time.Second,
		// IdleTimeout keep-alive 空闲连接回收：配合 ctx 传播（FIX-2）防连接泄漏堆积。
		// 注意：SSE 流式响应期间连接非空闲，不受此项掐断；不设全局 WriteTimeout
		// （长流式生成合法时长可达数分钟，全局 WriteTimeout 会误杀在途 SSE）。
		IdleTimeout: 120 * time.Second,
	}
	go func() {
		<-ctx.Done()
		p.Flush() // 信号触发：先落盘再做优雅停机
		// Flush 已把最后一笔状态快照提交给 Redis（fire-and-forget）；store.Close
		// 等 Upstash 在途/排队写排空再关连接——最后一笔镜像必须写完才退出（发现 4）。
		// Noop 的 Close 是空操作；单写上限 5s × 上限 8，Close 内部另有超时兜底。
		if cErr := store.Close(); cErr != nil {
			log.Printf("WARN: [server] redisstore close: %v", cErr)
		}
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	if cfg.Global.Enabled {
		log.Printf("global realm 已启用（chat_base=%q billing_base=%q，空=默认 workbuddy.ai）",
			cfg.Global.ChatBase, cfg.Global.BillingBase)
	} else {
		log.Printf("global realm 已禁用（config global.enabled=false，纯 CN）")
	}
	log.Printf("workbuddy2api listening on %s (api_key=%v)", cfg.Listen, cfg.APIKey != "")
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("http: %v", err)
	}
	log.Printf("bye")
}
