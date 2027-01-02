// Package upstream 封装对 CodeBuddy 上游（chat / billing / auth）的全部 HTTP 调用，
// 以及错误分类（驱动 pool 冷却状态机）。
package upstream

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"workbuddy2api/internal/auth"
	"workbuddy2api/internal/logfmt"
)

// ErrKind 错误分类，pool 据此决定冷却时长。
type ErrKind int

const (
	ErrNone               ErrKind = iota // 成功
	ErrHardCredit                        // 余额不足（402 或 body 关键词）→ 长冷却
	ErrSoftRate                          // 429 软限流 → 短冷却
	ErrSessionDead                       // 401 + 12153 offline session 失效 → 禁用
	ErrNotFound                          // 404 上游偶发 → 短冷却，不累计错误计数（防雪崩）
	ErrServer                            // 5xx 上游故障
	ErrContentBlocked                    // 内容策略拦截（400 + 审核文案）→ 不罚账号，直接返回
	ErrBadParams                         // 请求体解析失败（400 + Unmarshal chat params failed / 11101）→ 不罚账号，仍轮转
	ErrAccountFault                      // 账号级授权/配额故障（11140 request illegal / 14017 trial not activated）→ 冷却轮换，不无限重试
	ErrModelBlocked                      // 11102「该后端无此模型」→ (账号,模型) 负缓存避让，切模型/切账号
	ErrWafBlock                          // 403 + 非业务信封体（APISIX WAF 拦截页/空体）→ 账号软冷却 + 抖动退避（WAF 403 修复 P0-1）
	ErrPromptTooLong                     // 11115「prompt is too long」→ 请求级错误（上下文超限是请求的问题非账号的问题）：不罚号、不轮转，末端透传原文
	ErrImageInvalid                      // 图片请求格式/数据无效 → 请求级错误：不罚号、不轮转，末端透传原文
	ErrUnsupportedContent                // 11101 unsupported content type（input_audio / video 等）→ 请求级错误：不罚号、不轮转，末端透传原文
	ErrClient                            // 其他 4xx / 业务错误
	ErrToolCallMismatch                  // 11148 工具调用/结果历史错配 → 请求级错误：不罚号、不轮转
	// ErrEmptyMessage 11151「a message has empty content」→ 请求级错误：同 body 换
	// 任何账号都是同一结果，换号只会白扔健康号配额、最后把 400 包装成 503（issue #203）。
	ErrEmptyMessage
	// ErrFallbackModelMissing 回退路径（/console）报的 11102（issue #245）→ 请求级
	// 错误：它只说明「这条路径没有这个模型」，不构成「该账号缺这个模型」的证据。
	// 不能落 ErrModelBlocked —— handler 会写 6 小时 (账号,模型) 负缓存，十几个号轮
	// 一圈就是整池 503；也不该按 ErrClient 喂连败计数（失败的是路径不是账号）。
	ErrFallbackModelMissing
	// ErrAuthRejected 无明确业务码的普通 401。可确认的 HTML 网关页单独处理。
	//
	// 为什么不能落 ErrClient：那条路只换号 + 连败降权（10 分钟后自动回池），坏号
	// 会一直留在池里被反复选中，表现为「面板显示健康、每次命中都 503」。
	// 为什么不能直接判 ErrSessionDead：chat 路径上的 ErrSessionDead 一次即
	// Disable（applyErrorPolicy），而纯 401 可能是网关抖动或 token 轮换竞态，
	// 一次误判就是永久杀号。故单列一类，由 handler 走「连续 N 次才禁用」的计数
	// 路径（与 12153 的 NoteSessionDead 同口径、共用计数器）。
	ErrAuthRejected
	// ErrUpstreamQueue 上游「排队等待」（429 + 业务码 6020 / queue.waiting.title）
	// 不是账号级限流：队列按账号等级全局共享，换号不会改变排队位置。账号不冷却、
	// 不计数、不禁用，直接返回 429 让客户端等待。
	ErrUpstreamQueue
	ErrTokenRevoked
	ErrTokenExpired
	ErrAccountRestricted
	ErrAuthGateway // 身份网关的 HTML 拒绝页。停止本次请求，不记为凭据失败。
	ErrAuthRealm   // 本地配置停用了凭据所属版本。不得把凭据发往其它版本。
	ErrModelBusy   // 14003 且上游明确指向模型容量。等待不应罚到账号或其它模型。
)

func (k ErrKind) String() string {
	switch k {
	case ErrHardCredit:
		return "hard_credit"
	case ErrSoftRate:
		return "soft_rate"
	case ErrSessionDead:
		return "session_dead"
	case ErrNotFound:
		return "not_found"
	case ErrServer:
		return "server"
	case ErrContentBlocked:
		return "content_blocked"
	case ErrBadParams:
		return "bad_params"
	case ErrAccountFault:
		return "account_fault"
	case ErrModelBlocked:
		return "model_blocked"
	case ErrWafBlock:
		return "waf_block"
	case ErrPromptTooLong:
		return "prompt_too_long"
	case ErrImageInvalid:
		return "image_invalid"
	case ErrUnsupportedContent:
		return "unsupported_content"
	case ErrEmptyMessage:
		return "empty_message"
	case ErrToolCallMismatch:
		return "tool_call_mismatch"
	case ErrFallbackModelMissing:
		return "fallback_model_missing"
	case ErrAuthRejected:
		return "auth_rejected"
	case ErrUpstreamQueue:
		return "upstream_queue"
	case ErrTokenRevoked:
		return "token_revoked"
	case ErrTokenExpired:
		return "token_expired"
	case ErrAccountRestricted:
		return "account_restricted"
	case ErrAuthGateway:
		return "auth_gateway_unavailable"
	case ErrAuthRealm:
		return "auth_realm_unavailable"
	case ErrModelBusy:
		return "model_busy"
	case ErrClient:
		return "client"
	default:
		return "none"
	}
}

// matchMode 描述错误分类 marker 的匹配通道。6 组词表 + 文案分类共用同一匹配器，
// 消除「小写 Contains + 原文 Contains 双通道」在 Classification 各分支的手写循环重复。
type matchMode uint8

const (
	// matchFold 大小写不敏感：lower(body) 含 lower(pat) 或 body 原字串含 pat。
	// 双通道与历史手写循环逐字等价（小写比较 + 中文原文比较）。
	matchFold matchMode = iota
	// matchExact 大小写敏感的字面包含。
	matchExact
	// matchLower 在 lower(body) 上做包含匹配（pat 须已小写）。
	matchLower
)

// errorRule 一条错误分类规则：命中 patterns 中任一 marker 即归类为 kind。
type errorRule struct {
	kind     ErrKind
	mode     matchMode
	patterns []string
}

// matchPattern 报告 body 是否命中单个 marker pattern。
func matchPattern(p string, mode matchMode, body, lower string) bool {
	switch mode {
	case matchFold:
		return strings.Contains(lower, strings.ToLower(p)) || strings.Contains(body, p)
	case matchExact:
		return strings.Contains(body, p)
	case matchLower:
		return strings.Contains(lower, p)
	default:
		return false
	}
}

// hit 报告 rule 是否命中 body（任一 marker 命中即真）。
func (r errorRule) hit(body, lower string) bool {
	for _, p := range r.patterns {
		if matchPattern(p, r.mode, body, lower) {
			return true
		}
	}
	return false
}

// Error 带分类的上游错误。
type Error struct {
	Kind   ErrKind
	Status int
	Code   string // Numeric business code, independent of the transport status.
	Msg    string
	// RetryAfter 上游明示的等待时长（Retry-After 秒 / retry-after-ms /
	// x-ratelimit-reset 头解析，见 ParseRetryAfter）。零值 = 上游未明示，
	// 冷却时长回落调用方计算值。挂载点选在 Error 信封（任务书 P1-2「贴合的
	// 挂载点」）：Kind 决定「罚不罚」，RetryAfter 决定「罚多久」，同为上游
	// 响应的一等公民，与 Kind/Status/Msg 同居信封而非另开解析层。
	RetryAfter    time.Duration
	retryDisabled bool   // 原始信封明确禁止重试，脱敏或截断后仍需保留。
	accessExpired bool   // 仅作下一次独立请求的续期依据，不可据此重发当前请求。
	gatewayPage   bool   // 不透传 HTML 网关页，避免回显账号或请求信息。
	rejection     string // 本次请求的拒绝类别，脱敏后仍须保留该判据。
}

// RequestRejected reports a request-level rejection. It is not evidence
// against the account, its session, or the model.
func (e *Error) RequestRejected() bool {
	return e != nil && e.rejection != ""
}

func (e *Error) Error() string {
	return fmt.Sprintf("upstream %s (http %d): %s", e.Kind, e.Status, e.Msg)
}

// codeRe 从上游响应体里抽业务码：数字（11140）与带横线的字符串（11-128）两种形态。
// 上游偶尔给出**非法 JSON**（`"code":11-128` 没加引号，见 issue #201 的原始响应），
// 所以这里用正则而不是 json.Unmarshal —— 解析失败的响应也要能报出码来。
var codeRe = regexp.MustCompile(`"(?:errorCode|errCode|error_code|code)"\s*:\s*"?([0-9]{2,8}(?:-[0-9]{1,4})?)"?\s*(?:[,}]|$)`)

// CodeOf 取上游响应体里的业务码字面值；取不到返回 ""。
//
// 存在的理由（issue #201 缺陷 1）：禁用/冷却理由里此前**写死**了 11140，而真实
// 响应是 HTTP 400 + code 11-128 —— 排障时按 11140 去搜会得到完全错误的方向
// （"UA 平台段送错"）。理由里带上响应自己的码，才不会把人带偏。
func CodeOf(body string) string {
	m := codeRe.FindStringSubmatch(body)
	if len(m) < 2 {
		return ""
	}
	return m[1]
}

// hardRule 余额不足关键词（大小写不敏感 + 中文原文双通道）。
var hardRule = errorRule{kind: ErrHardCredit, mode: matchFold, patterns: []string{
	"insufficient credit", "no credit", "credit exhausted", "credits exhausted", "out of credit",
	"quota exceeded", "quota exhaust", "payment required", "credit not enough",
	"not enough credit",
	"积分不足", "额度不足", "余额不足", "积分用完", "额度用尽", "没有积分",
}}

// softRateRule 限流/节流关键词（小写比较 + 中文原文比较双通道）。
// 上游在状态码非 429 时也会返回限流语义（如 200 + code 11140
// "The model provider is rate-limiting requests."、400 + "rate limit"），
// 此类响应若不识别，账号既不被冷却也不喂熔断，下次请求仍会被选中（issue #28）。
//
// 词表按子串匹配，宁缺毋滥：只收录明确指向「请求速率/模型用量被节流」的措辞。
// 连字符形式（rate-limiting / rate-limited）需单列——Contains 不跨 '-'。
// "too many" 会命中 "too many tokens" 这类客户端参数错误，代价是该号被软冷却
// 一个 SoftCooldown（默认 60s）后自愈，远小于漏判限流导致反复选中同一号的代价。
var softRateRule = errorRule{kind: ErrSoftRate, mode: matchFold, patterns: []string{
	"rate limit", // rate limit / rate limits / rate limiting
	"rate-limiting",
	"rate-limited",
	"too many requests",
	"too many",
	"usage limit", // usage limit reached / model usage limit exceeded（用量节流，非计费余额）
	"请求过于频繁", "限流",
}}

// contentBlockedRule 内容策略拦截关键词（大小写不敏感子串匹配）。
//
// 定位：上游按逐字精确指纹审核，system 来源的模板句（如 Claude Code/Codex
// 注入指令）触发 HTTP 400 + 以下文案。这是「误报」（合法流量被审核误杀），
// 非账号问题——该账号余额健康、未限流、session 未死，故 ErrContentBlocked
// 在 applyErrorPolicy 中不罚账号（无冷却/熔断/NoteError），由网关直接返回。
var contentBlockedRule = errorRule{kind: ErrContentBlocked, mode: matchLower, patterns: []string{
	"blocked by security policy",
	"unapproved channel",
	"illegal api invocation",
}}

// badParamsRule 请求体解析失败关键词（issue #41 连带）：HTTP 400 + 上游
// "Unmarshal chat params failed..."（code 11101）。这是"发给上游的 body 有问题"，
// 与账号健康无关——不罚号，但仍轮转（commit B）。
var badParamsRule = errorRule{kind: ErrBadParams, mode: matchExact, patterns: []string{
	"Unmarshal chat params failed",
	`"code":11101`,
}}

// invalidImageRule 图片请求格式/数据无效（HTTP 400）的**文案**形态。这类错误由
// 请求内容决定，不是账号问题：换账号不会改变同一 body 的解析结果。上游常见形态包括
// `Parse message failed: invalid image_url content`、invalid_image_data、
// `replace the image`。
//
// 业务码 11135 不放在这里：code 判定必须容忍 JSON 空白（`"code": 11135`），
// 字面量 marker 只能覆盖紧凑形态，故统一走 codeMarker（见 Classify 的 400 分支）。
var invalidImageRule = errorRule{kind: ErrImageInvalid, mode: matchFold, patterns: []string{
	"invalid image_url content",
	"invalid_image_data",
	"replace the image",
}}

// unsupportedContentRule 11101 的**内容类型**形态（issue #530）：
// `Parse message failed: unsupported content type at index N: input_audio`。
//
// 它与 invalidImageRule 同属「请求内容决定」的 400：同一 body 换任何账号都会得到
// 同一个解析错误。此前它落 ErrBadParams（不罚号但**仍轮转**），一条 AstrBot 语音消息
// 会把整池轮一遍，最后对外 503 no_healthy_account，错误码与真实原因不符，还白耗
// N 个账号的上游配额。这里单独分类，handler 首遇即 400 透传原文、不换号。
//
// 不带 code 限制：11101 是上游的通用解析错误码，但这段文案本身已经足够具体；
// 只认原文里的 "unsupported content type"，其余 11101（畸形 JSON / Unmarshal
// chat params failed）继续走 ErrBadParams 的旧语义。
var unsupportedContentRule = errorRule{kind: ErrUnsupportedContent, mode: matchFold, patterns: []string{
	"unsupported content type",
	"unsupported_content_type",
}}

// alreadyCheckinRule "今天已签到"关键词（上游对重复签到返回 code!=0，
// 实测 code=10001/14001 "今天已签到"/"今日已签到"）。只对 *Error.Msg 做包含匹配，
// 网络层/解析层错误不在此识别（见 IsAlreadyCheckin）。
var alreadyCheckinRule = errorRule{mode: matchFold, patterns: []string{"已签到", "already"}}

// accountFaultRule 账号级授权/配额故障关键词（大小写不敏感子串匹配）。
//
// 定位：这类错误是**账号本身状态**决定的本机故障，不是请求格式、不是临时限流、
// 也不是内容误报——继续重试只会反复刷上游风控/配额检查，必须把该账号冷却轮换。
//   - "request illegal"（code 11140）→ 上游 auth/auth_forbidden，账号级授权风控
//     （实测 global 账号：同一规范化请求 A1 403/11140 vs A2 429/14017，差异全由账号
//     数据决定）。需重新 OAuth 登录才能恢复，短冷却只能阻止继续送死。
//   - code 14017（"trial not activated" / "The trial version is not yet activated"）→
//     上游 quota/quota_not_activated，register 未完成的试用未激活账号，同样账号级。
//
// 注意 11140 **不能**按 code 判定：该 code 也承载模型级限流文案（"The model provider
// is rate-limiting requests."），那种场景必须保持 ErrSoftRate（上方 softRateRule
// 先命中）。故此处只收 msg 关键词 "request illegal"（auth_forbidden 的真实文案），
// 120 与 private 均落同一分类。14017 文案唯一（无软限流歧义），可安全收录。
var accountFaultRule = errorRule{kind: ErrAccountFault, mode: matchFold, patterns: []string{
	"request illegal",
	"trial not activated",
	"trial version is not yet activated",
	// 11-128「conversation id missing」：上游按账号灰度启用的渠道校验（issue #193/#201）。
	// 出站已补会话头族（session.ConversationIDForHeaders），仍撞上说明该账号被灰度到
	// 了别的口径 —— **它是账号级的持续性故障**，不是"客户端请求有问题"：同一账号必拦、
	// 未灰度账号零交叉（#193 的账号维度实测）。此前它落通用 4xx → 只换号不罚号，坏号
	// 留在池里"显示健康、每次被选中都失败"（#201 缺陷 2）。归到本类由
	// applyErrorPolicy 按账号级处理（软冷却，不禁用：可能随上游灰度调整自愈）。
	"conversation id missing",
}}

// promptTooLongRule 11115「prompt is too long」判定（任务书 prompt-too-long §1）。
// 定位：上下文超限是**请求的问题不是账号的问题**——同一个 body 换任何账号发都会
// 超限，与 WAF fail-fast 同哲学（确定与账号无关的错误不罚号不轮转，白白浪费健康号
// 的请求配额）。marker 双通道：
//   - `"code":11115`：业务信封 code 字段（JSON 空格容差，与 11102/6004 的 code 判定
//     同形态；`"code":"11115"` 字符串形态也命中）；
//   - "prompt is too long"：msg 文案（大小写不敏感）。
//
// 只在 400/404/413 请求级状态码上判（429+11115 概率极低且属限流语义优先，
// 5xx 属服务端故障优先）——与 IsModelBlocked 的 400/404 口径同理。误判代价
// （好 body 被归 prompt_too_long）：不罚号 + 不轮转 + 透传原文，客户端看到
// 上游原文可自行排查，代价可控。
var promptTooLongRule = errorRule{kind: ErrPromptTooLong, mode: matchFold, patterns: []string{
	`"code":11115`,
	`"code":"11115"`,
	"prompt is too long",
}}

// isPromptTooLongStatus 11115 只在请求级 4xx 上判（见 promptTooLongRule 注释）。
func isPromptTooLongStatus(status int) bool {
	return status == http.StatusBadRequest || status == http.StatusNotFound ||
		status == http.StatusRequestEntityTooLarge
}

// softRateResetLoc 上游 429 6004 文案中的重置时间固定按 UTC+8 解释（上游文案如此，
// 与容器时区无关）。
var softRateResetLoc = time.FixedZone("UTC+8", 8*60*60)

// SoftRateResetLoc 暴露重置时间的固定时区（供测试构造/断言同一时区口径）。
func SoftRateResetLoc() *time.Location { return softRateResetLoc }

// modelRateLimitCode 明确指向「模型级 429 限流」的业务 code。
// 上游用它表达"该模型的使用量超限"（code 6004，msg 带「将在 … 重置」），
// 而不是账号整体被限流——账号健康，只是这个模型此刻被限（issue #31）。
const modelRateLimitCode = "6004"

// softRateResetPattern 匹配「将在 … 重置」，捕获中间的时间串。
const softRateResetPatternCN = `将在 (.+?) 重置`

// 英文重置提示常带时区后缀（UTC / UTC+8 / UTC-5:00 / Z / +08:00），
// 可选后缀必须一起捕获交给 parseResetClock，否则无后缀会按默认 UTC+8
// 解释，UTC 文案会被多冷却 8 小时。
const softRateResetPatternEN = `(?i)reset at (\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:\s*\(?\s*(?:UTC|GMT)\s*[+-]?\s*\d{1,2}(?::?\d{2})?\s*\)?|\s*\(?\s*(?:UTC|GMT)\s*\)?|\s*Z|\s*[+-]\d{2}:?\d{2})?)`

// 上游中英文重置提示。
var (
	reSoftRateResetCN = regexp.MustCompile(softRateResetPatternCN)
	reSoftRateResetEN = regexp.MustCompile(softRateResetPatternEN)
)

// softRateTimeLayout 上游重置时间的格式（无时区后缀；时区固定 UTC+8）。
const softRateTimeLayout = "2006-01-02 15:04:05"

// IsModelRateLimit 报告 429 body 是否明确指向模型级限流（业务 code 6004）。
// 用于区分"账号级软限流"（按账号冷却）与"模型级用量限流"（切模型即可用）。
func IsModelRateLimit(body string) bool {
	return strings.Contains(body, modelRateLimitCode) && readErrorSignals(body).code == modelRateLimitCode
}

// modelBlockCode 明确指向「该后端无此模型」的业务 code（reference converter.MODEL_NOT_SERVABLE_CODES）。
const modelBlockCode = "11102"

// modelBlockMsgMarker 11102 答复的确定性文案（官方 error message 固定短语）。
// 只收这个窄短语，不收 "model ... not found" 宽正则——后者会误伤其他业务的 not found 措辞
// （reference maiphucgiang 报告提的「11102 撞在 ID 上」坑的同类问题：宁缺毋滥）。
const modelBlockMsgMarker = "service info not found"

// ModelBlockReason 11102 负缓存条目在 pool.modelCooldowns 里的 reason 前缀。
// handler 写 BlockModelBackoff；pool.BlockModelClear 按 "11102" 前缀识别条目
// （与 6004 条目的 "6004 model rate limit" reason 互不干扰，两者共存于同一 map 键）。
const ModelBlockReason = "11102 model not available"

// IsModelBlocked 报告 body 是否是「该后端无此模型」(11102) 的确定性答复。
//
// 只比对 code/msg 等独立字段，绝不做整段文本子串匹配：错误体还带 requestId 等字段，
// 拿整段文本匹配会把 "11102" 撞在 ID 上、误避让一个本来能用的模型（reference
// converter._parse_not_servable 的坑，app/model_blocks.py:408-411 讨论）。
// 判定 = code 字段精确等于 "11102"，或 msg/message 字段命中窄短语 "service info not found"
// （两者任一命中即真）。只看 400/404：429 带 11102 属限流语义（不在此判定范围）。
// 字段遍历覆盖顶层与 error 子对象两层（对齐 converter 的 nodes 收集口径）。
func IsModelBlocked(status int, body string) bool {
	if (status != http.StatusBadRequest && status != http.StatusNotFound) || body == "" {
		return false
	}
	// 轻量预检：body 既无 "11102" 又无 marker 时直接短路（大多数 4xx 零分配返回）。
	if !strings.Contains(body, modelBlockCode) && !strings.Contains(strings.ToLower(body), modelBlockMsgMarker) {
		return false
	}
	var root map[string]any
	if err := json.Unmarshal([]byte(body), &root); err != nil {
		return false
	}
	nodes := []map[string]any{root}
	if inner, ok := root["error"].(map[string]any); ok {
		nodes = append(nodes, inner)
	}
	code, msg := "", ""
	for _, node := range nodes {
		for _, key := range []string{"code", "errCode", "errorCode", "error_code"} {
			if v, ok := node[key]; ok && v != nil {
				candidate := strings.TrimSpace(fmt.Sprint(v))
				switch strings.ToLower(candidate) {
				case "", "null", "0", "200", "ok", "success":
					continue
				}
				if code == "" || candidate == modelBlockCode {
					code = candidate
				}
			}
		}
		for _, key := range []string{"msg", "message"} {
			if v, ok := node[key].(string); ok && v != "" && msg == "" {
				msg = strings.TrimSpace(v)
			}
		}
	}
	if code == modelBlockCode {
		return true
	}
	return strings.Contains(strings.ToLower(msg), modelBlockMsgMarker)
}

// hasBusinessCode reports whether a JSON error envelope contains an exact
// business code in a field named "code". Upstream envelopes vary between
// top-level and nested error/data objects, so walk the decoded structure.
func hasBusinessCode(body, want string) bool {
	var root any
	if err := json.Unmarshal([]byte(body), &root); err != nil {
		return false
	}
	var walk func(any) bool
	walk = func(value any) bool {
		switch node := value.(type) {
		case map[string]any:
			// 与 responseSignals.readNode 同口径：业务码可能写在 code / errCode / error_code。
			for _, key := range []string{"code", "errCode", "errorCode", "error_code"} {
				if code, ok := node[key]; ok && strings.TrimSpace(fmt.Sprint(code)) == want {
					return true
				}
			}
			for _, child := range node {
				if walk(child) {
					return true
				}
			}
		case []any:
			for _, child := range node {
				if walk(child) {
					return true
				}
			}
		}
		return false
	}
	return walk(root)
}

// hasBusinessEnvelope 报告错误 body 是否携带上游业务信封形态（JSON 且含
// `"code":` 或 `"msg":` 字段）。WAF 403 判定（IsWafBlocked）用「无业务信封」
// 区分 APISIX WAF 拦截页（HTML/空体/纯文本）与上游业务层 403（带 code/msg
// 信封，正常走既有分类）。JSON 解析不做：信封存在性只需字段名命中——
// 畸形 JSON 但含 `"msg":` 字样仍按业务响应保守处理（宁漏判 WAF 也不误罚
// 业务 403，后者有各自的权威分类）。
func hasBusinessEnvelope(body string) bool {
	return strings.Contains(body, `"code":`) || strings.Contains(body, `"msg":`)
}

// IsWafBlocked 报告 403 响应是否为 WAF 拦截形态（任务书 P0-1 判定口径）：
// HTTP 403 且 body 无业务信封（无 `"code":`/`"msg":` JSON 字段——HTML 拦截页、
// 空体、纯文本均命中）。带业务信封的 403（11140 request illegal / 11128 等）
// 仍走既有分类链，不受影响。403 含 accountFault 文案的维持现状
// （ErrAccountFault → Disable），由 Classify 的规则序保证（本函数仅作形态
// 判定，不重复关键词逻辑）。
func IsWafBlocked(status int, body string) bool {
	return status == http.StatusForbidden && !hasBusinessEnvelope(body)
}

// retryAfterHeaderCandidates 冷却时长优先解析的响应头候选序列（P1-2，对齐
// intl CLI parseRetryAfterMs / parseRateLimitResetMs 的头族）：
// retry-after（秒，RFC 7231）/ retry-after-ms（毫秒）/ x-ratelimit-reset
// （epoch 秒或毫秒，取 now+ 剩余量）。大小写不敏感（http.Header.Get 已归一）。
var retryAfterHeaderCandidates = []string{"Retry-After", "Retry-After-Ms", "X-Ratelimit-Reset"}

// MaxRetryAfter limits explicit upstream cooldowns independently of the shorter
// local fallback. A real model window can span several hours.
const MaxRetryAfter = 24 * time.Hour

// ParseRetryAfter accepts delta-seconds, HTTP dates, milliseconds and reset epochs.
func ParseRetryAfter(h http.Header) (time.Duration, bool) {
	for _, name := range retryAfterHeaderCandidates {
		v := strings.TrimSpace(h.Get(name))
		if v == "" {
			continue
		}
		if isAllDigits(v) {
			if n, ok := parseRetryNumber(v, name); ok && n > 0 && n <= MaxRetryAfter {
				return n, true
			}
		} else if name == "Retry-After" {
			if at, err := http.ParseTime(v); err == nil {
				if d := time.Until(at); d > 0 && d <= MaxRetryAfter {
					return d, true
				}
			}
		}
	}
	return 0, false
}

// isAllDigits 报告 s 是否为纯数字（前置快筛，免 strconv 之后再判语义）。
func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// parseRetryNumber 按头名口径把纯数字串折算成时长。x-ratelimit-reset 是
// epoch 时刻而非时长：秒口径（10 位）与毫秒口径（13 位）都按「now+ 该时刻
// 的剩余量」折算，已在过去则不可用。位数不足（8 位以下）无法判定 epoch
// 语义的丢弃（宁缺毋滥：x-ratelimmit-reset 族实践发 epoch，短串多半是
// 序号之类的误用头）。
func parseRetryNumber(v, headerName string) (time.Duration, bool) {
	// 上限 16 位防 int64 溢出（超过 epoch 毫秒的现实量级必非法）。
	if len(v) > 16 {
		return 0, false
	}
	var n int64
	for _, r := range v {
		n = n*10 + int64(r-'0')
	}
	switch headerName {
	case "Retry-After":
		if n > int64(MaxRetryAfter/time.Second) {
			return 0, false
		}
		return time.Duration(n) * time.Second, true
	case "Retry-After-Ms":
		if n > int64(MaxRetryAfter/time.Millisecond) {
			return 0, false
		}
		return time.Duration(n) * time.Millisecond, true
	default:
		if len(v) >= 12 {
			return time.Until(time.UnixMilli(n)), true
		}
		return time.Until(time.Unix(n, 0)), true
	}
}

// ParseRateReset 从任何限流响应 body 里统一解析「将在 … 重置」时间（上游 UTC+8 文案），
// 或结构化 `resetAt` 字段（epoch 秒 / 毫秒）。成功返回解析出的**墙钟时刻**，失败返回
// 零值 + false。文本时间按 UTC+8 解释；epoch 字段本身与时区无关。
//
// 是否走模型级豁免、时日对齐到 until 还是 modelCooldowns，由冷却决策侧（pool）按
// IsModelRateLimit 判定，本函数只负责「把上游明说的恢复时刻抽出来」。没有时间文案
// 的限流也照常由调用方退回有界退避（绝不臆造时间）。
func ParseRateReset(body string) (time.Time, bool) {
	m := reSoftRateResetCN.FindStringSubmatch(body)
	if len(m) < 2 {
		if idx := reSoftRateResetEN.FindStringSubmatchIndex(body); len(idx) >= 4 {
			m = []string{body[idx[0]:idx[1]], body[idx[2]:idx[3]]}
			// 英文正则的可选时区后缀若被截断（如 UTC+8:-30 / UTC--8），
			// 紧随时间后的残余字符必须是分隔符/结束，否则视为畸形后缀拒绝。
			if end := idx[1]; end < len(body) {
				next := body[end]
				if next == ':' || next == '+' || next == '-' || next == '_' || (next >= '0' && next <= '9') ||
					(next >= 'A' && next <= 'Z') || (next >= 'a' && next <= 'z') {
					return time.Time{}, false
				}
			}
		}
	}
	if len(m) >= 2 {
		ts := strings.TrimSpace(m[1])
		// 文本里的时区后缀可能是 UTC+8 / UTC-5 / UTC+08:00；统一按解析出的 offset 解释，
		// 没有后缀时保持历史口径（固定 UTC+8）。
		if t, ok := parseResetClock(ts); ok {
			return t, true
		}
	}
	// 结构化 resetAt：客户截图里与中文文案同时出现，但部分上游版本只给字段（尤其
	// SSE 错误帧或本地化文案变化时）。只读信封的顶层 / error / data 节点，避免把
	// 请求回显里的同名字段当结果。
	if t, ok := parseJSONResetAt(body); ok {
		return t, true
	}
	return time.Time{}, false
}

// parseResetClock 解析文本墙钟：支持 `YYYY-MM-DD HH:MM:SS`、`YYYY-MM-DDTHH:MM:SS`、
// 以及带 `UTC+8` / `UTC-5` / `UTC+08:00` / `Z` 后缀的形态。无时区后缀沿用上游固定
// UTC+8 的历史口径。
func parseResetClock(raw string) (time.Time, bool) {
	ts := strings.TrimSpace(raw)
	loc := softRateResetLoc
	upper := strings.ToUpper(ts)
	zoneIdx := strings.Index(upper, "UTC")
	if zoneIdx < 0 {
		zoneIdx = strings.Index(upper, "GMT")
	}
	if zoneIdx >= 0 {
		prefix := strings.TrimSpace(ts[:zoneIdx])
		// CN 文案允许 `(UTC+8)` / `（UTC+8）` 这类括号包裹；括号属于时区写法，不属于时间。
		prefix = strings.TrimRight(prefix, "([{ （【")
		suffix := strings.TrimSpace(ts[zoneIdx:])
		suffix = strings.TrimRight(suffix, ")]} ）】")
		ts = strings.TrimSpace(prefix)
		zone, ok := parseUTCOffset(suffix)
		if !ok {
			// 无法识别的 UTC/GMT 后缀不能静默回落到默认 UTC+8，否则会算错数小时。
			return time.Time{}, false
		}
		loc = zone
	} else if strings.HasSuffix(strings.ToUpper(strings.TrimSpace(ts)), "Z") {
		ts = strings.TrimSpace(strings.TrimSuffix(strings.TrimSuffix(strings.TrimSpace(ts), "Z"), "z"))
		loc = time.UTC
	}
	// 带数字偏移的形态（RFC3339 的 T 分隔，以及上游常用的空格分隔
	// `YYYY-MM-DD HH:MM:SS+08:00` / `... +0800` / `... -07:00`）。
	for _, layout := range []string{
		time.RFC3339,
		"2006-01-02 15:04:05Z07:00",
		"2006-01-02 15:04:05 -07:00",
		"2006-01-02 15:04:05 -0700",
		"2006-01-02 15:04:05-0700",
		"2006-01-02T15:04:05 -07:00",
		"2006-01-02T15:04:05 -0700",
		"2006-01-02T15:04:05-0700",
	} {
		if t, err := time.Parse(layout, ts); err == nil {
			return t, true
		}
	}
	for _, layout := range []string{softRateTimeLayout, "2006-01-02T15:04:05", "2006-01-02 15:04"} {
		if t, err := time.ParseInLocation(layout, ts, loc); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// parseUTCOffset 解析 `UTC+8` / `UTC-5:00` / `UTC+05:30` / `UTC+0800` / `UTC`。
func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func parseUTCOffset(s string) (*time.Location, bool) {
	s = strings.ToUpper(strings.TrimSpace(s))
	s = strings.Trim(s, "()[]{} （）【】")
	if !strings.HasPrefix(s, "UTC") && !strings.HasPrefix(s, "GMT") {
		return nil, false
	}
	rest := strings.TrimSpace(s[3:])
	if rest == "" {
		return time.UTC, true
	}
	if rest[0] != '+' && rest[0] != '-' {
		return nil, false
	}
	sign := 1
	if rest[0] == '-' {
		sign = -1
	}
	rest = strings.TrimSpace(rest[1:])
	var hours, mins int
	if strings.Contains(rest, ":") {
		parts := strings.SplitN(rest, ":", 2)
		if len(parts) != 2 || !isDigits(parts[0]) || !isDigits(parts[1]) {
			return nil, false
		}
		h, err1 := strconv.Atoi(parts[0])
		m, err2 := strconv.Atoi(parts[1])
		if err1 != nil || err2 != nil {
			return nil, false
		}
		hours, mins = h, m
	} else if len(rest) <= 2 && isDigits(rest) {
		h, err := strconv.Atoi(rest)
		if err != nil {
			return nil, false
		}
		hours = h
	} else if len(rest) == 3 && isDigits(rest) {
		h, err1 := strconv.Atoi(rest[:1])
		m, err2 := strconv.Atoi(rest[1:])
		if err1 != nil || err2 != nil {
			return nil, false
		}
		hours, mins = h, m
	} else if len(rest) == 4 && isDigits(rest) {
		h, err1 := strconv.Atoi(rest[:2])
		m, err2 := strconv.Atoi(rest[2:])
		if err1 != nil || err2 != nil {
			return nil, false
		}
		hours, mins = h, m
	} else {
		return nil, false
	}
	if hours > 14 || mins > 59 || (hours == 14 && mins > 0) {
		return nil, false
	}
	prefix := "UTC"
	if strings.HasPrefix(s, "GMT") {
		prefix = "GMT"
	}
	return time.FixedZone(fmt.Sprintf("%s%+03d:%02d", prefix, sign*hours, mins), sign*(hours*3600+mins*60)), true
}

// parseJSONResetAt 在 JSON 信封的根 / error / data 节点读取 resetAt（epoch 秒或毫秒）。
func parseJSONResetAt(body string) (time.Time, bool) {
	var root map[string]json.RawMessage
	if json.Unmarshal([]byte(body), &root) != nil {
		return time.Time{}, false
	}
	nodes := []map[string]json.RawMessage{root}
	addNode := func(raw json.RawMessage) map[string]json.RawMessage {
		if len(raw) == 0 {
			return nil
		}
		var node map[string]json.RawMessage
		if json.Unmarshal(raw, &node) != nil {
			return nil
		}
		nodes = append(nodes, node)
		return node
	}
	errNode := addNode(root["error"])
	rootData := addNode(root["data"])
	if errNode != nil {
		// error.data 常见于腾讯统一信封
		addNode(errNode["data"])
	}
	if rootData != nil {
		addNode(rootData["error"])
	}
	_ = errNode
	for _, node := range nodes {
		for _, key := range []string{"resetAt", "reset_at", "resetAtMs", "reset_at_ms"} {
			raw := node[key]
			if len(raw) == 0 {
				continue
			}
			if t, ok := parseEpochJSON(raw, strings.HasSuffix(strings.ToLower(key), "ms")); ok {
				return t, true
			}
		}
	}
	return time.Time{}, false
}

// parseEpochJSON 把 JSON 数字或字符串解析为 epoch 时刻。10 位按秒、13 位按毫秒；
// 显式 ms 字段即使位数较少也按毫秒解释。负值 / 0 / 超范围（16 位以上）丢弃。
func parseEpochJSON(raw json.RawMessage, forceMillis bool) (time.Time, bool) {
	var s string
	if json.Unmarshal(raw, &s) != nil {
		s = string(raw)
	}
	s = strings.Trim(strings.TrimSpace(s), `"`)
	if s == "" || !isAllDigits(s) || len(s) > 16 {
		return time.Time{}, false
	}
	var n int64
	for _, r := range s {
		n = n*10 + int64(r-'0')
	}
	if n <= 0 {
		return time.Time{}, false
	}
	ms := forceMillis || len(s) >= 12 || n >= 1_000_000_000_000
	if ms {
		// 13 位毫秒（或 12 位以上）转秒；极端未来/过去交给调用方按 MaxRetryAfter 拒绝。
		if n > 9_999_999_999_999 {
			return time.Time{}, false
		}
		return time.UnixMilli(n), true
	}
	if n < 1_000_000_000 {
		return time.Time{}, false
	}
	return time.Unix(n, 0), true
}

// Classify 按 HTTP 状态码 + body 判定错误类别。
//
// 判定顺序自「严」到「宽」，每层的先后都有语义依据：
//  0. 11102（IsModelBlocked）——「该后端无此模型」确定性答复，语义最具体，最先判
//     （详见 IsModelBlocked 注释；只认 400/404，429+11102 属限流语义走第 3 层）。
//  1. 402 —— 真正的计费余额耗尽状态码，最严、最不可自愈，最先判。
//  2. sessionDeadRule —— 需要人工重登的终态。若 401 body 同时含 "12153" 与
//     "rate limit"（如网关错误页混排），归 session_dead：短冷却救不活失效 session，
//     误判为限流会让该死号留在池中反复被选中；且此层 marker 是精确词（12153 等），
//     比限流层的大范围子串更具体，具体优先于宽泛。
//  3. accountFaultRule —— 账号级授权/配额故障（11140 request illegal auth 风控、
//     14017 trial not activated register 未完成）。与 429 一起纳入轮换冷却，且必须
//     先于 status==429 判定：14017 常带 429 状态码，若落到 status==429 会误归
//     soft_rate（"限流"语义不符：限流可指数退避等自愈，账号级故障等不来）。
//     11140 的 model 级限流变体（rate-limiting 文案）因 marker 不含该文案而天然
//     不在此层命中，后续走 softRateRule 层，不受影响。
//  4. 429 + code 14018 —— 明确的账号积分耗尽，归 ErrHardCredit（issue #175）。
//     只认结构化业务码，不靠可能跨计费/限流两界的文案猜测。
//  5. status==429 —— 限流状态码兜底（本层先于 hardRule，fork-scan-absorb T-3）：
//     429 body 高频携带 "quota exceeded"/"额度不足" 等跨计费/限流两界的措辞，
//     若 hardRule 先判会把限流误归 ErrHardCredit 硬冷却到次日 04:00，白扔号约
//     12h。状态码是比关键词更权威的信号：上游既然给了 429，就按限流语义处理
//     （宁可短冷却自愈，不可长冷却弃号）；真正的余额耗尽由 402（第 1 层）或
//     14018（第 4 层）捕获，
//     非 429 状态码的 quota 措辞仍走下方 hardRule（第 5 层）。
//  6. hardRule —— 非 429 响应携带计费关键词（200 业务信封 / 403 信封等）。
//     "quota exceeded" 语义跨计费/限流两界，历史归 hard_credit；429 场景已由
//     第 5 层前置接管（issue #28 记录的非 429 反向误判风险保持原样，待上游
//     原始响应确认后再定）。
//  7. softRateRule —— 非 429 状态码携带限流文案（issue #28 修复点）。
//     位于此处可覆盖 200/400/403/5xx 各状态码；429 且 body 含文案时已被第 5 层
//     短路，结果同为 soft_rate。
//  8. 11115 —— 「prompt is too long」请求级语义：判在 404/5xx 与通用 4xx 兜底
//     之前（404 上打 11115 若落 ErrNotFound 会误冷却账号——上下文超限与账号无关）。
//  9. 404 / 5xx —— 与限流无关的常规分类。
//  10. IsWafBlocked —— 403 且无业务信封（HTML 拦截页/空体/纯文本）：APISIX WAF
//     拦截形态（WAF 403 修复 P0-1）。判在通用 4xx 兜底**之前**：此前该形态落
//     ErrClient → applyErrorPolicy 只换号不罚 → 连环 403（报告 §4.1 的根因）。
//     带业务信封的 403 已被上方各层捕获（11140 request illegal →
//     ErrAccountFault 禁用语义不变），走不到本层。
//  11. 内容策略/参数错误/其他 4xx —— 通用兜底。
//
// isEmptyMessage 11151「a message has empty content」的判定：code 标记 + 文案双通道。
// 文案在中文体里也可能出现，所以同时认 code（宽松形态，见 codeMarker）。
func isEmptyMessage(lower string) bool {
	return codeMarker(lower, "11151") ||
		strings.Contains(lower, "a message has empty content") ||
		strings.Contains(lower, "存在空白消息")
}

func isToolCallMismatch(lower string) bool {
	return strings.Contains(lower, "tool calls and tool results do not match") ||
		strings.Contains(lower, "tool_call_sequence_broken") ||
		codeMarker(lower, "11148")
}

// IsUpstreamQueue 是否为「上游排队」而非账号限流：429 + 6020 / queue.waiting。
//
// 6020 的 queue_position 只随全局队列推进，换账号不会变好；把它当账号级 429
// 会按 600s 冷却每个被轮到的号（任务现场 6 条请求冷 18 个健康号）。
func IsUpstreamQueue(body string) bool {
	if strings.TrimSpace(body) == "" {
		return false
	}
	if strings.Contains(strings.ToLower(body), "queue.waiting") {
		return true
	}
	return hasBusinessCode(body, "6020")
}

func Classify(status int, body string) ErrKind {
	return classifyResponse(status, body, responseSignals(status, body), nil)
}

func classifyResponse(status int, body string, signals errorSignals, headers http.Header) ErrKind {
	if kind := signals.authKind(status, headers); kind != ErrNone {
		// A timed-out request can carry an old authentication envelope. Stop
		// this request, but do not count it as a decision on the live session.
		if status == http.StatusRequestTimeout {
			return ErrAuthGateway
		}
		return kind
	}
	// 11102「该后端无此模型」须最先判：它是「模型在后端不存在」的确定性答复，语义比
	// 计费/限流都更具体——若不先判，msg 里的 "service info not found" 虽不含余额词、
	// 但可能被更宽的 4xx 兜底归为 ErrClient（只换号不避让），该坏号会留在池内反复被选中。
	// 先于 hardRule：11102 答复的 msg 是模型不存在，不含 credit/quota/积分 等计费词，
	// 正常不会撞 hardRule，但前置判定让语义零歧义（防上游未来在 msg 里混入余额词）。
	// 只认 400/404（见 IsModelBlocked），429+11102 落下方 status==429 层走限流语义。
	if signals.code != modelRateLimitCode && IsModelBlocked(status, body) {
		return ErrModelBlocked
	}
	if status == http.StatusPaymentRequired {
		return ErrHardCredit
	}
	lower := strings.ToLower(body)
	// 同一业务码可能是渠道校验、内容策略或仅说明本次请求被拦截。
	// 保留既有分类，但不能因通用拒绝文案换号重发或标记账号故障。
	if status == http.StatusBadRequest || status == http.StatusForbidden || status >= 200 && status < 300 {
		if signals.channelCode != "" {
			return ErrAccountFault
		}
		if signals.contentCode != "" {
			return ErrContentBlocked
		}
		if signals.requestCode != "" {
			if strings.Contains(signals.text, "conversation id missing") {
				return ErrAccountFault
			}
			if contentBlockedRule.hit(signals.text, signals.text) {
				return ErrContentBlocked
			}
			return ErrClient
		}
	}
	if accountFaultRule.hit(body, lower) {
		return ErrAccountFault
	}
	// 14018 是明确的账号积分耗尽业务码。它必须先于通用 429 兜底，否则会被误判为
	// 可自愈的软限流并在全池冷却时反复兜底选中（issue #175）。仅按结构化 code
	// 判定；无该 code 的 "credits exhausted" 文案仍保持普通 429 的软限流语义。
	if status == http.StatusTooManyRequests && hasBusinessCode(body, "14018") {
		return ErrHardCredit
	}
	// Only a confirmed 6004 can narrow the hold to one model. HTTP 402,
	// account policy and explicit billing refusals above remain terminal.
	if signals.code == modelRateLimitCode {
		return ErrSoftRate
	}
	// 6020「排队等待」不是账号级限流：队列全局共享，账号不该被冷却。必须判在
	// 通用 429 兜底之前（issue #416）。只认 429，200 + 6020 文案不改变分类。
	if status == http.StatusTooManyRequests && IsUpstreamQueue(body) {
		return ErrUpstreamQueue
	}
	// #617 的 14003 同时带有通用的 "too many requests" 和明确的模型繁忙提示。
	// 只在同一错误节点提供两项证据时缩小等待范围，不按请求标识或正文猜测。
	if (status >= 200 && status < 300 || status == http.StatusBadRequest || status == http.StatusTooManyRequests) &&
		signals.modelBusy && !signals.otherCode && signals.authKind(http.StatusBadRequest, nil) == ErrNone &&
		!hardRule.hit(signals.text, signals.text) && !strings.Contains(signals.text, "积分耗尽") &&
		!strings.Contains(signals.text, "account banned") {
		return ErrModelBusy
	}
	// status==429 先于 hardRule（fork-scan-absorb T-3）：限流响应 body
	// 高频携带 "quota exceeded"/"额度不足" 等跨两界措辞，hardRule 先判会误归
	// ErrHardCredit 硬冷却到次日 04:00。402 真余额在上层已判；非 429 的 quota
	// 措辞仍走下方 hardRule，历史语义不变。
	if status == http.StatusTooManyRequests {
		return ErrSoftRate
	}
	if hardRule.hit(body, lower) {
		return ErrHardCredit
	}
	if softRateRule.hit(body, lower) {
		return ErrSoftRate
	}
	// 11115「prompt is too long」（任务书 prompt-too-long §1）：判在 404/5xx/
	// WAF/内容策略/参数错误/通用 4xx 之前——请求级语义最具体（上下文超限），须
	// 先于宽泛的状态码兜底（404 兜底会误归 ErrNotFound 只冷却不透传；ErrClient
	// 只换号，浪费健康号配额）。只认请求级 4xx 状态码（见 promptTooLongRule），
	// 429/5xx 在上方已被各自状态码层短路（限流/服务端故障语义优先）。
	if isPromptTooLongStatus(status) && promptTooLongRule.hit(body, lower) {
		return ErrPromptTooLong
	}
	if status == http.StatusNotFound {
		return ErrNotFound
	}
	if status >= 500 {
		return ErrServer
	}
	// WAF 403（无业务信封的拦截形态）：判在内容策略/参数错误/通用 4xx 之前——
	// 这些层只认带文案的 body，WAF 空体/HTML 永远不会命中它们的 marker，
	// 但落 ErrClient 兜底的代价是「只换号不罚」（报告根因），必须在兜底前分流。
	// 带信封的 403 在上方各层已有权威分类，不受影响。
	if IsWafBlocked(status, body) {
		return ErrWafBlock
	}
	// 图片格式/数据错误是确定性的请求级错误：同 body 换账号结果不变，直接
	// fail-fast，避免把健康账号轮转一遍后仍把最终 503 返回给客户端。
	// 业务码 11135 经 codeMarker 而非字面量 marker：上游 JSON 含空白
	// （`"code": 11135`）时字面量 marker 会漏判，导致退化成 ErrClient 并继续轮转。
	// 口径与 hint.go 的 isInvalidImageData（同样用 codeMarker）一致。
	if status == http.StatusBadRequest && (invalidImageRule.hit(body, lower) || codeMarker(lower, "11135")) {
		return ErrImageInvalid
	}
	// 11101 的「不支持的内容类型」形态（issue #530）：input_audio / video 等 part
	// 由请求内容决定，同 body 换账号结果不变。首遇 fail-fast，不再按 ErrBadParams
	// 轮完整池后把 400 包装成 503。
	if status == http.StatusBadRequest && unsupportedContentRule.hit(body, lower) {
		return ErrUnsupportedContent
	}
	// 11148 is deterministic for this request body, so switching accounts cannot fix it.
	if status == http.StatusBadRequest && isToolCallMismatch(lower) {
		return ErrToolCallMismatch
	}
	// 11151「a message has empty content」：同样是**请求内容**决定的结果（issue #203）。
	// 判在通用 4xx 之前：否则它落 ErrClient「只换号不罚号」，轮完一圈拿 503 收场 ——
	// 客户端看到的是「服务不可用」，而真实原因只是对话里有一条空消息。
	if status == http.StatusBadRequest && isEmptyMessage(lower) {
		return ErrEmptyMessage
	}
	// 内容策略拦截（HTTP 400 + 审核文案）：判在通用 ErrClient 之前。
	// 这是请求级拒绝，不罚账号，也不修改请求后重发。
	// 请求体解析失败（HTTP 400 + Unmarshal chat params failed / code 11101）：
	// 这是"发给上游的 body 有问题"。网关侧截断已由 413 消灭（issue #41 commit A），
	// 剩余来源是客户端 JSON 本身畸形——换了账号照样 400，不该罚号（白白冷却好号）。
	// 归 ErrBadParams：不冷却/不熔断/不计错，但**仍然轮转**（不同账号可能有不同的
	// 模型权限，值得再试一次）。
	if status >= 400 {
		if contentBlockedRule.hit(body, lower) {
			return ErrContentBlocked
		}
		if badParamsRule.hit(body, lower) {
			return ErrBadParams
		}
		return ErrClient
	}
	// HTTP 200 但业务 code 非 0 且含余额关键词的情况已被上面 hardRule 捕获。
	return ErrNone
}

// apiEnvelope 上游统一信封。
type apiEnvelope struct {
	Data json.RawMessage `json:"data"`
}

// Client 上游 HTTP 客户端。Base 字段可覆盖便于测试。
type Client struct {
	checkins           checkinCache
	RefreshPaused      func(uid string) bool
	OnRefreshRateLimit func(account *auth.Auth, retryAfter time.Duration)
	OnRefreshSuccess   func(account *auth.Auth)
	HTTP               *http.Client

	// ChatHTTP 聊天 SSE 专用 client：无总时长上限（Timeout=0），首字节由
	// Transport.ResponseHeaderTimeout 约束，流中空闲由 IdleTimeout 约束。
	// 与 HTTP 共享同一个 *http.Transport 实例，连接池不重复。
	ChatHTTP *http.Client

	// 推理直连开启时使用的独立连接池（Lazy 初始化）。与 HTTP/ChatHTTP、
	// 账号线路 Transport 全部分开，避免直连与代理连接互串。
	directMu   sync.Mutex
	directTr   *http.Transport
	directHTTP *http.Client
	directChat *http.Client

	// HeaderTimeout 聊天 SSE 首字节前（响应头）超时；<=0 表示未设置（回落 HTTP.Timeout）。
	HeaderTimeout time.Duration
	// IdleTimeout 聊天 SSE 流中空闲超时；<=0 表示禁用空闲监控。
	IdleTimeout time.Duration

	// effortsMu/efforts 缓存各模型 supportedEfforts（FetchModels 刷新），供请求体 effort 降级。
	// 键按 realm 分层（map[realm]map[model][]efforts）：CN 探测结果不得被 global 同模型名
	// 请求复用（同名不同档位会错误降级，C-2）。global 侧暂无 efforts 探测 → 桶缺失即透传。
	effortsMu sync.RWMutex
	efforts   map[string]map[string][]string

	// defaultEfforts 缓存各模型 reasoning.defaultEffort（FetchModels 刷新），供
	// thinking.go 补档：缺显式 effort 时优先用模型声明默认档，空串回退硬编码 high。
	// 与 efforts 同 realm 分层桶（同 C-2 隔离原则），共用 effortsMu。
	defaultEfforts map[string]map[string]string

	// globalModels 缓存 global 模型名目录纯动态探测结果（1h TTL + 5min 负缓存），
	// 见 global_models.go。按实例持有，测试新建 Client 即隔离。
	globalModels fetchGlobalModelsCache

	// imageModels/imageCharges 是媒体生成模型的旁路目录与分档实扣观测。
	// 模型按实例隔离；实扣为内存态，重启清零，长期账本仍由 pool.ModelCosts 负责。
	imageMu       sync.Mutex
	imageModels   map[string][]ModelInfo
	imageChargeMu sync.Mutex
	imageCharges  map[string]ImageChargeAgg

	// SanitizeFingerprints 出站请求体黑名单指纹脱敏开关（默认 true；false 完全还原）。
	SanitizeFingerprints bool

	// GzipBody chat 请求体超过 gzipBodyThreshold 时用 gzip 压缩后再发上游
	// （issue #297）。false 完全还原为不压缩（排障开关）。
	// 只压 chat：refresh/checkin/billing 的请求体都在几 KB 量级，压了纯耗 CPU。
	GzipBody bool

	// DisableDeviceHeaders 关闭账号级稳定设备头 X-Machine-ID / X-Session-ID
	// （issue #516 的 A/B 开关）。默认 false（照旧注入）；对账排查时设为 true，
	// 观察设备头是否是上游风控/批量作废的触发特征。
	DisableDeviceHeaders bool

	// refreshMu/refreshInFlight 同账号刷新单飞（issue:RT 一次性轮换）：
	// WorkBuddy 的 refreshToken 是**一次性**的，同账号并发 refresh 会把同一个 RT
	// 重复送上游，第二条必然撞 12153（invalid_grant: refresh token revoked）→ 整条
	// RT 链作废、账号恒 401 只能人工重登。这里按 UID 串行化：同 UID 同时只允许一个
	// 刷新在途，其余等待并复用其结果（single-flight）。无 UID 的临时 auth 退化为按
	// 对象指针去重，仍保证同一对象串行。
	refreshMu       sync.Mutex
	refreshInFlight map[string]*refreshFlight
	refreshDelays   map[[32]byte]refreshDelay // 同一凭据的临时故障退避，也由 refreshMu 保护

	// UserAgent 出站 User-Agent 显式覆盖（非空时全路径生效，优先于 ua_style 形态
	// 与 billingUA 单段式）。空 = 默认官方形态：chat/refresh/FetchModels 走
	// `WorkBuddy/<ver>`（global 为 `WorkBuddy AI/<ver>`）；billing/checkin 走
	// `WorkBuddy/<ver>`（仅当 client_name 非空，见 billingUA）。
	// issue #42 深挖：官网「使用端」列基于出站请求的 UA/X-Product 服务端归因，
	// 官方 WorkBuddy 桌面 UA 见 defaultWorkBuddyUAFor。用户仍可显式配置完全
	// 自定义的 UA。
	UserAgent string

	// UAStyle 默认 UA 形态（config upstream.ua_style）：
	//   - 空 / "desktop"（默认）：官方桌面端单段式 `WorkBuddy/<ver>`，
	//     global 为 `WorkBuddy AI/<ver>`（issue #497）；
	//   - "cli"：旧版官方 CLI 三段式
	//     `WorkBuddy/<ver> <platform>/<ver> CLI/<cliVer>`。
	// 仅影响 chat/refresh/FetchModels 的默认 UA；billing/checkin 恒为单段。
	// 显式 UserAgent 仍最高优先。
	UAStyle string

	// DeviceToken 设备风控 Token（X-Device-Token 头）兜底来源：config upstream.device_token。
	// 仅当 auth.Auth.DeviceToken 为空时才取此值；两者皆空则不注入该头。
	// 容器内无桌面端 Turing SDK，这是把外部（宿主/桌面端）生成的 token 注入的入口。
	// 另见 DeviceTokenFile 缓存读取：宿主可把 token 落 /app/data/device_token 共用。
	DeviceToken string

	// DeviceTokenFile 宿主落盘的 device token 文件路径（可选，空 = 不读文件）。
	// 读取频率限 5 分钟一次缓存（见 device_token.go），>1KB 或读失败则忽略。
	// 解析优先级：auth.Auth.DeviceToken > DeviceToken（config）> DeviceTokenFile（文件）。
	DeviceTokenFile string

	// ClientName 用量归属头取值（X-Product / X-IDE-Name / X-IDE-Type / X-IDE-Version）。
	// 空（默认）= "WorkBuddy"：伪造官方桌面端指纹（X-IDE-* 四头 + X-Agent-Purpose，
	// 见 injectAttribution / attributionClientName）。显式配 "SaaS" 还原旧行为
	// （仅 X-Product="SaaS"，不设 X-IDE-*）；配其他值则四头跟随该值。
	ClientName string

	// ClientVersion WorkBuddy 客户端版本段（出站 UA 的 `WorkBuddy/<ver>` + B 段的
	// X-IDE-Version）。空 = 内置默认 defaultClientVersion（对齐官方 5.11.3 分发包）。
	// config upstream.client_version 覆盖。
	ClientVersion string

	// CliVersion 出站 UA 中 `CLI/<ver>` 段版本。空 = 内置默认 defaultCliVersion
	// （对齐官方内置 CLI 2.63.2）。仅在 ua_style=cli 时使用；config
	// upstream.cli_version 覆盖。
	CliVersion string

	// PassthroughIP 是否透传客户端 IP 给上游（X-Forwarded-For/X-Real-IP 首段）。
	// 缺省 false（反代安全边界）；handler 在 chat 路径按请求把 clientIP 参数传入 ChatStream，
	// 由 ChatHeaders 注入（不再挂共享字段，杜绝并发串扰）。
	PassthroughIP bool

	ChatBaseCN    string
	BillingBaseCN string

	// AgentToolBaseOverride agenttool 域覆盖（0057 web search）。
	// 空 = 内置默认 https://www.workbuddy.cn（CLI product.json endpoint）。
	// 仅供测试注入；生产需要换域时再走 config 落地，保持配置面最小。
	AgentToolBaseOverride string

	// ChatBaseGlobal / BillingBaseGlobal 国际版（global realm）上游 base。
	// 空 = 缺省默认 https://www.workbuddy.ai（D5）。
	ChatBaseGlobal    string
	BillingBaseGlobal string

	// GlobalEnabled 是否启用 global realm 路由（config global.enabled，缺省 true）。
	// 关闭时停止国际版账号的出站请求，凭据归属和目标域不随开关改变。
	GlobalEnabled bool
}

const (
	defaultChatBaseCN    = "https://copilot.tencent.com"
	defaultBillingBaseCN = "https://www.codebuddy.cn"
)

// New 生产默认值。Transport 由 newTransport() 集中构造（连接层加固：禁 h2 /
// TLS 握手超时 / 短 keepalive 探测，参数见 transport.go）。
func New() *Client {
	tr := newTransport()
	return &Client{
		HTTP:                 &http.Client{Timeout: 120 * time.Second, Transport: tr},
		ChatHTTP:             &http.Client{Timeout: 0, Transport: tr}, // 无总时长；首字节由 ResponseHeaderTimeout 管
		SanitizeFingerprints: true,
		GzipBody:             true,
		ChatBaseCN:           defaultChatBaseCN,
		BillingBaseCN:        defaultBillingBaseCN,
	}
}

// chatHTTP 返回聊天专用 client；未设置（如测试只注入 HTTP）时回落 HTTP。
func (c *Client) chatHTTP() *http.Client {
	if c.ChatHTTP != nil {
		return c.ChatHTTP
	}
	return c.HTTP
}

// checkAccountRealm 同时检查进程与当前客户端的版本开关。仅返回固定错误，
// 不泄露身份或线路配置，也不把本地配置问题记为账号认证失败。
func (c *Client) checkAccountRealm(a *auth.Auth) error {
	if !a.RealmAllowed() || (!c.GlobalEnabled && a.NativeRealm() == "global") {
		return &Error{Kind: ErrAuthRealm, Status: http.StatusServiceUnavailable, Msg: authSummary(ErrAuthRealm)}
	}
	return nil
}

// clientFor 返回该账号出站应使用的 client（issue #210）。
//
// 未绑线路（ProxyName 为空）→ 走原来的共享 client，行为一字不变。
// 绑了线路 → 换成按线路缓存的 Transport（连接池分开，出口不串）。
// 线路名未知 → 返回 error，**不静默直连**：静默直连等于「以为隔离了其实没有」。
func (c *Client) clientFor(a *auth.Auth, chat bool) (*http.Client, error) {
	return c.clientForClass(a, trafficAccount, chat)
}

// clientForClass 按流量类别选客户端。
//
//   - trafficInference 且开启 upstream.inference_direct：直接返回独立直连 client，
//     不读取账号 ProxyName，也不读取 HTTP_PROXY/HTTPS_PROXY（Proxy=nil）；
//     直连失败不自动回退账号代理。
//   - 其余（默认开关关闭，或账号任务类）：沿用账号绑定线路 → 共享 client 的旧语义。
//     线路未知/停用/地址非法时返回明确 error，调用方直接失败，不静默直连。
func (c *Client) clientForClass(a *auth.Auth, class trafficClass, chat bool) (*http.Client, error) {
	return c.clientForContext(context.Background(), a, class, chat)
}

func (c *Client) clientForContext(ctx context.Context, a *auth.Auth, class trafficClass, chat bool) (*http.Client, error) {
	if a != nil {
		if err := c.checkAccountRealm(a); err != nil {
			return nil, err
		}
	}
	if class == trafficInference {
		direct, pinned := ctx.Value(inferenceRouteKey{}).(bool)
		if !pinned {
			direct = InferenceDirectEnabled()
		}
		if direct {
			return c.directClient(chat), nil
		}
	}
	name := ""
	if a != nil {
		name = strings.TrimSpace(a.ProxyName)
	}
	if name == "" {
		if chat {
			return c.chatHTTP(), nil
		}
		if c.HTTP != nil {
			return c.HTTP, nil
		}
		return &http.Client{Timeout: 120 * time.Second, Transport: newTransport()}, nil
	}
	tr, err := c.routeTransport(name)
	if err != nil {
		label := ""
		if a != nil {
			label = logfmt.Label(a.UID, a.Nickname) + " "
		}
		return nil, fmt.Errorf("账号 %s出口线路不可用：%w", label, err)
	}
	if chat {
		// 聊天无总时长（SSE 长流），首字节由 Transport 的 ResponseHeaderTimeout 管
		return &http.Client{Timeout: 0, Transport: tr}, nil
	}
	timeout := 120 * time.Second
	if c.HTTP != nil && c.HTTP.Timeout > 0 {
		timeout = c.HTTP.Timeout
	}
	return &http.Client{Timeout: timeout, Transport: tr}, nil
}

// defaultGlobalBase 缺省 global base（D5：config 未覆盖时默认 workbuddy.ai）。
const defaultGlobalBase = "https://www.workbuddy.ai"

// globalChatBase 生效的 global chat base：Client.ChatBaseGlobal 非空取之，否则默认。
func (c *Client) globalChatBase() string {
	if c.ChatBaseGlobal != "" {
		return c.ChatBaseGlobal
	}
	return defaultGlobalBase
}

// globalBillingBase 生效的 global billing base：Client.BillingBaseGlobal 非空取之，否则默认。
func (c *Client) globalBillingBase() string {
	if c.BillingBaseGlobal != "" {
		return c.BillingBaseGlobal
	}
	return defaultGlobalBase
}

// globalOn 报告账号是否路由到 global 上游：GlobalEnabled 开且账号 Realm()==global。
// 双保险：config 开关是第一道闸（上游侧），auth.Realm() 的开关闸是第二道（账号侧）。
func (c *Client) globalOn(a *auth.Auth) bool {
	return c.GlobalEnabled && a != nil && a.NativeRealm() == "global" && a.RealmAllowed()
}

// 目标域按原始版本选择。即使在准备请求期间切换开关，也不允许改投国内版。
func (c *Client) chatBase(a *auth.Auth) string {
	if a != nil && a.NativeRealm() == "global" {
		return c.globalChatBase()
	}
	return c.ChatBaseCN
}

// prepareBody 组装出站请求体（脱敏开关由 Client.SanitizeFingerprints 控制）。
// 显式传 realm 使 effort 降级按域取桶：CN 探测信息不得作用到 global 请求（C-2）。
// conversationID 为网关解析出的会话标识（用于 prompt_cache_key 注入的会话段；
// body 里自带 conversation_id 时以 body 为准）。uid8 来自账号 UID，是跨账号硬隔离段。
func (c *Client) prepareBody(body []byte, realm, uid, conversationID string) []byte {
	efforts, defs := c.effortsSnapshot(realm), c.defaultEffortsSnapshot(realm)
	if realmKey(realm) == "global" {
		// global 域降级源 = 远端探测桶（权威）∪ 产品静态兜底表（全局 21 名内档位如
		// deepseek-v4.1-flash ['high']）。当前探测桶为空时也按静态表降级，不全程透传
		// （issue #84：往 WorkBuddy 上游发 low/max 非法，须降级到 high）。
		efforts, defs = globalEffortMap(efforts, defs)
	}
	body = PrepareBodyOptWithEffortsAndDefault(body, c.SanitizeFingerprints, efforts, defs)
	// prompt_cache_key 注入（P0 费用优化，费用降 ~17×）：按账号隔离的稳定缓存键，
	// 让同一客户端对同一账号的连续请求命中上游前缀缓存。
	body = InjectPromptCacheKey(body, uid, conversationID)
	return body
}

// effortsSnapshot 返回指定 realm 的 effort 能力缓存副本；该域无探测 → nil（透传不降级）。
func (c *Client) effortsSnapshot(realm string) map[string][]string {
	c.effortsMu.RLock()
	defer c.effortsMu.RUnlock()
	bucket, ok := c.efforts[realmKey(realm)]
	if !ok || len(bucket) == 0 {
		return nil
	}
	cp := make(map[string][]string, len(bucket))
	for k, v := range bucket {
		cp[k] = v
	}
	return cp
}

// defaultEffortsSnapshot 返回指定 realm 的模型 defaultEffort 缓存副本；
// 该域无探测或无声明默认档 → nil（thinking.go 回退硬编码 high）。
func (c *Client) defaultEffortsSnapshot(realm string) map[string]string {
	c.effortsMu.RLock()
	defer c.effortsMu.RUnlock()
	bucket, ok := c.defaultEfforts[realmKey(realm)]
	if !ok || len(bucket) == 0 {
		return nil
	}
	cp := make(map[string]string, len(bucket))
	for k, v := range bucket {
		cp[k] = v
	}
	return cp
}

// realmKey 归一化 efforts 缓存键：cn/global。空 realm 视为 cn（老调用/无前缀模型名）。
func realmKey(realm string) string {
	if realm == "" {
		return "cn"
	}
	return realm
}

// storeEfforts 按 realm 写入 effort 能力缓存桶（efforts + defaultEfforts），并发安全。
// 供 CN FetchModels 与 global 探测共用：拉取到的模型档位落桶后，出站请求体 normalizeReasoningEffort
// 才能按域降级。efforts 与 defs 均空时删除该 realm 桶（等价「该域无可降级档位」）。
// 调用方负责在「无新数据」时跳过写（CN 侧空桶不清既有桶，见 FetchModels 尾部）。
func (c *Client) storeEfforts(realm string, efforts map[string][]string, defs map[string]string) {
	c.effortsMu.Lock()
	defer c.effortsMu.Unlock()
	if c.efforts == nil {
		c.efforts = make(map[string]map[string][]string)
	}
	if c.defaultEfforts == nil {
		c.defaultEfforts = make(map[string]map[string]string)
	}
	k := realmKey(realm)
	if len(efforts) == 0 && len(defs) == 0 {
		delete(c.efforts, k)
		delete(c.defaultEfforts, k)
		return
	}
	c.efforts[k] = efforts
	c.defaultEfforts[k] = defs
}

// GlobalEffortSnapshot 导出 global 域 effort 能力缓存（探测下发 ∪ 静态兜底合并后的桶），
// 供 /v1/models 输出 reasoning_supported_efforts / reasoning_default_effort。
// 返回副本；桶未填充（无 global 账号或从未探测）→ nil（调用方回落静态兜底表）。
func (c *Client) GlobalEffortSnapshot() (efforts map[string][]string, defaults map[string]string) {
	return c.effortsSnapshot("global"), c.defaultEffortsSnapshot("global")
}

func (c *Client) billingBase(a *auth.Auth) string {
	if a != nil && a.NativeRealm() == "global" {
		return c.globalBillingBase()
	}
	return c.BillingBaseCN
}

// CN 与 global 共用的签到提交路径。
const dailyCheckinPathV2 = "/v2/billing/meter/daily-checkin"

// 签到活动状态按版本查询。无效回执不切换域名、路径或直接提交。
func (c *Client) checkinActivityPath(a *auth.Auth) string {
	if c.globalOn(a) {
		return "/billing/meter/checkin-activity-status"
	}
	return "/v2/billing/meter/checkin-activity-status"
}

// credentialResponse keeps redirects and the caller's cookie jar out of all
// authenticated JSON requests, including the dedicated refresh decoder.
func (c *Client) credentialResponse(a *auth.Auth, req *http.Request) (*http.Response, error) {
	return c.credentialResponseClass(a, trafficAccount, req)
}

func (c *Client) credentialResponseClass(a *auth.Auth, class trafficClass, req *http.Request) (*http.Response, error) {
	client, err := c.clientForContext(req.Context(), a, class, false)
	if err != nil {
		return nil, err
	}
	return credentialClient(client).Do(req)
}

// doJSON 发请求并解信封。半截正文不参与分类，保留明确的 HTTP 拒绝。
func (c *Client) doJSON(a *auth.Auth, req *http.Request) (json.RawMessage, error) {
	return c.doJSONClass(a, trafficAccount, req)
}

func (c *Client) doJSONClass(a *auth.Auth, class trafficClass, req *http.Request) (json.RawMessage, error) {
	resp, err := c.credentialResponseClass(a, class, req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if ue := redirectError(resp.StatusCode); ue != nil {
		return nil, ue
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		if ue := incompleteRejection(resp); ue != nil {
			return nil, ue
		}
		return nil, fmt.Errorf("read body: %w", err)
	}
	if ue := HTTPError(resp.StatusCode, resp.Header, string(raw)); ue != nil {
		return nil, ue
	}
	var env apiEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("parse failed: %w", err)
	}
	return env.Data, nil
}

// refreshIOTimeout 单次 refresh 网络调用的总时长上限。
// 远小于 HTTP.Client.Timeout(120s)：refresh 持锁窗口内做网络 I/O，超时越短，
// 单账号 hang 对该账号相关操作的阻塞越短（issue:持锁 120s I/O → 池级停滞）。
const refreshIOTimeout = 30 * time.Second

// refreshTokenExpiresInMax refresh 响应 expiresIn 的量级上限（10 年，纯防御值：
// 实测 R-D 响应恒 5184000=60d）。超限不用于计算新令牌有效期。
const refreshTokenExpiresInMax = 10 * 365 * 24 * time.Hour

// refreshFlight 一个在途刷新的共享票据：等待方在 done 关闭后读 err 即得首发结果。
type refreshFlight struct {
	done    chan struct{}
	account *auth.Auth
	before  *auth.Auth
	err     error
}

// ErrRefreshSuperseded prevents a waiter with a different credential object
// from receiving the previous login's result, even if the UID is identical.
var ErrRefreshSuperseded = errors.New("account changed during refresh")

type sharedRefreshError struct{ error }

func (e *sharedRefreshError) Unwrap() error { return e.error }

// SharedRefreshFailure marks followers of a single operation. They still see
// the original failure, but must not advance the same account's streak again.
func SharedRefreshFailure(err error) bool {
	var shared *sharedRefreshError
	return errors.As(err, &shared)
}

// RefreshToken 以 UID 合并同一进程的并发请求。真实账号还要取得与面板共用的
// 文件锁，从核验磁盘凭据到原子写回都不释放，防止重复提交同一枚轮换凭据。
// 网络请求有独立超时且不持有 a.mu。等待者只有在写回结束后才收到结果。
func (c *Client) RefreshToken(a *auth.Auth) error {
	return c.RefreshTokenWithFallback(a, nil)
}

// RefreshTokenWithFallback 供没有安装 OnRefreshSuccess 的独立调度器使用。
// 只有实际完成上游刷新及写回的请求可以清除连续失败，磁盘同步和单飞跟随者不触发。
func (c *Client) RefreshTokenWithFallback(a *auth.Auth, onSuccess func(*auth.Auth)) error {
	return c.RefreshTokenIfCurrent(a, nil, onSuccess)
}

// RefreshTokenIfCurrent 让调用方在判定续期前取得的快照参与校验。排队或等待
// 调度时前一轮可能已经结束，即使使用同一 *Auth 也不能再次提交刚换回的 RT。
// before 只能为 a.RefreshSnapshot() 的私有结果；nil 表示直接发起刷新。
func (c *Client) RefreshTokenIfCurrent(a, before *auth.Auth, onSuccess func(*auth.Auth)) error {
	return c.RefreshTokenObserved(a, before, onSuccess, nil)
}

// RefreshTokenObserved 在原有成功回调之外通知本次真正提交新凭据的调用方。
// 磁盘同步、单飞跟随者和写回失败均不会调用 committed。
func (c *Client) RefreshTokenObserved(a, before *auth.Auth, onSuccess, committed func(*auth.Auth)) error {
	key := a.UID
	if key == "" {
		// 无 UID 的临时 auth：退化为按对象指针去重，仍保证同一对象串行。
		key = fmt.Sprintf("%p", a)
	}
	c.refreshMu.Lock()
	if c.refreshInFlight == nil {
		c.refreshInFlight = make(map[string]*refreshFlight)
	}
	if f, ok := c.refreshInFlight[key]; ok {
		c.refreshMu.Unlock()
		if f.account != a || (before != nil && f.before != nil && !before.MatchesRefreshLocked(f.before)) {
			return ErrRefreshSuperseded
		}
		<-f.done
		if f.err != nil {
			return &sharedRefreshError{f.err}
		}
		return nil
	}
	f := &refreshFlight{done: make(chan struct{}), account: a, before: before}
	c.refreshInFlight[key] = f
	c.refreshMu.Unlock()

	if c.OnRefreshSuccess != nil {
		onSuccess = c.OnRefreshSuccess
	}
	if committed != nil {
		notify := onSuccess
		onSuccess = func(account *auth.Auth) {
			if notify != nil {
				notify(account)
			}
			committed(account)
		}
	}
	err := c.refreshTokenOnce(a, before, onSuccess)

	c.refreshMu.Lock()
	f.err = err
	close(f.done)
	delete(c.refreshInFlight, key)
	c.refreshMu.Unlock()
	return err
}

func (c *Client) refreshTokenOnce(a, before *auth.Auth, onSuccess func(*auth.Auth)) error {
	var reused bool
	if a.FilePath != "" {
		// Even reusing a recent disk rotation must not authorize cross-region dispatch.
		if _, err := c.refreshBase(a.RefreshSnapshot()); err != nil {
			return err
		}
		release, err := auth.TryRefreshLock(a.FilePath)
		if err != nil {
			if errors.Is(err, auth.ErrRefreshLockBusy) {
				return fmt.Errorf("%w: %w", ErrRefreshSuperseded, err)
			}
			return fmt.Errorf("%w: cannot secure credential file", ErrRefreshSuperseded)
		}
		defer release()
		if reused, err = syncRefreshSession(a); err != nil {
			return err
		}
	}
	hdrSnapshot := a.RefreshSnapshot()
	if before != nil && !hdrSnapshot.MatchesRefreshLocked(before) {
		// 仅将已确认有效、归属和线路不变的新凭据视为本次已有的结果。
		// 未完成的换发、过期/未知有效期、旧一代文件均不允许派发或重提。
		if before.ProxyName != hdrSnapshot.ProxyName || before.DeviceToken != hdrSnapshot.DeviceToken ||
			hdrSnapshot.ExpiresAt <= time.Now().Unix() || !validRefreshCredential(hdrSnapshot.AccessToken) ||
			!validRefreshCredential(hdrSnapshot.RefreshToken) || !before.CanAdoptLocked(hdrSnapshot) {
			return ErrRefreshSuperseded
		}
		reused = true
	}
	key := refreshKey(hdrSnapshot)
	if err := c.pendingRefresh(key, time.Now()); err != nil {
		return err
	}
	// 领取独占锁、复核磁盘和出站快照后再读取面板/上次启动留下的等待。
	shared, err := readSharedRefreshWait(a.FilePath, hdrSnapshot, time.Now())
	// 刚采纳的有效登录也可能已有面板写入的限流。先核对等待再让本次请求继续。
	if err != nil || reused {
		return err
	}
	err = c.refreshTokenCore(a, hdrSnapshot, &shared)
	if errors.Is(err, auth.ErrRefreshAccessExpired) {
		// 只有 RT 轮换时，旧 RT 不可重放。对已经落盘的新凭据退避，
		// 不能把等待留在旧凭据上，让下一次请求立即再次续期。
		hdrSnapshot = a.RefreshSnapshot()
		if next := refreshKey(hdrSnapshot); next != key {
			c.finishRefresh(key, time.Now(), nil)
			key = next
			shared.previous = 0 // 新 RT 的退避从第一档算起，与面板一致。
		}
	}
	now := time.Now()
	err = c.finishRefreshAfter(key, now, err, shared.previous, shared.retryAfter)
	// 结束记录只能替换本次请求留下的 pending，不覆盖并发的恢复或重登。
	// 清理异常不能把真实的 429 或账号限制变成普通的临时等待。
	if saveErr := shared.finish(hdrSnapshot, now, err); saveErr != nil {
		log.Printf("WARN: [upstream] could not finalize token refresh wait")
		if err == nil {
			return saveErr
		}
	}
	if err == nil && onSuccess != nil {
		onSuccess(a)
	}
	var ue *Error
	if a.FilePath != "" && errors.As(err, &ue) && (IsAuthFailure(ue.Kind) || ue.Kind == ErrAuthGateway) && ue.Kind != ErrAccountRestricted {
		// 只为下一个独立请求采纳并发登录。收到拒绝后本次不得继续派发，
		// 旧会话的失败也不能计入新凭据。
		if reused, syncErr := syncRefreshSession(a); syncErr != nil || reused {
			return ErrRefreshSuperseded
		}
	}
	return err
}

// syncRefreshSession 只在锁内读取在用账号。凭据已被其他进程轮换时，只允许
// 直接复用可确认仍有效的同一账号令牌，缺失、停用、损坏或归属改变时停止。
func syncRefreshSession(a *auth.Auth) (reused bool, err error) {
	disk, err := a.ReadRefreshSession()
	if err != nil {
		return false, ErrRefreshSuperseded
	}
	// 预检与写回使用同一基线，避免已经能确定无法落盘时仍然消耗一次性 RT。
	// 仅补齐等价的版本标识不算切换账号。其余差异必须能证明是较新的一代。
	if disk.MatchesRefreshLocked(a.RefreshSnapshot()) {
		return false, nil
	}
	if !disk.RealmAllowed() || disk.ExpiresAt <= time.Now().Unix() || !validRefreshCredential(disk.AccessToken) ||
		!validRefreshCredential(disk.RefreshToken) || !a.AdoptNewerTokens(disk) {
		return false, ErrRefreshSuperseded
	}
	return true, nil
}

// Reject whitespace, unbounded header values and escaped control bytes
// before sending or accepting either credential.
func validRefreshCredential(token string) bool {
	return auth.ValidRefreshCredential(token)
}

// refreshTokenCore 一次实际刷新：读 RT 快照 → 打上游 → 校验未变后写回。
func (c *Client) refreshTokenCore(a, hdrSnapshot *auth.Auth, shared *sharedRefreshWait) (err error) {
	if c.RefreshPaused != nil && c.RefreshPaused(a.UID) {
		return &Error{Kind: ErrSoftRate, Status: http.StatusTooManyRequests, Msg: "token refresh safety pause active"}
	}
	// 失败留痕（issue #515/#516）：批量掉登录时，只有「哪枚 RT 在什么时刻
	// 刷新失败」能把「并发重放」与「平台侧作废」分开。只记 RT 的 sha256 前
	// 12 位，不可逆、不会把凭证写进日志；成功轮换已有上层日志，不在这里刷屏。
	defer func() {
		if err != nil {
			fp := "-"
			if rt := hdrSnapshot.RefreshToken; rt != "" {
				sum := sha256.Sum256([]byte(rt))
				fp = fmt.Sprintf("%x", sum)[:12]
			}
			var ue *Error
			if errors.As(err, &ue) {
				log.Printf("WARN: [upstream] refresh failed uid=%s rt_fp12=%s http=%d kind=%s code=%s", logfmt.UID8(a.UID), fp, ue.Status, ue.Kind, ue.Code)
			} else {
				log.Printf("WARN: [upstream] refresh failed uid=%s rt_fp12=%s (%T)", logfmt.UID8(a.UID), fp, err)
			}
		}
	}()
	rtSnapshot, atBefore := hdrSnapshot.RefreshToken, hdrSnapshot.AccessToken
	if !validRefreshCredential(rtSnapshot) || (atBefore != "" && !validRefreshCredential(atBefore)) {
		return fmt.Errorf("missing or invalid refresh credential")
	}

	base, err := c.refreshBase(hdrSnapshot)
	if err != nil {
		return err
	}
	url := base + "/v2/plugin/auth/token/refresh"
	ctx, cancel := context.WithTimeout(context.Background(), refreshIOTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, nil)
	if err != nil {
		return err
	}
	c.RefreshHeaders(req, hdrSnapshot)
	if err := shared.begin(hdrSnapshot); err != nil {
		return err
	}

	// 仅持有账号文件锁，不持有 a.mu，网络请求有超时上限。
	tok, err := c.requestRefresh(hdrSnapshot, req, shared)
	if err != nil {
		a.Lock()
		changed := !a.MatchesRefreshLocked(hdrSnapshot)
		a.Unlock()
		if changed {
			return ErrRefreshSuperseded
		}
		var upstreamErr *Error
		if errors.As(err, &upstreamErr) && upstreamErr.Kind == ErrSoftRate && c.OnRefreshRateLimit != nil {
			// 只暂停这次真正发出请求的凭据。外部重登可能尚未被目录监听加载。
			if a.FilePath != "" {
				disk, readErr := a.ReadStoredSession()
				if readErr != nil || !disk.SameRefreshSession(hdrSnapshot) {
					return err
				}
			}
			c.OnRefreshRateLimit(hdrSnapshot, upstreamErr.RetryAfter)
		}
		return err
	}
	if tok.Domain != "" {
		candidate := hdrSnapshot.RefreshSnapshot()
		candidate.Domain = tok.Domain
		if hdrSnapshot.NativeRealm() != candidate.NativeRealm() {
			return errRefreshResponse
		}
	}
	rotated := tok.RefreshToken
	consumedRT := rotated != "" && rotated != rtSnapshot

	// 第 2 段（锁内）：校验快照一致后写回。
	a.Lock()
	defer a.Unlock()
	// 重登和部分轮换都可能只改一枚令牌。旧请求不得覆盖新会话。
	if !a.MatchesRefreshLocked(hdrSnapshot) {
		// 已换发的旧 RT 不能因并发编辑而再次提交。保护记录绑定发起时的
		// RT，不会阻止用新 RT 完成的独立登录。
		if consumedRT {
			return errRotationUnsaved
		}
		return ErrRefreshSuperseded
	}
	if err := a.CommitRefreshLocked(tok.AccessToken, rotated, tok.Domain, tok.ExpiresAt); err != nil {
		if errors.Is(err, auth.ErrRefreshAccessExpired) {
			return err
		}
		if consumedRT {
			return errRotationUnsaved
		}
		return fmt.Errorf("%w: could not persist refreshed credentials", ErrRefreshSuperseded)
	}
	return nil
}

// 聊天固定使用声明的接口。收到拒绝后不尝试其它路径。
const chatCompletionsPath = "/v2/chat/completions"

// IsUpstreamRestriction distinguishes an explicit policy decision from ambiguous 11140 errors.
func IsUpstreamRestriction(body string) bool {
	return readErrorSignals(body).restricted()
}

// IsChannelCheck 同时核对业务码和渠道校验措辞，避免混淆同码内容审核。
func IsChannelCheck(body string) bool {
	return readErrorSignals(body).channelCode != ""
}

// ChatStream 发 chat 请求并返回原始 SSE body 流（调用方负责 Close）。
// DeptestOnly: 全库仅 upstream 包测试引用；生产全走 ChatStreamContext
// （handler 传 r.Context()）。迁 export_test.go 不可行——测试需要真实
// HTTP 回放使用与生产相同的请求和响应流处理。
// 等价于 ChatStreamContext(context.Background(), ...)：不带调用方取消语义。
// 新调用方应优先用 ChatStreamContext 传入请求 ctx（客户端断连即中断在途调用、释放租约）。
//
// global chat 自 #119 实测后固定走 /v2（/console 挂腾讯云 WAF body 内容规则，
// 反引号 printf/whoami 等命令执行特征确定性 403；/v2 同 base 不挂该规则，实测等价端点）。
// 已知取舍：若上游未来关闭 /v2，global chat 将整体不可用——届时应重新启用 /console
// 路径（含 WAF 特征中和，见 issue #119 / pr162-review.md）。本注释即"坏了再说"的锚点。
// cn：/v2/chat/completions 现状不变。
func (c *Client) ChatStream(a *auth.Auth, body []byte, clientIP string, meta ChatMeta) (rc io.ReadCloser, status int, respBody []byte, err error) {
	return c.ChatStreamContext(context.Background(), a, body, clientIP, meta)
}

// ChatStreamContext 同 ChatStream，但从 ctx 派生请求 context：调用方（handler）传入
// r.Context() 后，客户端断连/请求取消会立即中断在途上游调用、释放连接与账号在途名额，
// 不再空转到 IdleTimeout。ctx 为 nil 时回落 Background。
//
// 错误路径除 (status, respBody) 外还返回**已分类的**
// *Error（Kind 信封 + Retry-After 头解析，WAF 403 修复 P0-1/P1-2）：客户端错误
// 分类在此一次完成，handler 不再对 body 二次 Classify（消除「上游分类一次、
// 网关再分类一次」的双路径漂移面），Retry-After 也随信封流动。respBody 仍原样
// 返回（错误透传语义 5755fe3：message 透传上游原文）。判定为 ErrNone 的响应
// （理论上不存在，防御）err 为 nil，handler 按 respBody 自行兜底。
func (c *Client) ChatStreamContext(ctx context.Context, a *auth.Auth, body []byte, clientIP string, meta ChatMeta) (rc io.ReadCloser, status int, respBody []byte, err error) {
	return c.chatStreamContext(ctx, a, body, clientIP, meta, false)
}

// ChatStreamOnce 在收到服务端响应后直接交给网关处理，不尝试其他路径。
func (c *Client) ChatStreamOnce(ctx context.Context, a *auth.Auth, body []byte, clientIP string, meta ChatMeta) (io.ReadCloser, int, []byte, error) {
	return c.chatStreamContext(ctx, a, body, clientIP, meta, true)
}

func (c *Client) chatStreamContext(ctx context.Context, a *auth.Auth, body []byte, clientIP string, meta ChatMeta, once bool) (rc io.ReadCloser, status int, respBody []byte, err error) {
	if err := c.checkAccountRealm(a); err != nil {
		return nil, http.StatusServiceUnavailable, nil, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	// ensureConsoleSystem 在 prepareBody 后统一套用全局脚本：首条消息非 system 时前置
	// 兜底 system（防 console 域上游 code 11-128；#119 后 global 出站固定 /v2，
	// 该兜底保留——上游对 /v2 是否需要 system 无实测反证，删了无回滚路径）。
	prepared := c.prepareBody(body, a.Realm(), a.UID, meta.ConversationID)
	if prepared == nil && len(body) > 0 {
		return nil, http.StatusBadRequest, nil, errInvalidToolChoice
	}
	if c.globalOn(a) {
		prepared = ensureConsoleSystem(prepared)
	}
	chatClient, cerr := c.clientForContext(ctx, a, trafficInference, true)
	if cerr != nil {
		// 线路配置错误：立刻失败、**不进轮转**（换多少个号都一样），也不喂熔断 ——
		// 这是配置问题，不是账号问题（见 clientFor 的注释）。
		logRouteConfigError(a, cerr)
		return nil, 0, nil, cerr
	}
	chatClient = credentialClient(chatClient)
	// 仅在确认对端不接受压缩时允许同一路径重试一次。
	outBody, contentEncoding := c.outboundBody(prepared)
	for {
		if err := c.checkAccountRealm(a); err != nil {
			return nil, http.StatusServiceUnavailable, nil, err
		}
		url := c.chatBase(a) + chatCompletionsPath
		req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(outBody))
		if err != nil {
			return nil, 0, nil, err
		}
		c.ChatHeaders(req, a, clientIP, meta)
		if contentEncoding != "" {
			req.Header.Set("Content-Encoding", contentEncoding)
			// 上游按 Content-Length 计费/限流时，压缩后的长度必须显式给出：
			// 用 bytes.Reader 建请求时 Go 会自己算，这里只是说明语义。
		}
		// 从调用方 ctx 派生：保留取消传播（父 ctx 取消 → 本 ctx 取消），
		// 同时 monitorBody.Close 仍能独立 cancel 本分支（空闲掐流）。
		reqCtx, cancel := context.WithCancel(ctx)
		req = req.WithContext(reqCtx)
		resp, err := chatClient.Do(req)
		if err != nil {
			cancel()
			log.Printf("ERR: [upstream] chat_stream acct=%s: transport error (%T)", logfmt.Label(a.UID, a.Nickname), err)
			// 传输层失败 → 清空共享连接池的空闲连接（连接层加固第 5 件）：
			// 失败连接可能仍留在空闲池里，下一个请求会继续捡到它（kongjianguan
			// 实测：仅靠 IdleConnTimeout 等过期不够，主动清池才断根）。
			roundTripCloseIdle(chatClient.Transport)
			return nil, 0, nil, err
		}
		if ue := redirectError(resp.StatusCode); ue != nil {
			resp.Body.Close()
			cancel()
			return nil, resp.StatusCode, nil, ue
		}
		// Some gateways send a JSON business error with a successful transport
		// status. Only buffer JSON. Never delay the first frame of an SSE response.
		if resp.StatusCode >= 400 || strings.HasPrefix(strings.ToLower(resp.Header.Get("Content-Type")), "application/json") {
			raw, rerr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			if rerr != nil {
				resp.Body.Close()
				cancel()
				if ue := incompleteRejection(resp); ue != nil {
					return nil, resp.StatusCode, nil, ue
				}
				return nil, 0, nil, fmt.Errorf("read body: %w", rerr)
			}
			ue := HTTPError(resp.StatusCode, resp.Header, string(raw))
			if ue == nil {
				body := struct {
					io.Reader
					io.Closer
				}{io.MultiReader(bytes.NewReader(raw), resp.Body), resp.Body}
				return monitorBody(body, c.IdleTimeout, cancel), resp.StatusCode, nil, nil
			}
			resp.Body.Close()
			cancel()
			if StopAuthDispatch(ue.Kind) {
				return nil, resp.StatusCode, []byte(ue.Msg), ue
			}
			if ue.gatewayPage || ue.Kind == ErrModelBusy {
				raw = []byte(ue.Msg)
			} else if SafeErrorBody(string(raw)) != string(raw) {
				raw = []byte(ue.RedactedBody())
			}
			if !once && !ue.StopsReplay() && contentEncoding != "" && gzipUnsupported(resp.StatusCode, string(raw)) {
				contentEncoding = ""
				outBody = prepared
				continue
			}
			return nil, resp.StatusCode, raw, ue
		}
		// 成功分支：cancel 所有权交给 monitorBody（其 Close 会 cancel）；
		// IdleTimeout<=0 时 monitorBody 原样返回底流、无人调 cancel——可接受：
		// 取消传播由 http.Transport 在 body Close / 父 ctx 取消时处理，连接正常清理。
		body := monitorBody(resp.Body, c.IdleTimeout, cancel)
		if wait, ok := ParseRetryAfter(resp.Header); ok {
			body = &chatRetryBody{body, wait}
		}
		return body, resp.StatusCode, nil, nil
	}
}

// gzipBodyThreshold chat 请求体超过这个大小才压缩（issue #297）。
//
// 64KB 的依据：小请求压了只多一次分配与 CPU，省下的带宽可以忽略；而长上下文
// 请求体在 1MB 以上（实测 4.2 字节/token，78 万 token ≈ 3.3MB），服务器出口
// 只有 ~1Mbps 时首字节要等 20-30 秒 —— 压到 1/4.5 就是实打实的提速。
const gzipBodyThreshold = 64 << 10

// outboundBody 按配置决定 chat 请求体是否压缩，返回最终 body 与 Content-Encoding。
// gzip 失败（理论上只有内存不足）时原样返回未压缩 body，不阻断请求。
func (c *Client) outboundBody(body []byte) ([]byte, string) {
	if c == nil || !c.GzipBody || len(body) < gzipBodyThreshold {
		return body, ""
	}
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, gzip.DefaultCompression)
	if err != nil {
		return body, ""
	}
	if _, err := zw.Write(body); err != nil {
		_ = zw.Close()
		return body, ""
	}
	if err := zw.Close(); err != nil {
		return body, ""
	}
	// 压缩后反而更大（已压缩过的二进制内容）→ 不压，省得上游多解一次。
	if buf.Len() >= len(body) {
		return body, ""
	}
	return buf.Bytes(), "gzip"
}

// gzipUnsupported 判「上游不接受压缩请求体」的响应（issue #297 的兜底）。
//
// 触发面只认两类：HTTP 415（Unsupported Media Type），以及 400 且文案像
// 「请求体解析失败」。别的 400 一律不重试 —— 那是请求本身的问题，重发只是
// 多打一次上游。
func gzipUnsupported(status int, raw string) bool {
	if status == http.StatusUnsupportedMediaType {
		return true
	}
	if status != http.StatusBadRequest {
		return false
	}
	lower := strings.ToLower(raw)
	for _, marker := range []string{
		"unmarshal chat params failed", "invalid character", "cannot unmarshal",
		"unexpected end of json", "invalid json", "failed to decode",
		"content-encoding", "content encoding", "gzip",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// ModelInfo 动态模型信息（含 maxInputTokens/maxOutputTokens + 上游模型对象全字段）。
// CN /console 与 global /v2 的模型对象同构（2026-09-15 global 真实账号 /v2 探测
// 实证，字段集与任务书 hy3 样本一致），故共用此结构；上游省略的字段保持零值，
// /v1/models 侧按「空值省略」透出（不编造）。
type ModelInfo struct {
	ID             string
	Name           string
	ContextWindow  int64    // = maxInputTokens
	MaxTokens      int64    // = maxOutputTokens
	Efforts        []string // reasoning.supportedEfforts（空=未知/固定档）
	DefaultEffort  string   // reasoning.defaultEffort（空=未声明，thinking.go 回退硬编码）
	SupportsImages bool     // 顶层 supportsImages（多模态能力，透出到 /v1/models）

	// 以下为模型目录全字段补齐（任务书 models-full-fields）：
	Description       string   // descriptionZh 中文描述
	Credits           string   // credits 积分倍率原文（如 "x0.05"），仅展示不参与选号
	Tags              []string // tags 模型标签（含 badge:限时免费 等）
	Vendor            string   // vendor 厂商标识
	IsDefault         bool     // isDefault 是否默认模型
	SupportsReasoning bool     // supportsReasoning 是否支持推理
	SupportsToolCall  bool     // supportsToolCall 是否支持工具调用
	OnlyReasoning     bool     // onlyReasoning 是否纯推理模型
	MaxAllowedSize    int64    // maxAllowedSize 最大允许上下文（与 maxInputTokens 口径并列，上游各自下发）
	ReasoningEffort   string   // reasoning.effort 推理模式（与 supportedEfforts 数组不同源）
	ReasoningSummary  string   // reasoning.summary 推理摘要模式（如 "auto"）
	// GenerationKind 媒体生成类型（image/video），由目录旁路留存设置。
	GenerationKind string
	// 与既有布尔值并存，区分「明确不支持」和窄表未声明。
	ImagesDeclared    bool
	ReasoningDeclared bool
	ToolCallDeclared  bool
}

// dynModelEntry 上游模型目录（CN /console 与 global /v2 同构）的单条模型解析形态，
// FetchModels 与 global_models.go 的探测共用。iconUrl/descriptionEn/生成参数等
// 按「不透出」原则不解析（任务书 §不透出字段）。
type dynModelEntry struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Description     string   `json:"descriptionZh"`
	Credits         string   `json:"credits"`
	Tags            []string `json:"tags"`
	Vendor          string   `json:"vendor"`
	IsDefault       bool     `json:"isDefault"`
	MaxInputTokens  int64    `json:"maxInputTokens"`
	MaxOutputTokens int64    `json:"maxOutputTokens"`
	MaxAllowedSize  int64    `json:"maxAllowedSize"`
	Disabled        bool     `json:"disabled"`
	SupportsImages  *bool    `json:"supportsImages"`
	SupportsReason  *bool    `json:"supportsReasoning"`
	SupportsTool    *bool    `json:"supportsToolCall"`
	OnlyReasoning   bool     `json:"onlyReasoning"`
	Reasoning       struct {
		Effort           string   `json:"effort"`
		Summary          string   `json:"summary"`
		DefaultEffort    string   `json:"defaultEffort"`
		SupportedEfforts []string `json:"supportedEfforts"`
	} `json:"reasoning"`
}

// modelInfo 按解析条目构造 ModelInfo（dynEntry→ModelInfo 映射的单一事实来源，
// CN FetchModels 与 global 探测共用，杜绝两域映射漂移）。
func (m dynModelEntry) modelInfo() ModelInfo {
	info := ModelInfo{
		ID:                m.ID,
		Name:              m.Name,
		ContextWindow:     m.MaxInputTokens,
		MaxTokens:         m.MaxOutputTokens,
		Efforts:           m.Reasoning.SupportedEfforts,
		DefaultEffort:     m.Reasoning.DefaultEffort,
		SupportsImages:    m.SupportsImages != nil && *m.SupportsImages,
		ImagesDeclared:    m.SupportsImages != nil,
		Description:       m.Description,
		Credits:           m.Credits,
		Tags:              m.Tags,
		Vendor:            m.Vendor,
		IsDefault:         m.IsDefault,
		SupportsReasoning: m.SupportsReason != nil && *m.SupportsReason,
		ReasoningDeclared: m.SupportsReason != nil,
		SupportsToolCall:  m.SupportsTool != nil && *m.SupportsTool,
		ToolCallDeclared:  m.SupportsTool != nil,
		OnlyReasoning:     m.OnlyReasoning,
		MaxAllowedSize:    m.MaxAllowedSize,
		ReasoningEffort:   m.Reasoning.Effort,
		ReasoningSummary:  m.Reasoning.Summary,
	}
	if info.ReasoningDeclared && !info.SupportsReasoning {
		info.Efforts, info.DefaultEffort = nil, ""
		info.ReasoningEffort, info.ReasoningSummary = "", ""
		info.OnlyReasoning = false
	}
	return info
}

// 模型目录端点路径常量（按 realm 切）：
// CN 现状 /console/enterprises/personal/models 逐字保留（零回归）；
// global 走 /v2/enterprises/personal/models（PR #20 实测 /console 500、/v2 200 含
// credits 倍率的完整模型表）。modelsPath 按 globalOn 分发。
// v3ConfigPath 是 CN/global 双域通用的 /v3/config 模型目录端点（v3 系客户端权威
// 目录；历史上三段式 CLI UA 实测可过其 UA 门禁，见
// .claude/reports/global-models-missing.md）：v3 为主、企业端点补缺（任务书
// v3-config-merge）。issue #497 起默认 UA 改为桌面单段式；若现场该门禁返回
// 400 code 12403，可配 upstream.ua_style=cli 回退三段式。
const (
	cnModelsPath     = "/console/enterprises/personal/models"
	globalModelsPath = "/v2/enterprises/personal/models"
	v3ConfigPath     = "/v3/config"
)

// modelsPath 按 realm 返回动态模型目录端点路径（不含 base）。
// CN → /console/enterprises/personal/models（现状，零回归）；
// global → /v2/enterprises/personal/models（国际版实测可用路径，见 global_models.go
// probe 家族）：governed by globalOn（config global.enabled + 账号 realm 双闸）。
func (c *Client) modelsPath(a *auth.Auth) string {
	if c.globalOn(a) {
		return globalModelsPath
	}
	return cnModelsPath
}

// nonChatModel 判定是否非对话模型（应从模型列表过滤掉）。
// 来源：harness buddy.ts:547-555。三类规则：
//   - id 前缀 nes-/completion-/codewise-：嵌入/补全/代码专用模型，选了报 code=11102。
//   - maxOutputTokens ≤ 256：tiny 输出非对话模型。
//   - tags 含 text-to-image / image-to-image / text-to-video / image-to-video：
//     媒体生成模型，不能作为对话模型列出。
func nonChatModel(id string, maxOutputTokens int64, tags []string) bool {
	id = strings.ToLower(strings.TrimSpace(id))
	for _, p := range [...]string{"nes-", "completion-", "codewise-"} {
		if strings.HasPrefix(id, p) {
			return true
		}
	}
	if maxOutputTokens > 0 && maxOutputTokens <= 256 {
		return true
	}
	return generationKind(tags) != ""
}

// generationKind 从 tags 判媒体生成类型（空串 = 非生成模型）。
func generationKind(tags []string) string {
	for _, t := range tags {
		switch strings.ToLower(strings.TrimSpace(t)) {
		case "text-to-image", "image-to-image":
			return "image"
		case "text-to-video", "image-to-video":
			return "video"
		}
	}
	return ""
}

// FetchModels 调上游动态模型接口（CN 侧；global 账号按 modelsPath 走 /v2，v3 补充
// 见 global_models.go FetchGlobalModels 家族，本方法职责不变）。
// 字段名与上游实际返回对齐：maxInputTokens（非 contextWindow）、maxOutputTokens（非 maxTokens）。
//
// v3-config-merge：动态目录 = /v3/config（主）+ 企业端点（/console 或 global /v2，
// 补缺）的并集，两路**并发**探测（任务书 v3-config-merge 需求 3/4）。两域口径各自
// 保留：CN 按 agents[cli].models 过滤（零回归）；合并去重 key = 模型 id，v3 条目优先
// （credits 等字段以 v3 为准），企业端点只补 v3 缺失的模型。/v3 失败（400/网络错/解析
// 失败）不拖累企业端点结果——降级为仅企业端点，warn 日志；反之亦然（两路独立容错）。
func (c *Client) FetchModels(a *auth.Auth) ([]ModelInfo, error) {
	if err := c.checkAccountRealm(a); err != nil {
		return nil, err
	}
	type probeResult struct {
		infos []ModelInfo
		err   error
	}
	enterpriseCh := make(chan probeResult, 1)
	v3Ch := make(chan probeResult, 1)
	go func() {
		infos, err := c.fetchEnterpriseModels(a)
		enterpriseCh <- probeResult{infos, err}
	}()
	go func() {
		infos, err := c.fetchV3Models(a)
		v3Ch <- probeResult{infos, err}
	}()
	enterprise := <-enterpriseCh
	v3 := <-v3Ch
	if enterprise.err != nil && v3.err != nil {
		return nil, catalogFailure(enterprise.err, v3.err)
	}
	if v3.err != nil {
		// /v3 失败降级：不拖累企业端点结果（任务书实现要点：降级仅企业端点 + warn）。
		log.Printf("WARN: [upstream] fetch models: v3/config probe failed (degraded to enterprise endpoint): %v", v3.err)
	}
	if enterprise.err != nil {
		log.Printf("WARN: [upstream] fetch models: enterprise endpoint failed (v3/config only): %v", enterprise.err)
	}
	out := mergeModelInfos(v3.infos, enterprise.infos)
	if len(out) == 0 {
		return nil, fmt.Errorf("models api returned empty list")
	}
	// 刷新 effort 能力缓存（供请求体降级；无 supportedEfforts 的模型不入 efforts 桶）。
	// 空桶时跳过写：避免「某探测无档位数据」清掉既有桶（例：cn 桶已有档位，再次探测返回全无等级 → 不应清空）。
	cache := make(map[string][]string, len(out))
	defCache := make(map[string]string, len(out))
	for _, mi := range out {
		if len(mi.Efforts) > 0 {
			cache[mi.ID] = mi.Efforts
		}
		if mi.DefaultEffort != "" {
			defCache[mi.ID] = mi.DefaultEffort
		}
	}
	if len(cache) == 0 && len(defCache) == 0 {
		return out, nil
	}
	// 按探测账号的 realm 写入对应桶：CN 探测只进 cn 桶，global 同模型名不被污染（C-2）。
	c.storeEfforts(a.NativeRealm(), cache, defCache)
	return out, nil
}

// mergeModelInfos 合并两路模型目录：primary 为主（同 id 以 primary 条目为准——
// credits 等字段以主端点为权威），secondary 只补 primary 缺失的 id。
// 去重 key = 模型 id；输出顺序 = primary 原序在前、secondary 补充项（secondary 原序）
// 在后——稳定输出，不依赖 map 迭代序（任务书实现要点：排序保持稳定）。
func mergeModelInfos(primary, secondary []ModelInfo) []ModelInfo {
	if len(secondary) == 0 {
		return primary
	}
	seen := make(map[string]bool, len(primary)+len(secondary))
	out := make([]ModelInfo, 0, len(primary)+len(secondary))
	for _, mi := range primary {
		if mi.ID == "" || seen[mi.ID] {
			continue
		}
		seen[mi.ID] = true
		out = append(out, mi)
	}
	for _, mi := range secondary {
		if mi.ID == "" || seen[mi.ID] {
			continue
		}
		seen[mi.ID] = true
		out = append(out, mi)
	}
	return out
}

// 目录探测也会带登录凭证，每个端点独立复核版本并使用该账号的绑定线路。
func (c *Client) doModelRequest(a *auth.Auth, req *http.Request) (*http.Response, error) {
	client, err := c.clientFor(a, false)
	if err != nil {
		if authError(err) {
			return nil, err
		}
		return nil, errors.New("model catalog route is unavailable")
	}
	return client.Do(req)
}

// fetchEnterpriseModels 单路探测企业模型端点（CN → /console/enterprises/personal/models；
// global → /v2/enterprises/personal/models，按 modelsPath 分发）。解析口径：对象形态
// agents[cli].models 过滤 + nonChatModel 剔除 + disabled 剔除（既有 FetchModels 逐字保留，
// v3-config-merge 重构抽出的单路函数）。
func (c *Client) fetchEnterpriseModels(a *auth.Auth) ([]ModelInfo, error) {
	url := c.chatBase(a) + c.modelsPath(a)
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	c.CommonHeaders(req, a) // 复用共享请求头（Origin/Referer/UA/Accept/Content-Type）
	req.Header.Set("Authorization", "Bearer "+a.AccessTokenValue())
	resp, err := c.doModelRequest(a, req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		// 读失败 → 传输层错误（handler 侧该路径不 NoteError，见发现 6 的正确行为）。
		return nil, fmt.Errorf("read body: %w", err)
	}
	if ue := HTTPError(resp.StatusCode, resp.Header, string(raw)); ue != nil {
		return nil, ue
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("models api status %d", resp.StatusCode)
	}
	var env struct {
		Data struct {
			Models []dynModelEntry `json:"models"`
			Agents []struct {
				Name   string   `json:"name"`
				Models []string `json:"models"`
			} `json:"agents"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("models parse: %w", err)
	}
	var cliIDs []string
	for _, ag := range env.Data.Agents {
		if ag.Name == "cli" {
			cliIDs = ag.Models
			break
		}
	}
	if len(cliIDs) == 0 {
		return nil, fmt.Errorf("no cli agent models found")
	}
	// 媒体模型在过滤前旁路留存，供 /v1/models 单列；对话列表仍由 nonChatModel 剔除。
	allInfos := make([]ModelInfo, 0, len(env.Data.Models))
	dynMap := make(map[string]dynModelEntry, len(env.Data.Models))
	for _, m := range env.Data.Models {
		if m.ID == "" || m.Disabled {
			continue
		}
		allInfos = append(allInfos, m.modelInfo())
		if nonChatModel(m.ID, m.MaxOutputTokens, m.Tags) {
			continue
		}
		dynMap[m.ID] = m
	}
	c.stashGenerationModels(a.Realm(), allInfos)
	out := make([]ModelInfo, 0, len(cliIDs))
	for _, id := range cliIDs {
		m, ok := dynMap[id]
		if !ok || m.Disabled {
			continue
		}
		out = append(out, m.modelInfo())
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("models api returned empty list")
	}
	return out, nil
}

func (c *Client) newV3Request(ctx context.Context, a *auth.Auth) (*http.Request, error) {
	url := c.chatBase(a) + v3ConfigPath
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	// /v3/config 的 UA 门禁只放行三段式 CLI UA（Bearer + 单段/网页 UA → 400
	// code 12403，见 global-models-missing.md）。默认 UA 改成桌面单段后，这里
	// 必须显式覆写回 CLI 形态；用户显式配了 user_agent 则尊重其选择。
	c.CommonHeaders(req, a)
	if c.UserAgent == "" {
		req.Header.Set("User-Agent", c.legacyCLIUA(a))
	}
	req.Header.Set("Authorization", "Bearer "+a.AccessTokenValue())
	return req, nil
}

// fetchV3Models 单路探测 /v3/config（CN/global 双域通用，按 chatBase 切 base）。
// 解析口径与 parseGlobalModelNames 对象形态一致（data.models[].id 优先、disabled 剔除、
// 全字段落 ModelInfo）；v3 独有的 contextWindow/agent modelTags 额外字段自然忽略。
// CN 侧不按 agents[cli] 过滤（与 global 探测口径一致：v3 面取全量 models）——
// 实测 CN v3 51 模型含大量非 cli 面模型，cli 过滤后与 console 口径才有可比性；
// 但 mergeModelInfos 以 enterprise（已 cli 过滤）为 secondary 补缺，v3 全量条目中
// 只有企业端点缺失的 id 会进并集，实际生效口径仍是「cli 面并集」。
func (c *Client) fetchV3Models(a *auth.Auth) ([]ModelInfo, error) {
	req, err := c.newV3Request(context.Background(), a)
	if err != nil {
		return nil, err
	}
	resp, err := c.doModelRequest(a, req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("read body: %w", err)
	}
	if ue := HTTPError(resp.StatusCode, resp.Header, string(raw)); ue != nil {
		return nil, ue
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("v3 config status %d", resp.StatusCode)
	}
	names, infos, _, _, err := parseGlobalModelNames(raw)
	if err != nil {
		return nil, fmt.Errorf("v3 config parse: %w", err)
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("v3 config empty list")
	}
	// 媒体模型先留存，再按对话口径过滤；窄表没有 tags 时不猜测。
	c.stashGenerationModels(a.Realm(), infos)
	// v3 面全量 models 不经 agents[cli] 过滤，nes-/completion-/codewise- 嵨补全/图片
	// 生成等非对话条目（企业端点的 nonChatModel 口径）同样要挡在目录外——
	// 这里按同一 nonChatModel 规则过滤（selected ID 会选模型报 code=11102）。
	out := make([]ModelInfo, 0, len(infos))
	for _, mi := range infos {
		if nonChatModel(mi.ID, mi.MaxTokens, mi.Tags) {
			continue
		}
		out = append(out, mi)
	}
	return out, nil
}

// UserResource 查询账号当前可花费积分余额（所有套餐 CycleCapacity 聚合，负值钳 0）。
func (c *Client) UserResource(a *auth.Auth) (remain int64, err error) {
	remain, _, err = c.UserResourceDetailed(a, 0)
	return remain, err
}

// CreditBuckets 按到期紧迫度拆分的积分余额（供 pool 优先消耗快过期积分）。
// 背景（issue:积分过期）：套餐/奖励积分按 CycleEndTime 分批过期，总量口径的
// remain 会让"明天就作废"的积分与"30 天后才过期"的积分被无差别选号，
// 导致快过期积分没优先用掉、白白作废。拆桶后选号可优先消耗 Expiring。
type CreditBuckets struct {
	// Expiring 在 (now, now+soon] 内到期的积分。
	Expiring int64
	// Stable 官方余额中不能确认为临期的其余积分。
	Stable int64
	// FirstExpiryAt 最早临期批次的 Unix 秒。该时刻后不可再沿用这一批的金额。
	FirstExpiryAt int64
	// FirstDayAmount 最早到期的 UTC+8 自然日内、且在本次窗口内的积分合计。
	FirstDayAmount int64
}

// Total 返回两桶合计可用积分（= UserResource 的 remain 口径）。
func (b CreditBuckets) Total() int64 { return b.Expiring + b.Stable }

// addExpiry 与输入金额使用相同单位，精确余额在所有批次合计后才换算成整积分。
func (b *CreditBuckets) addExpiry(now, end, expiry time.Time, amount int64) {
	at := expiry.Unix()
	if amount <= 0 || at <= now.Unix() || expiry.After(end) {
		return
	}
	b.Expiring += amount
	first := time.Unix(b.FirstExpiryAt, 0).In(softRateResetLoc)
	local := expiry.In(softRateResetLoc)
	if local.Year() == first.Year() && local.YearDay() == first.YearDay() {
		b.FirstDayAmount += amount
		b.FirstExpiryAt = min(b.FirstExpiryAt, at)
	} else if b.FirstExpiryAt == 0 || at < b.FirstExpiryAt {
		b.FirstDayAmount = amount
		b.FirstExpiryAt = at
	}
}

// packageEndLayout 上游 CycleEndTime / 请求体过滤串的时间格式（墙钟）。
const packageEndLayout = "2006-01-02 15:04:05"

// UserResourceDetailed 同 UserResource，但按到期时间把余额拆成 CreditBuckets。
// soon>0 时把仍有效且将在窗口内到期的套餐余额计入 Expiring；soon<=0 时全部归 Stable。
// 汇总有明确到期时间时直接分桶。缺失时只在能核对到对应套餐批次时计入快过期。
func (c *Client) UserResourceDetailed(a *auth.Auth, soon time.Duration) (remain int64, buckets CreditBuckets, err error) {
	resp, err := c.getUserResourceBody(a, soon)
	if err != nil {
		return 0, CreditBuckets{}, err
	}
	now := time.Now()
	end := now.Add(soon)
	if s := resp.summary; s != nil {
		remain = s.remain / reserveSummaryScale
		for _, row := range s.dated {
			buckets.addExpiry(now, end, row.expiry, row.remain)
		}
		buckets.Expiring /= reserveSummaryScale
		buckets.FirstDayAmount /= reserveSummaryScale
		buckets.Stable = remain - buckets.Expiring
		return remain, buckets, nil
	}
	for _, acct := range resp.Response.Data.Accounts {
		r, _, _ := packageRemainUsed(respAccount{
			CapacityRemain:      acct.CapacityRemain,
			CapacityUsed:        acct.CapacityUsed,
			CapacitySize:        acct.CapacitySize,
			CycleCapacityRemain: acct.CycleCapacityRemain,
			CycleCapacityUsed:   acct.CycleCapacityUsed,
			CycleCapacitySize:   acct.CycleCapacitySize,
		})
		if r < 0 {
			r = 0
		}
		remain += r
		if soon > 0 && !acct.expiry.IsZero() {
			buckets.addExpiry(now, end, acct.expiry, r)
		}
	}
	buckets.Stable = remain - buckets.Expiring
	return remain, buckets, nil
}

// 新版汇总使用 summary。兼容同一路径仍返回的旧 Accounts 信封。
type userResourceResp struct {
	summary  *resourceTotals
	Response struct {
		Data struct {
			TotalDosage int64 `json:"TotalDosage"`
			Accounts    []struct {
				PackageName         string `json:"PackageName"`
				CapacitySize        int64  `json:"CapacitySize"`
				CapacityRemain      int64  `json:"CapacityRemain"`
				CapacityUsed        int64  `json:"CapacityUsed"`
				CycleCapacitySize   int64  `json:"CycleCapacitySize"`
				CycleCapacityRemain int64  `json:"CycleCapacityRemain"`
				CycleCapacityUsed   int64  `json:"CycleCapacityUsed"`
				CapacityUnit        string `json:"CapacityUnit"`
				OriginUnit          string `json:"OriginUnit"`

				expiry time.Time // 由 personalResources 核验旧账单后填入
			} `json:"Accounts"`
		} `json:"Data"`
	} `json:"Response"`
}

// 个人与企业分别走各自的资源汇总与已用额度接口，不切换域名或旧路径重试。
func (c *Client) getUserResourceBody(a *auth.Auth, soon time.Duration) (*userResourceResp, error) {
	if a == nil || strings.TrimSpace(a.EnterpriseID) != a.EnterpriseID {
		return nil, errResourceUnknown
	}
	if a.EnterpriseID != "" {
		return c.enterpriseResources(a, soon)
	}
	return c.personalResources(a, soon)
}

// ResourceSummary 查询账号积分套餐的完整聚合口径（remain=剩余可花积分、used=已用、
// size=总量、packs=套餐数），供运维工具（cmd/credit）按 realm 展示真实余额。
// 与 UserResource 的差异：UserResource 只取 remain；本方法额外聚合 used/size/packs，
// 且 TotalDosage 作 size 下限（与 cmd/credit 历史口径一致，见其 packageRemainUsed）。
func (c *Client) ResourceSummary(a *auth.Auth) (remain, used, size int64, packs int, err error) {
	resp, err := c.getUserResourceBody(a, 0)
	if err != nil {
		return 0, 0, 0, 0, err
	}
	if s := resp.summary; s != nil {
		return s.remain / reserveSummaryScale, s.used / reserveSummaryScale, s.size / reserveSummaryScale, s.count, nil
	}
	packs = len(resp.Response.Data.Accounts)
	for _, acct := range resp.Response.Data.Accounts {
		r, u, s := packageRemainUsed(respAccount{
			CapacityRemain:      acct.CapacityRemain,
			CapacityUsed:        acct.CapacityUsed,
			CapacitySize:        acct.CapacitySize,
			CycleCapacityRemain: acct.CycleCapacityRemain,
			CycleCapacityUsed:   acct.CycleCapacityUsed,
			CycleCapacitySize:   acct.CycleCapacitySize,
		})
		remain += r
		used += u
		size += s
	}
	// TotalDosage 作 size 下限（历史口径：已消耗的不该比总剂量小）。
	if size > 0 {
		if derived := size - remain; derived > used {
			used = derived
		}
	}
	if dosage := resp.Response.Data.TotalDosage; dosage > size {
		size = dosage
		if derived := size - remain; derived > used {
			used = derived
		}
	}
	return remain, used, size, packs, nil
}

// isCreditPackage 判断套餐是否为对话积分（CapacityUnit/OriginUnit = credits）。
// 旧响应允许缺失或空单位。两处只要有一处声明 point 等其它单位就跳过（#534）。
func isCreditPackage(capacityUnit, originUnit string) bool {
	for _, raw := range []string{capacityUnit, originUnit} {
		unit := strings.TrimSpace(raw)
		if unit != "" && !strings.EqualFold(unit, "credits") && !strings.EqualFold(unit, "credit") {
			return false
		}
	}
	return true
}

// respAccount 供 packageRemainUsed 解析的套餐字段（与 cmd/credit resourcePackage 同构）。
type respAccount struct {
	CapacityRemain      int64
	CapacityUsed        int64
	CapacitySize        int64
	CycleCapacityRemain int64
	CycleCapacityUsed   int64
	CycleCapacitySize   int64
}

// packageRemainUsed 聚合单套餐的 remain/used/size（历史口径见 cmd/credit/billing.go，
// 迁移至此作为单一事实来源）。Cycle 期套餐优先：用 CycleCapacity 三字段，
// used 取 CycleUsed 与 size-remain 的较大者；否则回退 Capacity 三字段。
func packageRemainUsed(a respAccount) (remain, used, size int64) {
	if a.CycleCapacitySize > 0 {
		remain = a.CycleCapacityRemain
		size = a.CycleCapacitySize
		if remain < 0 {
			remain = 0
		}
		if remain > size {
			remain = size
		}
		used = size - remain
		if a.CycleCapacityUsed > used {
			used = a.CycleCapacityUsed
			if size >= used {
				remain = size - used
			}
		}
		return remain, used, size
	}
	remain = a.CapacityRemain
	used = a.CapacityUsed
	size = a.CapacitySize
	if used == 0 && size > remain {
		used = size - remain
	}
	return remain, used, size
}

// DailyCheckin 执行每日签到。已签到（业务 code 非 0）也返回错误，调用方按 msg 区分。
// 国际版与国内版都支持；国际版走 /v2 路径与官方桌面端签到头（CheckinHeaders）。
func (c *Client) DailyCheckin(a *auth.Auth) error {
	return c.DailyCheckinIfCurrent(a, nil)
}

// IsAlreadyCheckin 报告 err 是否表示"今天已签到"（上游幂等拒绝重复签到）。
// 只认带分类的 *Error（业务 code 或 HTTP 错误）：网络层/解析层错误不得当作幂等成功，
// 否则停机补签遇到抖动会误记为 already，账号当天实际未签到却被判定正常。
func IsAlreadyCheckin(err error) bool {
	if errors.Is(err, errCheckedIn) {
		return true
	}
	if errors.Is(err, ErrCheckinStatus) {
		return false
	}
	var ue *Error
	if !errors.As(err, &ue) {
		return false
	}
	return alreadyCheckinRule.hit(ue.Msg, strings.ToLower(ue.Msg))
}

func truncate(s string, n int) string {
	return logfmt.Truncate(s, n)
}
