// Package auth 解析 WorkBuddy auth 文件（嵌套形/扁平形双形态），
// 提供 refresh 后的原子写回。
package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"workbuddy2api/internal/logfmt"
)

// Auth 是归一化后的账号凭证（来源可以是插件 OAuth 嵌套形或手写扁平形）。
type Auth struct {
	// mu 串行化 RefreshToken 写与 SaveAtomic 读，防止并发写回半更新 token。
	mu sync.Mutex

	AccessToken  string
	RefreshToken string
	ExpiresAt    int64 // Unix 秒
	Domain       string
	// RefreshSucceededAt 为实际刷新成功的 Unix 秒。文件修改时间也会随面板设置变化。
	RefreshSucceededAt int64
	// realm 账号域（"cn" / "global"），落盘于 auth.realm（嵌套形）或顶层 realm（扁平形）。
	// 空 = 缺省：Realm() 按 domain 后缀回落，最终恒非空。
	//
	// 命名注记：Go 不允许字段与方法同名，持久化字段用未导出 realm，计算访问器用
	// 导出的 Realm()（跨包调用全部走方法）。Parse/SaveAtomic/login 在包内读写字段。
	realm        string
	UID          string
	EnterpriseID string
	Nickname     string
	FilePath     string // 来源文件；refresh 后原子写回此处

	// ProxyName 账号级出口线路**名**（不是地址），来源 auth 文件顶层 `proxy` 字段，
	// 由面板的「出口线路」功能写入；线路名 → 代理地址的映射在上游 config.json 的
	// `proxies` 里。空 = 跟随进程级代理（WB_HTTP_PROXY / 环境变量）。
	//
	// 为什么存在这个字段：面板早就能给账号绑线路，但上游此前完全不读它 —— 于是
	// 「每个号一条出口」只是界面上看起来生效，真正的对话流量还是全池共用宿主出口
	// （多号同 IP 容易被平台关联）。现在上游按它选 transport（见 upstream.TransportFor）。
	ProxyName string
	// DeviceToken 设备风控 Token（X-Device-Token 头），来源 auth 文件的 device_token 键。
	// 缺省为空 = 不注入该头（容器内无桌面端 Turing SDK 的常见部署）。
	// 手写扁平形 auth 文件可直接写 "device_token": "..."；插件 OAuth 嵌套形
	// 顶层 device_token 也会被解析（与桌面端共用状态文件的部署方式）。
	DeviceToken string

	// Weight 账号级手写权重（issue #187），来源 auth 文件顶层 `weight` 字段，
	// 由面板的「权重」写入。0 = 未设置（等价 1.0）。
	//
	// 语义是**乘数**而非优先级：选号本来就按「余额 + 快过期占比 + 闲置时长」
	// 三因子加权随机（见 pool.weightOf），这里把结果再乘上该值 —— 权重 3 表示
	// 同等条件下被抽中的机会约为默认的 3 倍。之所以不做成「权重高的恒定优先」：
	// 那会让低权重的号一直闲置，积分用不完就过期（正是 #187 另一半诉求要避免的）。
	// 硬门槛（冷却 / 熔断 / 禁用 / 在途占满）与成本分层不受本字段影响。
	Weight float64

	// Priority 账号路由优先级（账号路由编排写入，顶层 `priority` 整数，默认 0，
	// 范围 -1000..1000）。选号只在**当前最高可用 priority 层**内按既有加权逻辑
	// 挑选；该层不可用（冷却/禁用/在途/成本层排除）时才降级下一层。权重仍是
	// 层内乘数。
	Priority int

	// SkipTasks 账号级「只转发、不跑定时任务」开关（issue #437），来源 auth 文件
	// 顶层 `skip_tasks`。true 时账号仍在池里、照常参与选号转发，但 scheduler 的
	// 签到 / 保活 / 旅行 / 活跃 / 开学季 / 夜猫子等任务逐号跳过它。
	//
	// 为什么需要：企业账号没有个人成长体系，签到端点恒返回 400 code=10001；
	// 面板的「临时停用」会把账号摘出池子、连转发也停掉，不满足「只是别跑任务」。
	// 本字段只在 Parse 时写入、之后不变（热加载整体替换 *Auth），读侧无需加锁。
	SkipTasks bool

	// CreditReserve 顶层 credit_reserve，0/缺省关闭。热加载时随 *Auth 整体替换。
	CreditReserve int64

	// 受 mu 保护。防止旧对象写回时复活已停用账号，或覆盖别的进程轮换后的凭证。
	storedTokens [32]byte
	storedFile   [32]byte // 上次读写文件的摘要，只存内存；续期成功待写回时用于识别旧快照
	onDisk       bool
	// 上游已成功但本地提交失败，原凭据可能已消耗。重读同一枚令牌时禁止再次提交。
	refreshWriteFailed bool
}

// 手写权重的取值区间：低于 MinWeight 等于「几乎不用」（但仍留一丝机会，与
// pickWeighted 的权重保底 ≥1 同口径），高于 MaxWeight 没有实际意义。
const (
	MinWeight = 0.1
	MaxWeight = 100.0
)

// PickWeight 返回用于选号的权重乘数：未设置（0）或非法值给 1，合法值钳制在
// [MinWeight, MaxWeight]。选号侧只读本方法、不直读字段 —— 钳制口径只有一处，
// 否则「文件里写了 1e9」这种输入会把选号直接压成一号独大。
func (a *Auth) PickWeight() float64 {
	w := a.Weight
	if math.IsNaN(w) || math.IsInf(w, 0) || w <= 0 {
		return 1
	}
	if w < MinWeight {
		return MinWeight
	}
	if w > MaxWeight {
		return MaxWeight
	}
	return w
}

// 账号路由优先级区间（与面板及账号路由编排 API 同口径）。
const (
	MinPriority = -1000
	MaxPriority = 1000
)

// PickPriority 返回用于选号分层的优先级：缺省 0，越界钳制在 [-1000, 1000]。
func (a *Auth) PickPriority() int {
	if a == nil {
		return 0
	}
	p := a.Priority
	if p < MinPriority {
		return MinPriority
	}
	if p > MaxPriority {
		return MaxPriority
	}
	return p
}

// authPriority 容错解析顶层 priority：合法整数保留，非法类型/值按 0（默认）处理，
// 不因手工/旧工具写入的脏字段导致整份账号文件被跳过。
type authPriority int

func (p *authPriority) UnmarshalJSON(raw []byte) error {
	var n int
	if err := json.Unmarshal(raw, &n); err == nil {
		*p = authPriority(n)
		return nil
	}
	// Management/API writers may encode an integer as a JSON string. Accept
	// only a signed decimal integer, keeping floats, booleans and junk at 0.
	var text string
	if err := json.Unmarshal(raw, &text); err != nil {
		*p = 0
		return nil
	}
	text = strings.TrimSpace(text)
	*p = 0
	// MaxInt64 has 19 decimal digits, plus one optional sign. Atoi also
	// checks the platform int range. Never let a malformed value wrap.
	if len(text) <= 20 {
		if value, err := strconv.Atoi(text); err == nil {
			*p = authPriority(value)
		}
	}
	return nil
}

// sanitizeWeight 解析期清洗：非有限值与负数一律当「未设置」（0）。合法但越界的
// 值**保留原样**，由 PickWeight 在选号时钳制 —— 面板靠原值回显「用户填了什么」，
// 这里改写会让界面显示与文件内容不一致。手改坏的值打一行 WARN，否则「权重没生效」
// 会变成没有线索的悬案。
func sanitizeWeight(w float64) float64 {
	if math.IsNaN(w) || math.IsInf(w, 0) || w < 0 {
		log.Printf("WARN: [auth] 忽略非法的 weight=%v（按未设置处理，应为 %v..%v）",
			w, MinWeight, MaxWeight)
		return 0
	}
	return w
}

// Lock 供同进程内其他包（upstream.RefreshToken）在改写 Auth 字段期间加锁。
func (a *Auth) Lock() { a.mu.Lock() }

// Unlock 释放 a.Lock 获取的锁。
func (a *Auth) Unlock() { a.mu.Unlock() }

// AccessTokenValue 加锁读取 AccessToken（出站请求头一律经此取值，勿直读字段）。
//
// 为什么必须加锁：RefreshToken 在 a.mu 内改写 AccessToken/RefreshToken/Domain/ExpiresAt
// （client.go「第 2 段（锁内）：校验快照一致后写回」），而所有出站请求头构造
// （ChatHeaders / BillingHeaders / fetchEnterpriseModels / fetchV3Models /
// global_models）与调度器的 token 检查都在锁外直读这些字段。生产上两侧真会并发：
// Scheduler.RunKeepaliveNow 定时对**每个**非禁用账号刷新（与是否有在途请求无关），
// 而 handler 正基于**同一个** *auth.Auth 指针构造请求头（Pool.AuthByUID/List 返回的
// 就是池内同一个对象）。无同步直读构成数据竞争，go test -race 实证：
//
//	WARNING: DATA RACE
//	Write at ... by goroutine:
//	  (*Client).RefreshToken()  internal/upstream/client.go:929
//	Previous read at ... by goroutine:
//	  (*Client).ChatHeaders()   internal/upstream/headers.go:224
//
// （回归测试 upstream.TestChatHeadersRacesRefreshToken）。
func (a *Auth) AccessTokenValue() string {
	if a == nil {
		return ""
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.AccessToken
}

// DomainValue 加锁读取 Domain（同 AccessTokenValue：RefreshToken 在锁内改写它）。
func (a *Auth) DomainValue() string {
	if a == nil {
		return ""
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.Domain
}

// RefreshTokenValue 加锁读取 RefreshToken（同 AccessTokenValue：RefreshToken 在锁内
// 改写它）。调度器的「有无凭证」前置守卫（checkin/keepalive/travel 的
// `a.RefreshToken == ""`）必须经此取值，勿直读字段。
//
// 与 #125 修的 AccessToken/Domain 属同一类：守卫是纯读、刷新是纯写，二者无同步即
// 构成数据竞争（RefreshToken 写回在 client.go「第 2 段（锁内）」的 `if tok.RefreshToken
// != ""` 分支）。go test -race 实证（回归测试 scheduler.TestKeepaliveGuardRacesRefreshToken）：
//
//	WARNING: DATA RACE
//	Read at ... by goroutine:
//	  (*Scheduler).RunKeepaliveNow()  internal/scheduler/scheduler.go:654
//	Previous write at ... by goroutine:
//	  (*Client).RefreshToken()        internal/upstream/client.go:931
func (a *Auth) RefreshTokenValue() string {
	if a == nil {
		return ""
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.RefreshToken
}

// ExpiresAtValue 加锁读取 ExpiresAt（Unix 秒；<=0 表示到期未知）。
//
// 刷新会在 a.mu 内更新到期时间。需要计算提前刷新窗口时，使用 RefreshTiming
// 同时读取本次到期时间和成功时间，避免把两轮刷新的时间拼在一起。
func (a *Auth) ExpiresAtValue() int64 {
	if a == nil {
		return 0
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.ExpiresAt
}

// RefreshSucceededAtValue 返回上一次实际刷新成功的 Unix 秒，未记录时为零。
func (a *Auth) RefreshSucceededAtValue() int64 {
	if a == nil {
		return 0
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.RefreshSucceededAt
}

// globalEnabled 全局开关：global realm 是否路由（D5 双保险）。
// 默认开启（与 config global.enabled 缺省 true 一致）：Realm() 正常按显式 realm/
// domain 判定 global/cn。显式 SetGlobalEnabled(false)（config "enabled": false）关闭
// → 逃生门：纯 CN 部署，即便 auth 文件写了 realm=global 或 domain 为 .workbuddy.ai
// 也恒判 cn——「关了才锁死」的单一闸口集中收敛在 Realm()/IsGlobal() 里。
var globalEnabled atomic.Bool

func init() { globalEnabled.Store(true) }

// SetGlobalEnabled 注入 global realm 路由开关（false = 锁死纯 CN，逃生门）。
func SetGlobalEnabled(enabled bool) { globalEnabled.Store(enabled) }

// Realm 返回账号的归一化域：显式 Realm=="global" 或 domain 后缀 .workbuddy.ai → "global"，
// 否则 "cn"。显式 global 优先于 domain 回落（D1）。
// 全局开关 SetGlobalEnabled(false) 时恒 "cn"（逃生门：纯 CN 锁定，不影响默认行为）。
// 空 realm + 空 domain → "cn"（老 CN 凭证零回归）。
func (a *Auth) Realm() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.realmLocked()
}

// realmLocked Realm 的无锁内部实现：仅限**已持 a.mu** 的调用方使用（sync.Mutex 不可重入，
// 锁内再调 Realm() 会自锁）。realm 由 BackfillRealm 改写、Domain 由 RefreshToken 在锁内
// 改写，故读取必须与写方同锁（理由见 AccessTokenValue 注释）。
func (a *Auth) realmLocked() string {
	if !globalEnabled.Load() {
		return "cn"
	}
	return a.nativeRealmLocked()
}

// NativeRealm 返回凭据自身对应的版本，进程级路由开关不会改变回执归属。
func (a *Auth) NativeRealm() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.nativeRealmLocked()
}

// RealmAllowed 只允许凭据按原生版本出站。关闭国际版时，Realm 兼容返回 cn，
// 不能据此将国际版凭据当作国内版账号使用。声明与原生路由冲突时同样拒绝。
func (a *Auth) RealmAllowed() bool {
	if a == nil {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	realm := a.nativeRealmLocked()
	return (a.realm == "" || a.realm == realm) && (realm != "global" || globalEnabled.Load()) &&
		!strings.ContainsAny(a.Domain, ":/@\\?#")
}

func (a *Auth) nativeRealmLocked() string {
	if strings.TrimSpace(a.realm) == "global" || isGlobalDomain(a.Domain) {
		return "global"
	}
	return "cn"
}

// ResolveRealm 归一化 realm（cn/global）：显式非空优先，否则按原始 domain 推断
// （isGlobalDomain）。不受逃生门影响（逃生门是路由锁，不应影响标识判定）；
// domain 也为空 → "cn"（老 CN 凭证零回归）。
func ResolveRealm(explicit, domain string) string {
	if r := strings.TrimSpace(explicit); r != "" {
		return r
	}
	if isGlobalDomain(domain) {
		return "global"
	}
	return "cn"
}

// BackfillRealm 为缺省 realm 标识的账号持久化补标识：a.realm 为空时按「原始 domain 推断」
// 写回（cn/global），返回 (是否有变更, 归一化后的 realm)。已有标识不动（幂等）。
//
// 注意用 isGlobalDomain(a.Domain) 直接推断，而非 Realm()——Realm() 在逃生门
// （SetGlobalEnabled(false)）下恒降级 cn，把 global 账号写死成 cn 会永久污染凭证
// （逃生门是纯 CN 部署的临时锁，不应改写落盘数据）。domain 也为空时写 "cn"（老 CN 凭证）。
func (a *Auth) BackfillRealm() (bool, string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.backfillRealmLocked()
}

func (a *Auth) backfillRealmLocked() (bool, string) {
	if strings.TrimSpace(a.realm) != "" {
		return false, a.realm
	}
	r := ResolveRealm("", a.Domain)
	a.realm = r
	return true, r
}

// RealmStored 直读持久化的 realm 标识（可能为空 = 未 backfill 的旧文件，Realm() 会 fallback）。
func (a *Auth) RealmStored() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.realm
}

// IsGlobal 报告账号是否属于 global realm（= Realm() == "global"）。
func (a *Auth) IsGlobal() bool { return a.Realm() == "global" }

// isGlobalDomain 判定 domain 是否指向 www.workbuddy.ai 家族。
// 同时接受裸域 workbuddy.ai 与任意子域（HasSuffix("www.workbuddy.ai") 或裸域本身）。
func isGlobalDomain(d string) bool {
	d = strings.ToLower(strings.TrimSpace(d))
	return d == "workbuddy.ai" || strings.HasSuffix(d, ".workbuddy.ai")
}

// NeedsRefresh 仅用于自动刷新。within=0 不会提前刷新已知到期的令牌。
func (a *Auth) NeedsRefresh(within time.Duration) bool {
	return a.RefreshTiming().Due(time.Now(), within)
}

// Parse 兼容两种磁盘形态：
//
//	嵌套形 {"auth":{...},"account":{...}}  （插件 OAuth 输出）
//	扁平形 {"accessToken":...,"uid":...}   （手写/旧版）
func Parse(raw []byte) (*Auth, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("empty auth storage")
	}
	probe, err := checkedAccountFields(raw)
	if err != nil {
		return nil, err
	}
	var a Auth
	if _, nested := probe["auth"]; nested {
		var n struct {
			Realm  string `json:"realm"`
			Domain string `json:"domain"`
			Auth   struct {
				AccessToken  string `json:"accessToken"`
				RefreshToken string `json:"refreshToken"`
				ExpiresAt    expiry `json:"expiresAt"`
				Domain       string `json:"domain"`
				Realm        string `json:"realm"`
			} `json:"auth"`
			Account struct {
				UID          string `json:"uid"`
				EnterpriseID string `json:"enterpriseId"`
				Nickname     string `json:"nickname"`
			} `json:"account"`
			// DeviceToken 顶层 device_token（嵌套形与扁平形共用）。
			// 放在 auth 段之外，手写时无需嵌进 auth 对象，降低配置门槛。
			DeviceToken string `json:"device_token"`
			// Proxy 顶层 proxy（线路名，面板写入；见 Auth.ProxyName）。
			Proxy string `json:"proxy"`
			// Weight 顶层 weight（手写权重，面板写入；见 Auth.Weight）。
			Weight float64 `json:"weight"`
			// Priority 顶层 priority（账号路由优先级，面板写入；见 Auth.Priority）。
			Priority authPriority `json:"priority"`
			// SkipTasks 顶层 skip_tasks（不参与定时任务，面板写入；见 Auth.SkipTasks）。
			SkipTasks bool `json:"skip_tasks"`

			Reserve creditReserve `json:"credit_reserve"`
		}
		if err := json.Unmarshal(raw, &n); err != nil {
			return nil, fmt.Errorf("storage_parse_error: %w", err)
		}
		// Legacy exports may carry a top-level realm alongside nested tokens.
		// Neither reader may silently select one side of a conflicting identity.
		outer, inner := strings.TrimSpace(n.Realm), strings.TrimSpace(n.Auth.Realm)
		if inner == "" {
			n.Auth.Realm = outer
		} else if outer != "" && !strings.EqualFold(inner, outer) {
			return nil, fmt.Errorf("storage_parse_error: conflicting account regions")
		}
		if strings.TrimSpace(n.Auth.Domain) == "" {
			n.Auth.Domain = n.Domain
		} else if strings.TrimSpace(n.Domain) != "" && (isGlobalDomain(n.Domain) != isGlobalDomain(n.Auth.Domain) ||
			strings.ContainsAny(n.Domain, ":/@\\?#")) {
			return nil, fmt.Errorf("storage_parse_error: conflicting account domains")
		}
		a = Auth{
			AccessToken:  n.Auth.AccessToken,
			RefreshToken: n.Auth.RefreshToken,
			ExpiresAt:    int64(n.Auth.ExpiresAt),
			Domain:       n.Auth.Domain,
			realm:        n.Auth.Realm,
			UID:          n.Account.UID,
			EnterpriseID: n.Account.EnterpriseID,
			Nickname:     n.Account.Nickname,
			DeviceToken:  n.DeviceToken,
			ProxyName:    strings.TrimSpace(n.Proxy),
			Weight:       sanitizeWeight(n.Weight),
			Priority:     int(n.Priority),
			SkipTasks:    n.SkipTasks,

			CreditReserve: n.Reserve.value,
		}
	} else {
		var f struct {
			AccessToken  string `json:"accessToken"`
			RefreshToken string `json:"refreshToken"`
			ExpiresAt    expiry `json:"expiresAt"`
			Domain       string `json:"domain"`
			Realm        string `json:"realm"`
			UID          string `json:"uid"`
			EnterpriseID string `json:"enterpriseId"`
			Nickname     string `json:"nickname"`
			DeviceToken  string `json:"device_token"`
			Proxy        string `json:"proxy"`

			// Weight 顶层 weight（与 proxy 同层级，面板写入；见 Auth.Weight）。
			// 单独成组（上方空行）是为了不改动既有字段的对齐 —— 补丁切片只描述
			// 自己的增量，gofmt 顺手重排别人的行会让前一个补丁的「已应用」判定失效。
			Weight float64 `json:"weight"`
			// Priority 顶层 priority（账号路由优先级）。
			Priority authPriority `json:"priority"`
			// SkipTasks 顶层 skip_tasks（不参与定时任务，面板写入；见 Auth.SkipTasks）。
			SkipTasks bool `json:"skip_tasks"`

			Reserve creditReserve `json:"credit_reserve"`
		}
		if err := json.Unmarshal(raw, &f); err != nil {
			return nil, fmt.Errorf("storage_parse_error: %w", err)
		}
		a = Auth{
			AccessToken:  f.AccessToken,
			RefreshToken: f.RefreshToken,
			ExpiresAt:    int64(f.ExpiresAt),
			Domain:       f.Domain,
			realm:        f.Realm,
			UID:          f.UID,
			EnterpriseID: f.EnterpriseID,
			Nickname:     f.Nickname,
			DeviceToken:  f.DeviceToken,
			ProxyName:    strings.TrimSpace(f.Proxy),
			Weight:       sanitizeWeight(f.Weight),
			Priority:     int(f.Priority),
			SkipTasks:    f.SkipTasks,

			CreditReserve: f.Reserve.value,
		}
	}
	a.realm = strings.ToLower(strings.TrimSpace(a.realm))
	if a.ExpiresAt >= 1_000_000_000_000 {
		a.ExpiresAt /= 1000
	}
	if a.ExpiresAt < 0 || a.ExpiresAt > 253402300799 {
		a.ExpiresAt = 0 // unknown, not a date centuries into the future
	}
	if strings.TrimSpace(a.AccessToken) == "" {
		return nil, fmt.Errorf("parse_error: missing accessToken")
	}
	a.RefreshSucceededAt, _ = accountTime(probe["refresh_succeeded_at"])
	a.storedTokens = a.tokenVersion()
	return &a, nil
}

// SaveAtomic 以嵌套形原子写回 FilePath（tmp + rename），保持嵌套形（插件可读）格式。
// 全程持 a.mu：防止与 RefreshToken 修改 token 字段并发，杜绝写回半更新。
// 防御：accessToken 为空时拒绝写回，避免误用空凭证覆盖有效文件。
func (a *Auth) SaveAtomic() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.saveAtomicLocked(false, nil)
}

// ErrRefreshAccessExpired 表示响应未能提供可用的访问令牌。若 RT 已轮换，
// 新 RT 已安全保存，但本次不能当作登录恢复，也不能继续发送过期 AT。
var ErrRefreshAccessExpired = errors.New("access token still expired after refresh")

// CommitRefreshLocked 将校验过的成功响应一次提交。调用方持有 a.mu 以及账号
// 文件锁，读侧和单飞等待者只能在持久化结束后看到完整的新凭据。
func (a *Auth) CommitRefreshLocked(access, refresh, domain string, expires int64) error {
	before := a.refreshSnapshotLocked()
	now := time.Now().Unix()
	// 不同 AT 缺少有效期时按未知处理，原样返回的 AT 则沿用自己的到期时间。
	if expires == 0 && access == before.AccessToken {
		expires = before.ExpiresAt
	}
	expired := expires > 0 && expires <= now
	if expired && access == before.AccessToken && (refresh == "" || refresh == before.RefreshToken) {
		return ErrRefreshAccessExpired
	}
	a.AccessToken = access
	if refresh != "" {
		a.RefreshToken = refresh
	}
	if domain != "" {
		a.Domain = domain
	}
	a.ExpiresAt = expires
	if !expired {
		a.RefreshSucceededAt = now
	}
	if a.FilePath != "" {
		a.backfillRealmLocked()
		if err := a.saveAtomicLocked(!expired, before); err != nil {
			a.AccessToken, a.RefreshToken = before.AccessToken, before.RefreshToken
			a.Domain, a.realm = before.Domain, before.realm
			a.ExpiresAt, a.RefreshSucceededAt = before.ExpiresAt, before.RefreshSucceededAt
			a.refreshWriteFailed = true
			return err
		}
	}
	a.refreshWriteFailed = false
	if expired {
		return ErrRefreshAccessExpired
	}
	return nil
}

func (a *Auth) saveAtomicLocked(refreshed bool, before *Auth) error {
	if strings.TrimSpace(a.AccessToken) == "" {
		return fmt.Errorf("save refused: empty accessToken (uid=%s)", a.UID)
	}
	if a.FilePath == "" {
		return fmt.Errorf("no FilePath set")
	}
	doc := map[string]any{
		"auth": map[string]any{
			"accessToken":  a.AccessToken,
			"refreshToken": a.RefreshToken,
			"expiresAt":    a.ExpiresAt,
			"domain":       a.Domain,
			"realm":        a.realm,
		},
		"account": map[string]any{
			"uid":          a.UID,
			"enterpriseId": a.EnterpriseID,
			"nickname":     a.Nickname,
		},
	}
	// DeviceToken 非空才写回顶层 device_token：避免在无该字段的旧文件里引入空键
	// （保持与插件 OAuth 输出形状一致，插件读取忽略未知键）。
	if a.DeviceToken != "" {
		doc["device_token"] = a.DeviceToken
	}
	if a.RefreshSucceededAt > 0 && (refreshed || !a.onDisk) {
		doc["refresh_succeeded_at"] = a.RefreshSucceededAt
	}
	// 新建账号时只写显式配置的策略。刷新已有文件时，saveMerged
	// 将优先保留磁盘上的最新值（包含已删除的键）。
	if a.ProxyName != "" {
		doc["proxy"] = a.ProxyName
	}
	if a.Weight != 0 {
		doc["weight"] = a.Weight
	}
	if a.Priority != 0 {
		doc["priority"] = a.Priority
	}
	if a.SkipTasks {
		doc["skip_tasks"] = true
	}
	if a.CreditReserve < 0 || a.CreditReserve > MaxCreditReserve {
		return errInvalidCreditReserve
	}
	if a.CreditReserve > 0 {
		doc["credit_reserve"] = a.CreditReserve
	}
	return a.saveMerged(doc, before, os.Rename)
}

// AuthFileGlob auth 文件的统一 glob 模式（宽侧：workbuddy*.json）。
// 网关 LoadDir 与 cmd 运维工具（signin/credit/trial）共用此单一来源——
// 此前 cmd 侧私用 workbuddy-*.json 窄模式，不带连字符的文件（如
// workbuddy_new.json）被网关加载却被运维工具跳过，排障口径对不上
// （审查发现 10）。
const AuthFileGlob = "workbuddy*.json"

// LoadAuthFiles 返回 dir 下按 AuthFileGlob 匹配的 auth 文件清单（已排序）。
// 供 cmd 运维工具复用：只列文件、不解析不迁移（LoadDir 才做 backfill 等副作用），
// 保持 signin/credit/trial 原有的「逐文件 Parse、损坏即跳过/报行错」流程不变。
func LoadAuthFiles(dir string) ([]string, error) {
	return authFiles(dir, false)
}

// LoadAuthFilesStrict 供 watcher 复用相同的文件清单；保留目录错误以及
// 所有匹配项，由 ReadAuthFile 统一拒绝非常规文件。停用文件只通知原名，不读取内容。
func LoadAuthFilesStrict(dir string, onDisabled ...func(string)) ([]string, error) {
	return authFiles(dir, true, onDisabled...)
}

func authFiles(dir string, strict bool, onDisabled ...func(string)) ([]string, error) {
	// 只对文件名做 glob，目录名中的 [ 等字符应按字面处理。
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) && !strict {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var files []string
	for _, e := range entries { // os.ReadDir 已按文件名排序。
		if match, _ := filepath.Match(AuthFileGlob, e.Name()); match && (strict || e.Type().IsRegular()) {
			files = append(files, filepath.Join(dir, e.Name()))
		} else if len(onDisabled) != 0 && e.Type().IsRegular() {
			if match, _ := filepath.Match(AuthFileGlob+".disabled", e.Name()); match {
				for _, visit := range onDisabled {
					if visit != nil {
						visit(strings.TrimSuffix(e.Name(), ".disabled"))
					}
				}
			}
		}
	}
	return files, nil
}

// LoadDir 扫描并解析 dir 下 workbuddy*.json，跳过坏文件。非法保底配置会单独告警。
// 顺带做 realm 标识存量迁移：对空 realm 的 auth 自动 backfill（原始 domain 推断）并 SaveAtomic
// 落盘，一次性把旧文件补上 realm 键。单个文件写失败不阻断启动（log WARN 继续），
// 避免历史 auth 目录个别文件不可写时整个服务起不来。
func LoadDir(dir string) ([]*Auth, error) {
	return LoadDirWithReader(dir, nil)
}

// LoadDirWithReader 供 watcher 在读取同一份字节时计算指纹。非空 read 应封装
// ReadAuthFile，并让临时 I/O 错误中止本轮同步，以免误删仍在使用的账号。
func LoadDirWithReader(dir string, read func(string) ([]byte, error), onDisabled ...func(string)) ([]*Auth, error) {
	strict := read != nil
	if !strict {
		read = ReadAuthFile
	}
	// 启用和停用两份同名文件并存时，不能靠遍历顺序决定是否发送。
	var disabled map[string]bool
	files, err := LoadAuthFilesStrict(dir, func(name string) {
		if disabled == nil {
			disabled = make(map[string]bool)
		}
		disabled[name] = true
		for _, visit := range onDisabled {
			if visit != nil {
				visit(name)
			}
		}
	})
	if os.IsNotExist(err) && !strict {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	// 保护积分的重复文件一律拒绝。其余重复文件保留给账号池核对历史绑定。
	seenUID := make(map[string]*Auth, len(files))
	conflicts := make(map[string]bool)
	var out []*Auth
	for _, f := range files {
		raw, err := read(f)
		if err != nil {
			if errors.Is(err, ErrUnsafeAuthFile) {
				log.Printf("WARN: [auth] 跳过 %q：%v", filepath.Base(f), ErrUnsafeAuthFile)
			} else if strict {
				return nil, err
			}
			continue
		}
		// 让监听方先记录活动路径指纹，再跳过冲突文件的解析和写回。
		if disabled[filepath.Base(f)] {
			continue
		}
		a, err := Parse(raw)
		if err != nil || strings.TrimSpace(a.UID) == "" {
			switch {
			case errors.Is(err, errInvalidCreditReserve):
				log.Printf("WARN: [auth] 跳过 %q：%v", filepath.Base(f), errInvalidCreditReserve)
			case errors.Is(err, errAmbiguousAccount):
				log.Printf("WARN: [auth] 账号身份或凭证字段重复、大小写不明确，已保留原文件并跳过加载")
			case errors.Is(err, errAccountConflict):
				log.Printf("WARN: [auth] 账号身份或凭证别名冲突，无法确认有效登录，已保留原文件并跳过加载")
			}
			continue
		}
		a.FilePath = f
		a.rememberFile(raw)
		if prev := seenUID[a.UID]; prev != nil {
			if a.CreditReserve > 0 || prev.CreditReserve > 0 || conflicts[a.UID] {
				conflicts[a.UID] = true
				log.Printf("WARN: uid %s duplicated across %q and %q，配置了保留积分，本次不加载，请移走重复账号文件", logfmt.UID8(a.UID), filepath.Base(prev.FilePath), filepath.Base(f))
			} else {
				log.Printf("WARN: uid %s duplicated across %q and %q，请核对账号目录并移走多余副本", logfmt.UID8(a.UID), filepath.Base(prev.FilePath), filepath.Base(f))
			}
		}
		seenUID[a.UID] = a
		if a.RealmStored() == "" {
			if changed, r := a.BackfillRealm(); changed {
				if err := a.saveRealmBackfill(); err != nil {
					log.Printf("WARN: auth %s realm backfill save: %v", logfmt.Label(a.UID, a.Nickname), err)
					if errors.Is(err, os.ErrNotExist) || errors.Is(err, errStorageChanged) {
						continue // 来源被移除、停用或已替换，不让旧快照重新进池。
					}
				} else if r == "global" {
					log.Printf("auth %s 存量迁移: 补 realm=global（domain=%s）", logfmt.Label(a.UID, a.Nickname), a.Domain)
				}
			}
		}
		out = append(out, a)
	}
	if len(conflicts) > 0 {
		unique := out[:0]
		for _, a := range out {
			if !conflicts[a.UID] {
				unique = append(unique, a)
			}
		}
		out = unique
	}
	return out, nil
}
