// Pool 账号池核心：结构定义、构造（New/Set* 注入）、在途租约（Acquire/Release）
// 与账号增删（Add/SyncToDir/upsertLocked）。选号/冷却/状态/持久化见同包其他文件。
package pool

import (
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"workbuddy2api/internal/auth"
)

type Pool struct {
	cacheGuard CacheGuardPolicy
	// 仅 NewWatched 设置，由创建时的监听器在首次同步账号目录后关闭。
	authReady <-chan struct{}
	// snapshotMu 仅串行化监听扫描和重登时的凭据复核，不阻塞普通选号。
	snapshotMu sync.Mutex
	// quarantined 保存损坏和改名停用文件的状态，不提供给请求或任务。
	quarantined map[string]*entry
	// 切到单账号模式或移除主号时，按版本等待原有请求结束。
	draining      map[string]map[*entry]struct{}
	mu            sync.RWMutex
	byUID         map[string]*entry
	singleAccount bool
	policySet     bool // 首次完整读取账号目录可能晚于启动配置
	activeLimit   int
	active        map[string][]string // 每个版本的固定成员，按入组选取顺序
	primary       map[string]string   // 按版本固定的 UID，与持久化状态一起恢复
	stateFp       string
	dirty         atomic.Bool // 内存有变更待落盘
	// store 池状态快照镜像（redisstore.Store）；nil = 无需镜像（未配置 Redis / Noop 之外也可能 nil）。
	// SaveState/LoadState 经它接线，与本地 state.json 并存作启动恢复备份。
	store StoreSnapshotter
	// 熔断器调优（SetBreaker 注入；默认值见 defaultBreaker*）。
	breakerThreshold   int
	breakerCooldown    time.Duration
	breakerCooldownMax time.Duration
	// softRateMax 软冷却指数退避的封顶（SetSoftRateMax 注入；默认 defaultSoftRateMax）。
	softRateMax time.Duration
	// creditExhausted 积分耗尽后的冷却时长（SetCreditExhausted 注入；0 = 旧行为
	// 「硬冷却到次日 04:00，等签到恢复」）。配了就只退出这一小段，到期回到候选池
	// —— 用户可能在期间充值、上游也可能刷新额度，挂一整天是浪费。
	creditExhausted time.Duration
	// creditFloor 保底积分（issue #364）：账号可用积分低于该值时不再被选中，
	// 除非没有别的候选（否则阈值设高会直接 503）。未同步余额的账号不受影响。
	creditFloor int64
	// 允许网关运行期间刚导入的账号在第一次目录轮询前完成查账。删除过账号时
	// 前移基线，避免同一凭据被重新导入后收到删除前的回执。
	balanceSince int64
	// 临期窗口为零时连历史分桶的权重也关闭。强优先仅在显式开启时生效。
	expiryWindow  time.Duration
	expiringFirst bool
	// costExploreInterval costTier 条件探索窗口（issue #136 方案 a′，SetCostExploreInterval
	// 注入；默认 defaultCostExploreInterval 30m）。tier 0 垄断 + tier 1 存在且距上次
	// 探索 ≥ 窗口时，本次 pick 生效层切 tier 1-only（探索=搭车改道，零新增上游请求）。
	// 0 = 关停（完全回到现状行为）。
	costExploreInterval time.Duration
	// exploreLast 各 (realm, 模型) 的上次探索时刻，键 = realm + "\x1f" + model。
	// 运行态（不持久化，同 lastUsed/usedSeq 口径）：重启归零 → 每个仍冻结的
	// (域, 模型) 多至 1 次即时重探；已毕业号经 ModelCosts 恢复 tier，学费不重付。
	// 只在探索事件时写入（tier 1 枯竭期间停走，陈旧无害）；不做对称清理。
	exploreLast map[string]time.Time
	// costExploreEvents 累计探索事件数（/status 透出；pick 写锁内 ++，无需 atomic）。
	costExploreEvents int64
	// 账号路由编排网关策略（面板 settings.account_routing 镜像，main 注入，支持热重载）。
	accountStrategy string
	accountFailover string
	// rrCursor 轮询策略按 realm+"\x1f"+model 记下一个起点；持 p.mu。
	rrCursor map[string]int
	// bindRRSeq 粘性首绑的轮询序号（WeightedPickAmong 只持读锁，用原子计数）。
	bindRRSeq atomic.Uint64
	// degradeThreshold / degradeCooldown / degradeCooldownMax 连败降权参数
	// （SetDegrade 注入；默认值见 defaultDegrade*，issue #114）。
	degradeThreshold   int
	degradeCooldown    time.Duration
	degradeCooldownMax time.Duration
	// 三因子加权调优（SetWeights 注入；默认值见 defaultIdle*）。
	idleWeightPerHour float64
	idleWeightMax     float64
	// maxInFlight 单账号最大在途请求数；0 = 不限（租约关闭）。
	maxInFlight int
	// maxInFlightGlobal global 域单账号在途上限分档（WAF 403 修复 P1-1：global 域
	// WAF 风控更紧，压低并发）；0 = 未设置，回落 maxInFlight（不分档，零回归）。
	maxInFlightGlobal int
	// randInt64N 仅供测试注入确定性随机源；nil 时用 math/rand/v2 全局源。
	// 生产代码不应设置此字段。
	randInt64N func(n int64) int64
	// persistFails 本地 state.json 连续落盘失败计数（仅 saveLocked 在持锁下读写，无需 atomic）。
	// 用于落盘失败的日志节流：首败/每 N 次提醒/恢复各打一条，避免磁盘满时刷屏。
	persistFails int
	// weightOfHook / weightOfMaxHook 仅供测试观测（DeptestOnly）：分别统计 weightOf
	// 被调次数与收到的 maxCredits 口径，验证「单次 pick 只算一次 + 全集口径」的重构
	// 契约（TestWeightOfCalledOncePerPick / TestWeightOfMaxCreditsPassedVerbatim）。
	// 生产恒 nil，零开销（nil 函数调用分支预测友好）。
	weightOfHook    func()
	weightOfMaxHook func(maxCredits int64)
	// pickSeq 选号单调序号源：仅 pick 在持 p.mu 写锁时自增并赋给 entry.usedSeq，
	// 无需 atomic。见 entry.usedSeq 注释（解决 Windows 时钟精度导致的 LRU 失效）。
	pickSeq uint64
	// stopCh 关闭信号：Close 关闭它使 startFlusher 的后台 goroutine 退出。
	// nil = 未启动 flusher（stateFp 为空时 New 不起 flusher）。
	stopCh chan struct{}
	// closeOnce 保证 Close 幂等（多次调用不重复 close channel）。
	closeOnce sync.Once
}

// New 构建池；stateFp 非空时尝试加载旧状态，并启动后台周期性落盘 goroutine。
func New(stateFp string) *Pool {
	p := &Pool{
		byUID:              map[string]*entry{},
		balanceSince:       time.Now().UnixNano(),
		expiryWindow:       168 * time.Hour,
		stateFp:            stateFp,
		breakerThreshold:   defaultBreakerThreshold,
		breakerCooldown:    defaultBreakerCooldown,
		breakerCooldownMax: defaultBreakerCooldownMax,
		idleWeightPerHour:  defaultIdleWeightPerHour,
		idleWeightMax:      defaultIdleWeightMax,
		degradeThreshold:   defaultDegradeThreshold,
		degradeCooldown:    defaultDegradeCooldown,
		degradeCooldownMax: defaultDegradeCooldownMax,
		// 探索缺省 30m：tier 0 垄断下的 tier 1 探索窗口（issue #136）。用户经
		// config 显式 "0" 关停（SetCostExploreInterval(0)）。
		costExploreInterval: defaultCostExploreInterval,
		exploreLast:         map[string]time.Time{},
		accountStrategy:     "weighted_round_robin",
		accountFailover:     "tier_fallback",
		rrCursor:            map[string]int{},
	}
	if stateFp != "" {
		p.load()
		p.startFlusher()
	}
	return p
}

// SetBreaker 注入熔断器参数（main 从 config 解析后调用）。非正值保留原值（用默认）。
func (p *Pool) SetBreaker(threshold int, cooldown, cooldownMax time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if threshold > 0 {
		p.breakerThreshold = threshold
	}
	if cooldown > 0 {
		p.breakerCooldown = cooldown
	}
	if cooldownMax > 0 {
		p.breakerCooldownMax = cooldownMax
	}
}

// SetSoftRateMax 注入软冷却指数退避的封顶时长（main 从 config 解析后调用）。
// 非正值保留原值（用默认 2h），风格同 SetBreaker。
func (p *Pool) SetSoftRateMax(d time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if d > 0 {
		p.softRateMax = d
	}
}

// SetCreditExhausted 注入「积分耗尽后的冷却时长」（cooldown.credit_exhausted）。
// 0 = 不启用（保持「冷却到次日 04:00」的旧行为）。
func (p *Pool) SetCreditExhausted(d time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.creditExhausted = d
}

// SetCreditFloor 设置保底积分（issue #364）：低于该值的账号只作为最后候选。
// 0 或负数 = 关闭。初始未知余额不受影响，已查明或已扣完的零余额按低额处理。
func (p *Pool) SetCreditFloor(floor int64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if floor < 0 {
		floor = 0
	}
	p.creditFloor = floor
}

// creditFloorOKLocked 该账号是否满足保底积分；调用方必须已持有 p.mu。
func (p *Pool) creditFloorOKLocked(e *entry) bool {
	if p.creditFloor <= 0 || e.credits < 0 || (e.credits == 0 && e.currentZero() == nil) {
		return true
	}
	return e.credits >= p.creditFloor
}

// SetCostExploreInterval 注入 costTier 条件探索窗口（main 从 config 解析后调用，
// issue #136）。0 = 关停（完全回到现状行为）；正值覆盖默认 30m。
// 注意：与 SetSoftRateMax「非正值保留默认」不同，0 在这里是**合法值**（关停开关，
// 与 config 的 "0" 关停语义对齐）——不设 0 语义就无法关停探索。
func (p *Pool) SetCostExploreInterval(d time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if d < 0 {
		return // 负值非法，保留现值
	}
	p.costExploreInterval = d
}

// CostExploreStatus 透出探索台账（/status 用）：累计探索事件数 + 各 (域, 模型)
// 的最近探索时刻（键内 \x1f 分隔符输出为 "|"，与 model_costs 行对照即可读出
// 「探索→毕业」全链路）。RLock 只读遍历；map 大小受「服务过的 (域, 模型)」集合
// 约束（与 modelCost 同界，天然有界）。
func (p *Pool) CostExploreStatus() (events int64, last map[string]time.Time) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	last = make(map[string]time.Time, len(p.exploreLast))
	for k, ts := range p.exploreLast {
		// 键 realm+"\x1f"+model → 输出 "|"（JSON 安全可读；\x1f 不可打印）。
		last[strings.ReplaceAll(k, "\x1f", "|")] = ts
	}
	return p.costExploreEvents, last
}

// SetDegrade 注入连败降权参数（main 从 config 解析后调用，issue #114）。
// 非正值保留原值（用默认，见 defaultDegrade*），风格同 SetBreaker/SetSoftRateMax。
func (p *Pool) SetDegrade(threshold int, cooldown, cooldownMax time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if threshold > 0 {
		p.degradeThreshold = threshold
	}
	if cooldown > 0 {
		p.degradeCooldown = cooldown
	}
	if cooldownMax > 0 {
		p.degradeCooldownMax = cooldownMax
	}
}

// SetAccountRouting 注入账号路由编排网关策略（策略 / 故障转移；亲和性由
// session.Router 负责）。未知值回落默认，避免一次配置手误改变选号行为。
func (p *Pool) SetAccountRouting(strategy, failover string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.setAccountRoutingLocked(strategy, failover)
}

// SetDispatchPolicy updates membership and priority under one lock so no
// request sees new membership under the previous failover policy.
func (p *Pool) SetDispatchPolicy(single bool, limit int, strategy, failover string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.setAccountPolicyLocked(single, limit)
	p.setAccountRoutingLocked(strategy, failover)
}

func (p *Pool) setAccountRoutingLocked(strategy, failover string) {
	switch strategy {
	case "round_robin", "weighted_round_robin", "priority_fill":
		p.accountStrategy = strategy
	default:
		p.accountStrategy = "weighted_round_robin"
	}
	switch failover {
	case "fail_closed", "tier_fallback":
		p.accountFailover = failover
	default:
		p.accountFailover = "tier_fallback"
	}
}

// AccountRouting returns the active strategy/failover (for tests and diagnostics).
func (p *Pool) AccountRouting() (strategy, failover string) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.accountStrategy, p.accountFailover
}

// configuredTopPriorityLocked 返回当前 realm 下所有已配置账号（含冷却/停用，
// 只要 realm 处于启用状态）中的最高 priority。调用方必须已持 p.mu。
// fail_closed 用它与当前可用层比较：最高配置层无可用账号时不降级。
func (p *Pool) configuredTopPriorityLocked(realm string) int {
	top, seen := 0, false
	for _, e := range p.byUID {
		if realm != "" && e.a.NativeRealm() != realm {
			continue
		}
		if !e.a.RealmAllowed() {
			continue
		}
		pr := e.a.PickPriority()
		if !seen || pr > top {
			top, seen = pr, true
		}
	}
	return top
}

// SetWeights 注入三因子加权的闲置补偿参数。非正值保留原值（用默认）。
func (p *Pool) SetWeights(idlePerHour, idleMax float64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if idlePerHour > 0 {
		p.idleWeightPerHour = idlePerHour
	}
	if idleMax > 0 {
		p.idleWeightMax = idleMax
	}
}

// SetMaxInFlight 注入单账号最大在途请求数；0 = 不限。负值保留原值。
func (p *Pool) SetMaxInFlight(n int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if n >= 0 {
		p.maxInFlight = n
	}
}

// SetMaxInFlightGlobal 注入 global 域单账号在途上限（WAF 403 修复 P1-1 分档）；
// 0 = 未设置，global 账号回落 maxInFlight（不分档）。负值保留原值。
func (p *Pool) SetMaxInFlightGlobal(n int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if n >= 0 {
		p.maxInFlightGlobal = n
	}
}

// inFlightLimit 报告账号的生效在途上限（global 分档优先，回落 maxInFlight）；
// 0 = 不限。调用方需已持 p.mu。启用保留积分的账号单独限制为 1。
func (p *Pool) inFlightLimit(e *entry) int {
	// Serialize protected generations within this process. A later request
	// must not be admitted against the same concurrent balance check.
	if e.a.CreditReserve > 0 {
		return 1
	}
	if p.maxInFlightGlobal > 0 && e.a.NativeRealm() == "global" {
		return p.maxInFlightGlobal
	}
	return p.maxInFlight
}

// SetStore 注入池状态快照镜像（redisstore.Store）。nil 表示不镜像（纯本地恢复）。
// 必须在 SyncToDir 之前调用，使"择新恢复"发生在账号对齐之前。
func (p *Pool) SetStore(s StoreSnapshotter) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.store = s
}

// Acquire 为 uid 占一个在途名额（会话粘性命中后调用）；池上限内返回 true。
// 名额用 entry.inFlight 原子自增，满额返回 false。上限按账号 realm 分档
// （global 档 maxInFlightGlobal，P1-1；未设置回落 maxInFlight）。
func (p *Pool) Acquire(uid string) bool {
	return p.acquire(uid, nil) != nil
}

// Lease couples the reservation to the selected account and its actual entry.
// Removing and re-adding a UID cannot charge the replacement for an old release.
func (p *Pool) Lease(a *auth.Auth) func() {
	if a == nil {
		return nil
	}
	e := p.acquire(a.UID, a)
	if e == nil {
		return nil
	}
	return sync.OnceFunc(func() { p.release(e) })
}

func (p *Pool) acquire(uid string, selected *auth.Auth) *entry {
	p.mu.RLock()
	defer p.mu.RUnlock()
	e := p.selectedLocked(uid, selected)
	if e == nil || !e.a.RealmAllowed() {
		return nil
	}
	if p.fixedAccountsLocked() && (!p.boundLocked(e) || !e.healthy(time.Now())) {
		return nil
	}
	limit := p.inFlightLimit(e)
	for {
		cur := e.inFlight.Load()
		if limit > 0 && cur >= int64(limit) {
			return nil
		}
		if e.inFlight.CompareAndSwap(cur, cur+1) {
			return e
		}
	}
}

// selectedLocked 在同一把锁内检查请求持有的对象是否仍属于此账号。
// nil 供旧的 UID 管理入口使用。请求回写须传最初选号时使用的对象。
// guard 仅接受 Auth.AccessUnchanged 的本地复核，不能在其中回调 Pool。
func (p *Pool) selectedLocked(uid string, selected *auth.Auth, guard ...func() bool) *entry {
	e := p.byUID[uid]
	if e == nil || (selected != nil && e.a != selected) {
		return nil
	}
	for _, current := range guard {
		if current != nil && !current() {
			return nil
		}
	}
	return e
}

// Release 释放一个在途名额。幂等减到 0 为止（防重复释放扣成负数）。
func (p *Pool) Release(uid string) {
	p.mu.RLock()
	e := p.byUID[uid]
find:
	for _, pending := range p.draining {
		for old := range pending {
			if old.a.UID == uid {
				e = old
				break find
			}
		}
	}
	p.mu.RUnlock()
	if e != nil {
		p.release(e)
	}
}

func (p *Pool) release(e *entry) {
	// 排空标记和最后一个租约一并移除。不能先把计数减到零再删除标记，
	// 否则同一条目刚接到的新租约也会被误判为旧主号的在途请求。
	p.mu.RLock()
	if len(p.draining) == 0 {
		e.release()
		p.mu.RUnlock()
		return
	}
	p.mu.RUnlock()
	p.mu.Lock()
	defer p.mu.Unlock()
	e.release()
	if e.inFlight.Load() == 0 {
		for realm, pending := range p.draining {
			delete(pending, e)
			if len(pending) == 0 {
				delete(p.draining, realm)
			}
		}
	}
}

func (e *entry) release() {
	for {
		cur := e.inFlight.Load()
		if cur <= 0 {
			return
		}
		if e.inFlight.CompareAndSwap(cur, cur-1) {
			return
		}
	}
}

// 已删除的账号不再参与任何查询，旧请求结束前也不能给本版本建立新主号。
func (p *Pool) drainLocked(e *entry) {
	if e.inFlight.Load() == 0 {
		return
	}
	for _, pending := range p.draining {
		if _, tracked := pending[e]; tracked {
			return // 修复隔离文件时仍按原请求的版本等待
		}
	}
	if p.draining == nil {
		p.draining = make(map[string]map[*entry]struct{})
	}
	realm := e.a.NativeRealm()
	if p.draining[realm] == nil {
		p.draining[realm] = make(map[*entry]struct{})
	}
	p.draining[realm][e] = struct{}{}
}

func (p *Pool) heldStateLocked(realm string) string {
	if !p.fixedAccountsLocked() {
		return ""
	}
	if len(p.draining[realm]) > 0 {
		return "busy"
	}
	if p.singleAccount && p.quarantined[p.primary[realm]] != nil {
		return "unavailable"
	}
	return ""
}

// SetRandomSource 仅供测试注入确定性随机源；生产代码不应调用。
// 注入源取 n∈[0,n) 后，pickWeighted 的抽签结果完全可预测。
func (p *Pool) SetRandomSource(fn func(n int64) int64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.randInt64N = fn
}

// Add 加入账号；已存在则保留原状态、更新凭证（upsert 单账号）。
func (p *Pool) Add(a *auth.Auth) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.upsertLocked(a)
}

// stateEntriesLocked 隔离账号只进入持久化和目录核对，其他读写只使用 byUID。
func (p *Pool) stateEntriesLocked() map[string]*entry {
	if len(p.quarantined) == 0 {
		return p.byUID
	}
	all := maps.Clone(p.byUID)
	maps.Copy(all, p.quarantined)
	return all
}

// SyncToDir 传入完整清单。监听侧另外提供损坏与临时停用的文件。
func (p *Pool) SyncToDir(auths []*auth.Auth) {
	p.syncToDir(auths, nil, nil)
}

func (p *Pool) syncToDir(auths []*auth.Auth, rejected, disabled map[string]bool) {
	directory := indexAuthDirectory(auths)
	p.mu.Lock()
	defer p.mu.Unlock()
	previous := p.stateEntriesLocked()
	conflicts := directory.reconcileLocked(previous)
	latest := directory.latest
	changed := false
	for uid, e := range previous {
		// 旧快照没有 file_id。对暂时找不到对应凭据的旧记录先保留状态，
		// 全部文件可读后再核对，避免升级时误删冷却或停用标记。
		unknown := e.fileID == "" && latest[uid] == nil
		broken := conflicts[uid] || rejected[e.fileID] || (unknown && len(rejected) > 0)
		paused := disabled[e.fileID] || (unknown && len(disabled) > 0)
		if broken || paused {
			delete(latest, uid)
			// 只有明确停用才交还主号名额。解析失败或两种文件并存时保持原绑定。
			if paused && !broken {
				if p.dropActiveLocked(uid) {
					changed = true
				}
				for realm, primary := range p.primary {
					if primary == uid {
						delete(p.primary, realm)
						changed = true
					}
				}
			}
			if p.quarantined[uid] != nil {
				continue
			}
			p.quarantineLocked(e)
			changed = true
		} else if latest[uid] == nil {
			p.drainLocked(e)
			p.dropActiveLocked(uid)
			delete(p.byUID, uid)
			delete(p.quarantined, uid)
			p.balanceSince = time.Now().UnixNano()
			for realm, primary := range p.primary {
				if primary == uid {
					delete(p.primary, realm)
				}
			}
			changed = true
		}
	}
	for _, a := range latest {
		p.upsertLocked(a)
	}
	if changed {
		p.saveLocked()
	} else {
		p.ensureInitialStateLocked()
	}
}

// upsertLocked 更新或插入单个账号；已存在则只换凭证、保留 credits/cooling 状态。
// 调用方必须已持有 p.mu；Add 与 SyncToDir 共用此 upsert 逻辑。
func (p *Pool) upsertLocked(a *auth.Auth) {
	e := p.byUID[a.UID]
	if e == nil {
		e = p.quarantined[a.UID]
	}
	if e == nil {
		e = &entry{balanceChanged: p.balanceSince}
	}
	now := time.Now()
	// 未处理的旧回执不能跨重启、删除或重新启用来覆盖已扣费的余额。
	if e.balanceChanged == 0 || p.quarantined[a.UID] != nil {
		e.balanceChanged = now.UnixNano()
	}
	if e.a != nil {
		// 另一个进程已换发，同进程可能先在原对象上采纳了新令牌。
		p.observeRefreshLocked(e, e.observeSession(e.a), now)
		if e.a.SameLoadedFile(a) {
			return // 无关账号文件变化不能让本账号在途的凭据复核失效
		}
	}
	billingID := ScopeOf(a).billingID()
	timing := e.observeSession(a)
	if e.billingID == billingID && e.olderRefresh(timing.RefreshTiming, now) {
		p.quarantineRollbackLocked(e, a.FilePath)
		return
	}
	delete(p.quarantined, a.UID)
	p.byUID[a.UID] = e
	if e.a != nil && (e.a.EnterpriseID != a.EnterpriseID || e.a.NativeRealm() != a.NativeRealm() ||
		e.a.AccessTokenValue() != a.AccessTokenValue()) {
		p.drainLocked(e)
	}
	for realm, uid := range p.primary {
		if uid == a.UID && realm != a.NativeRealm() {
			delete(p.primary, realm)
			p.dirty.Store(true)
		}
	}
	for realm, members := range p.active {
		if realm != a.NativeRealm() && slices.Contains(members, a.UID) {
			p.dropActiveLocked(a.UID)
			break
		}
	}
	if e.creditExpiry != nil && e.a != a {
		// 只改权重等配置时可沿用同一会话的估计。和重启一样，复核文件和会话证明。
		e.pendingExpiry = e.saveExpiry(now)
		e.creditExpiry, e.creditsExpiring = nil, 0
		p.dirty.Store(true)
	}
	if e.billingID != billingID {
		e.cacheGuard = nil
		e.cacheEpoch++
	}
	if e.billingID != "" && e.billingID != billingID {
		// 计费归属已经改变，不能继续展示之前的余额或使用旧的免费模型证据。
		// 人工停用、明确限流、登录禁用和保护暂停均保持原状。
		e.credits, e.creditsExpiring = 0, 0
		e.pendingExpiry, e.zeroBalance = nil, nil
		e.balanceChangedLocked()
		e.modelCost = nil
		if !e.disabled {
			e.resetSessionFailures() // 另一版本或企业不会继承尚未达阈值的凭据失败。
		}
		e.refreshAt = nil
		p.dirty.Store(true)
	}
	if e.checkinAt != 0 && (e.billingID != billingID || !e.checkinCurrent(a, now)) {
		e.checkinAt, e.checkinProof = 0, ""
		p.dirty.Store(true)
	}
	e.billingID = billingID
	if e.refreshAt == nil && !e.disabled && e.sessionDeadFails > 0 {
		// 旧快照没有记录失败对应的续期时间。首次只补齐基线，留下原有
		// 计数，下一次启动才能区分是否在进程停止期间完成了续期。
		p.dirty.Store(true)
	}
	p.observeRefreshLocked(e, timing, now)
	if e.refreshAt == nil && timing.SucceededAt == 0 {
		e.refreshAt = new(int64)
	}
	e.a = a
	fileID := authFileID(a.FilePath)
	if x := e.pendingExpiry; x != nil {
		e.pendingExpiry = nil
		if fileID != "" && fileID == e.fileID {
			e.restoreExpiry(x, now)
		}
	}
	if e.zeroBalance != nil && (fileID != e.fileID || e.currentZero() == nil) {
		e.zeroBalance = nil
		p.dirty.Store(true)
	}
	if e.fileID != "" && e.fileID != fileID {
		p.dirty.Store(true)
	}
	e.fileID = fileID
}
