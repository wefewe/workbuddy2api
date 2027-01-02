// 选号：Pick 簇（healthy 三因子加权 Top5 短名单 + 加权随机 + 全冷却兜底 + 在途占满过滤）。
package pool

import (
	"log"
	"math"
	"math/rand/v2"
	"slices"
	"sort"
	"time"

	"workbuddy2api/internal/auth"
	"workbuddy2api/internal/logfmt"
)

// Pick 单一选号入口（无请求级轮换、无 realm 过滤，模型感知）。
// DeptestOnly: 全库仅 pool 包测试引用；生产选号全走 PickExcludingForRealm /
// PickByUIDForModel。保留是因为测试需要无轮换/无 realm 的最小选号原语；
// 迁 export_test.go 不可行——export_test 对包外不可见，而本方法的语义文档
// （挑选策略全文）对生产簇（pick 私有实现）仍有维护参考价值。
// 挑选策略：healthy 账号中按三因子权重取前 5 名，再在 Top5 内按同一权重加权随机抽签，
// 意图是打散热点，避免永远打同一个账号。
// model 非空时启用 6004 模型级冷却豁免（healthyForModel）；空则等价账号级 healthy。
// 需要请求级轮换（tried）或分池（realm）时用 PickExcludingForRealm。
func (p *Pool) Pick(model string) *auth.Auth {
	return p.pick(nil, model, "")
}

// pick 在 healthy 候选集中按三因子权重加权随机选出账号，并记录 lastUsed（防并发撞号）。
// 候选集是 top5 近似：先按三因子权重（weightOf）降序取前 5（credits 只是权重的一个因子，
// 闲置补偿与成功率同样决定谁进短名单），再在 top5 内做防撞号过滤。
// 并发防雪崩：跳过 lastUsed 距今 < minPickGap 的账号（除非 top5 全部刚被用过，
// 此时退回最近最少使用 LRU 账号），迫使高并发请求发散，而不是全部撞同一高分账号。
// minPickGap=0（测试用）时过滤恒通过，退化为纯加权随机。
// reqModel 非空时把健康口径换成 healthyForModel（6004 模型豁免生效；PickExcluding 传 ""）。
// realm 非空时候选过滤叠加 NativeRealm()==realm 谓词（分池选号域；PickExcluding 传 ""）。
// 注意：模型豁免只进 normal 选号（候选 healthy 判定）；全冷却兜底不参与模型豁免——
// 兜底本来就是在"无任何 direct 可用"时的降级，切模型可用性已在 normal 阶段体现。
func (p *Pool) pick(tried map[string]bool, reqModel, realm string) *auth.Auth {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	// 惰性清理过期的 6004 模型级冷却与成本台账（两者的 map 都不无限膨胀；
	// status 只读遍历天然跳过过期项，但内存条目必须在此真正删除）。
	for _, e := range p.byUID {
		e.pruneExpiredModelCooldowns(now)
		e.pruneExpiredModelCosts(now)
	}
	realm = p.singleRealmLocked(realm)
	if p.heldStateLocked(realm) != "" {
		return nil
	}
	// Full rosters never admit a standby on a request-level retry.
	if !p.singleAccount && p.activeLimit > 0 && len(tried) > 0 {
		return nil
	}
	grow := p.canGrowLocked(realm, now)
	realmOK := func(e *entry) bool {
		return (realm == "" || e.a.NativeRealm() == realm) && (grow || p.permitsLocked(e))
	}
	healthyOf := func(e *entry) bool { return realmOK(e) && e.healthy(now) }
	if reqModel != "" {
		healthyOf = func(e *entry) bool { return realmOK(e) && e.healthyForModel(now, reqModel) }
	}
	var cands []*entry
	for uid, e := range p.byUID {
		if tried != nil && tried[uid] {
			continue
		}
		if !healthyOf(e) {
			continue
		}
		if p.inFlightFull(e) {
			continue // 在途占满：跳过（max=0 不限时不触发）
		}
		cands = append(cands, e)
	}
	// 保底积分（issue #364）：优先从「积分不低于 floor」的账号里选。全部低于保底
	// 时保留原候选，不让阈值把池子清空（宁可继续用，也不要 503）。
	// 启动时尚未同步的零余额保留原有语义，已确认的零余额与其他低额账号一致。
	if p.creditFloor > 0 {
		above := make([]*entry, 0, len(cands))
		for _, e := range cands {
			if p.creditFloorOKLocked(e) {
				above = append(above, e)
			}
		}
		if len(above) > 0 {
			cands = above
		}
	}
	if len(cands) == 0 {
		if p.fixedAccountsLocked() {
			return nil
		} // 固定模式不得在全冷却时提前重试
		// fail_closed：最高配置层没有可用/可兜底账号时明确失败，不降级到低层。
		if p.accountFailover == "fail_closed" {
			top := p.configuredTopPriorityLocked(realm)
			if !p.hasDispatchableAtPriorityLocked(tried, now, realm, reqModel, top) {
				return nil
			}
		}
		// 全冷却兜底：无 healthy 候选时，从冷却账号里选 until 最早到期的一个
		// （熔断/冷却共用 expiry 口径，取较早截止者）。禁用的账号永不参与兜底。
		best := p.pickEarliestExpiryLocked(tried, now, realm, reqModel)
		if best == nil {
			return nil
		}
		if p.accountFailover == "fail_closed" {
			top := p.configuredTopPriorityLocked(realm)
			if best.PickPriority() < top {
				return nil
			}
		}
		return best
	}
	// top5 短名单按三因子权重降序截断（而非 credits 单纯降序）：否则闲置补偿
	// 根本进不了短名单决策，低 credits 但久置的账号会永远排不进 top5。
	// maxCredits 统一用**全集口径**（tier 过滤前的全部 healthy 候选）：截断排序与
	// 抽签权重共享同一基准，两个阶段权重可比（旧实现 pickWeighted 在 eligible 子集
	// 上重取 max，全集最大 credits 号被 minPickGap 挤出后子集 max 偏小，剩余号的
	// credits 比例整体膨胀 k=全集max/子集max，credits 项相对 idle/success 被放大）。
	var roster []*entry
	if grow {
		roster = slices.Clone(cands)
	}
	// 账号路由分层先于成本分层：先在所有健康/在途/保底候选里选出当前最高可用
	// priority 层，再只在该层内做成本分层与权重选号。否则高优先级账号一旦被实测
	// 收费（tier 2），低优先级的免费号会越过它被选中（fail_closed 下甚至会因
	// bestPriority 被算成低层而直接 503），违背运营者的显式层级意图。
	bestPriority := cands[0].a.PickPriority()
	for _, e := range cands[1:] {
		if pr := e.a.PickPriority(); pr > bestPriority {
			bestPriority = pr
		}
	}
	layerCands := make([]*entry, 0, len(cands))
	for _, e := range cands {
		if e.a.PickPriority() == bestPriority {
			layerCands = append(layerCands, e)
		}
	}
	// 权重与成本分层**各算一次、全程复用**（weighted 结构体定义见包级注释）：
	// weightOf 每候选一次（预计算存入 ws.w），costTier/modelCostOf 同样每候选一次
	// （存入 ws.tier/ws.costReq）——sort 比较器与 pickWeighted 都只读缓存字段，
	// 不再现算。比较器内现算会翻成 O(n log n) 次冗余浮点/map 查找（46 账号约
	// 500 次比较），旧实现在此翻过车。
	// 成本分层：reqModel 非空时，按该模型的**每次请求平均扣费**把候选分层，只保留
	// 最优层（issue #491：per-req 才是账号真实成本；per1k 只反映请求长度）。
	//   0 = 已累计确认免费（TotalCredit==0 且至少 2 笔；单笔 0 不算）
	//   1 = 无观测（含观测过期）/ 单笔 0 未知
	//   2 = 已累计收费
	// 为什么"无观测"排在"已实测收费"之前：新号的限免状态只能靠实测发现，
	// 若已知收费的号恒压过未知号，那台免费的号永远轮不到，也就永远学不到。
	// 为什么用硬过滤而非仅排序：pickWeighted 会在候选内加权随机，只排序的话
	// 收费号仍有机会抽中，达不到"优先免费"的语义。
	costTier := func(e *entry) (int, float64) {
		return e.selectionCost(reqModel, now)
	}
	bestTier := 2
	hasTier1 := false
	explored := false // 本次 pick 是否切了探索层（事件日志在选中号确定后打）
	for _, e := range layerCands {
		if ti, _ := costTier(e); ti < bestTier {
			bestTier = ti
		}
	}
	// 条件探索（issue #136 方案 a′，语义契约七条见设计报告 §2.1）：tier 0 垄断层
	// 存在（bestTier==0 且 reqModel 非空）且候选含 tier 1（冻结存在）且距上次
	// 探索 ≥ 窗口（零值 timer=从未探索→首次满足即探）时，本次 pick 生效层切
	// tier 1-only——探索=搭车改道，把一个既有真实用户请求改道给未知号（零新增
	// 上游请求；IP 维度零增量，WAF 友好）。成功 → NoteModelCost 首观测 → 毕业
	// （tier 0/2，下一轮 pick 立即生效）；失败 → 既有错误策略照常，无探测风暴。
	// hasTier1 复用本循环上方 costTier 的预计算口径（每候选一次的契约不变）——
	// 下方 ws 构建循环顺带置位，不在判定处再算一遍。timer 同锁写入：并发 pick
	// 串行进入写锁，只有一个进入者能通过窗口判定（天然防重复探索）。
	// key = realm + "\x1f" + reqModel：同模型名可跨域，探索节奏按 (域, 模型)
	// 独立；realm==""（Pick 老语义）单独成键。
	if p.costExploreInterval > 0 && bestTier == 0 && reqModel != "" {
		for _, e := range layerCands {
			if ti, _ := costTier(e); ti == 1 {
				hasTier1 = true
				break
			}
		}
		key := realm + "\x1f" + reqModel
		if hasTier1 && now.Sub(p.exploreLast[key]) >= p.costExploreInterval {
			p.exploreLast[key] = now
			p.costExploreEvents++
			bestTier = 1
			explored = true
		}
	}
	// 权重口径用本生效层（priority + cost tier 过滤后）最大 credits：低优先级层
	// 即使余额更高也不能把上一层账号的 credits 权重整体缩水。无 priority 旧账号
	// 全部同层，口径与原先一致。
	var layerMaxCredits int64
	for _, e := range layerCands {
		if ti, _ := costTier(e); ti == bestTier && e.credits > layerMaxCredits {
			layerMaxCredits = e.credits
		}
	}
	ws := make([]weighted, 0, len(layerCands))
	for _, e := range layerCands {
		ti, ci := costTier(e)
		if ti == bestTier {
			ws = append(ws, weighted{e: e, w: p.weightOf(e, layerMaxCredits, now), tier: ti, costReq: ci})
		}
	}
	// fail_closed：仅最高配置层可接单；最高层当前无可用候选时明确失败，不降级。
	if p.accountFailover == "fail_closed" {
		top := p.configuredTopPriorityLocked(realm)
		if bestPriority < top {
			return nil
		}
	}
	// 每种策略都须在同一把锁内登记活跃名册，再交给 Lease 校验。
	finish := func(e *entry) *auth.Auth {
		p.logExploreLocked(explored, reqModel, realm, e)
		if grow {
			p.growActiveLocked(e, roster)
		}
		return p.finishPickLocked(e, now)
	}
	switch p.accountStrategy {
	case "round_robin":
		return finish(p.pickRoundRobinLocked(ws, realm, reqModel, now))
	case "priority_fill":
		return finish(p.pickPriorityFillLocked(ws, now))
	}
	// 等权重洗牌：仅当存在权重并列（epsilon 比较，防浮点微差让洗牌静默失效）且
	// 候选数超过 top5 时，才对 ws 做 Fisher-Yates 洗牌（且**不消耗 p.randInt64N
	// 注入源**，避免改变 pickWeighted 的确定性语义，见 TestPickDeterministicViaSet
	// RandomSource）。权重全等或存在并列时，按字典序截断会让 uid 靠后的账号永远
	// 进不了 top5（惊群测试 c00 集中 79/100 的根因：c05..c09 被字典序截断、LRU
	// 兜底又只在 top5 内转）。洗牌用独立的 time-seeded 源，只在截断边界制造等
	// 权重随机次序，不影响加权抽签本身的确定性。
	if len(ws) > 5 {
		eq := false
		for i := 1; i < len(ws); i++ {
			if math.Abs(ws[i].w-ws[0].w) < weightEpsilon {
				eq = true
				break
			}
		}
		if eq {
			shuf := rand.New(rand.NewPCG(uint64(now.UnixNano()), uint64(len(ws))))
			shuf.Shuffle(len(ws), func(i, j int) { ws[i], ws[j] = ws[j], ws[i] })
		}
	}
	sort.SliceStable(ws, func(i, j int) bool {
		// costTier 硬过滤后 ws 全员同层，但仍按 costReq 升序排（tier 2 层内
		// per-req 低者在前；tier 0/1 层 costReq 恒 0，本比较退化为权重比较）——
		// 读缓存字段不现算。
		if ws[i].costReq != ws[j].costReq {
			return ws[i].costReq < ws[j].costReq // 收费层：per-req 低的在前
		}
		if ws[i].w != ws[j].w {
			return ws[i].w > ws[j].w
		}
		return ws[i].e.a.UID < ws[j].e.a.UID // 稳定兜底（洗牌后此项几乎不触发）
	})
	cands = cands[:0]
	for _, c := range ws {
		cands = append(cands, c.e)
	}
	// candsAll 保留截断前的全候选（权重降序），供 LRU 兜底在全量范围选最旧者，
	// 避免 top5 字典序截断把等权重靠后账号饿死（惊群根因之一）。
	candsAll := cands
	if len(cands) > 5 {
		cands = cands[:5]
	}
	// 防并发撞号：在持锁内基于「上次选中时刻」过滤，但同一批并发 goroutine 会串行进入
	// 本函数（写锁），每个进入者都把 lastUsed 置为 now —— 于是同一瞬间的第 2..N 个
	// 进入者看到前一个账号 lastUsed==now（距今 0 < minPickGap），被自然挤向其他账号。
	// 关键：lastUsed 在锁内赋值，使时间窗口判定在并发下可重入（此前 Acquire 在锁外，
	// 多个 goroutine 在窗口内同时通过校验造成惊群，TestPickAntiThunderingHerd 实证）。
	// 注意：先截断后过滤（截断边界内被挤出的号不回填）——与旧实现语义严格一致。
	eligible := make([]weighted, 0, len(cands))
	for _, we := range ws[:min(len(ws), 5)] {
		if now.Sub(we.e.lastUsed) >= minPickGap {
			eligible = append(eligible, we)
		}
	}
	var e *entry
	if len(tried) == 0 {
		// 比较整层候选，避免临期账号仅因基础权重较小而在 Top5 被截断。
		e = p.firstExpiringLocked(ws, now)
	}
	if e == nil && len(eligible) == 0 {
		// top5 全部刚被用过：LRU 兜底，在**全候选 candsAll**（非仅 top5）里选最旧者。
		// 用 usedSeq 单调序号而非 lastUsed 墙钟比较：Windows 等平台 time.Now() 精度
		// ~0.5ms，快速连续选号时所有 lastUsed 完全相等，Before 全 false 会恒选
		// candsAll[0] 导致集中。usedSeq 严格全序，与时间精度无关。
		e = candsAll[0]
		for _, c := range candsAll[1:] {
			if c.usedSeq < e.usedSeq {
				e = c
			}
		}
	} else if e == nil {
		e = p.pickWeighted(eligible) // eligible 保序 = top5 降序子集，权重直接用预计算值
	}
	return finish(e)
}

// logExploreLocked 在探索改道选中号确定后打一条可观测事件（见 costExplore 注释）。
func (p *Pool) logExploreLocked(explored bool, reqModel, realm string, e *entry) {
	if !explored {
		return
	}
	log.Printf("[pool] cost explore model=%s realm=%q acct=%s window=%s",
		reqModel, realm, logfmt.Label(e.a.UID, e.a.Nickname), p.costExploreInterval)
}

// finishPickLocked 记录本次选中的运行态并返回凭据；调用方必须已持 p.mu 写锁。
func (p *Pool) finishPickLocked(e *entry, now time.Time) *auth.Auth {
	p.pinLocked(e)
	e.lastUsed = now // 锁内即时标记：下一个进入 pick 的 goroutine 立即看到本号已用
	p.pickSeq++
	e.usedSeq = p.pickSeq // 单调序号：保证 usedSeq 严格全序（防惊群/LRU 的权威依据）
	return e.a
}

// pickRoundRobinLocked 在生效层内按 UID 稳定顺序轮询。跳过刚被选中（minPickGap）
// 的候选，全部都在窗口内时回落窗口内最久未用者；游标按 realm+model 独立推进。
func (p *Pool) pickRoundRobinLocked(ws []weighted, realm, model string, now time.Time) *entry {
	ordered := make([]weighted, len(ws))
	copy(ordered, ws)
	sort.SliceStable(ordered, func(i, j int) bool { return ordered[i].e.a.UID < ordered[j].e.a.UID })
	key := realm + "\x1f" + model
	cursor := p.rrCursor[key] % len(ordered)
	var chosen *entry
	for i := 0; i < len(ordered); i++ {
		c := ordered[(cursor+i)%len(ordered)]
		if now.Sub(c.e.lastUsed) >= minPickGap {
			chosen = c.e
			cursor = (cursor + i + 1) % len(ordered)
			break
		}
	}
	if chosen == nil {
		// 全部刚用过：取窗口内 lastUsed 最旧者，保持轮询顺序推进。
		idx := cursor
		for i := 1; i < len(ordered); i++ {
			if ordered[(cursor+i)%len(ordered)].e.usedSeq < ordered[idx].e.usedSeq {
				idx = (cursor + i) % len(ordered)
			}
		}
		chosen = ordered[idx].e
		cursor = (idx + 1) % len(ordered)
	}
	// 模型名来自请求，过多不同名称不能让进程永久保留无界的游标。
	if len(p.rrCursor) >= 4096 {
		if _, known := p.rrCursor[key]; !known {
			clear(p.rrCursor)
		}
	}
	p.rrCursor[key] = cursor
	return chosen
}

// pickPriorityFillLocked 同层优先填满：取手写权重最高者；同权重按 UID 稳定排序。
// minPickGap 阻止同一瞬间并发撞同一号（在途上限由 pick 过滤的 inFlightFull 兜底）。
func (p *Pool) pickPriorityFillLocked(ws []weighted, now time.Time) *entry {
	ordered := make([]weighted, len(ws))
	copy(ordered, ws)
	sort.SliceStable(ordered, func(i, j int) bool {
		wi, wj := ordered[i].e.a.PickWeight(), ordered[j].e.a.PickWeight()
		if wi != wj {
			return wi > wj
		}
		return ordered[i].e.a.UID < ordered[j].e.a.UID
	})
	for _, c := range ordered {
		if now.Sub(c.e.lastUsed) >= minPickGap {
			return c.e
		}
	}
	return ordered[0].e
}

// hasDispatchableAtPriorityLocked 判断指定 priority 层是否存在可兜底分派的账号。
func (p *Pool) hasDispatchableAtPriorityLocked(tried map[string]bool, now time.Time, realm, model string, priority int) bool {
	for uid, e := range p.byUID {
		if tried != nil && tried[uid] {
			continue
		}
		if realm != "" && e.a.NativeRealm() != realm {
			continue
		}
		if e.a.PickPriority() != priority || !e.dispatchAllowed(now, model) || p.inFlightFull(e) {
			continue
		}
		return true
	}
	return false
}

// pickEarliestExpiryLocked 全冷却兜底：在非禁用的软冷却/熔断账号中选截止最早的一个。
// 仅允许纯本地退避或熔断参与，短时余额冷却与硬余额冷却均排除。
// 被 tried 排除、在途占满的账号同样跳过（维持请求级轮换 + 租约语义）。无任何可用返回 nil。
func (p *Pool) pickEarliestExpiryLocked(tried map[string]bool, now time.Time, realm, model string) *auth.Auth {
	var best *entry
	for uid, e := range p.byUID {
		if tried != nil && tried[uid] {
			continue
		}
		if realm != "" && e.a.NativeRealm() != realm {
			continue // 域过滤：池内跨 realm 的冷却账号不参与本 realm 兜底
		}
		if !e.dispatchAllowed(now, model) {
			continue
		}
		if p.inFlightFull(e) {
			continue
		}
		exp := e.expiry(now)
		if exp.IsZero() {
			continue
		}
		if best == nil {
			best = e
			continue
		}
		// 全冷却兜底也只在当前最高可用 priority 层内选择，同层再接最早到期。
		pr, bestPr := e.a.PickPriority(), best.a.PickPriority()
		if pr > bestPr || (pr == bestPr && exp.Before(best.expiry(now))) {
			best = e
		}
	}
	if best == nil {
		return nil
	}
	log.Printf("WARN: [pool] fallback_earliest_expiry acct=%s until=%s kind=%s", logfmt.Label(best.a.UID, best.a.Nickname), best.expiry(now).Format(time.RFC3339), best.fallbackKind(now))
	best.lastUsed = time.Now()
	// 兜底同样是「选中」，必须与 pick() 正常路径、粘性命中路径（PickByUIDForModel）
	// 一样推进 usedSeq/pickSeq：否则被兜底反复选中的账号 usedSeq 恒为 0，在 pick 的
	// LRU 兜底（按 usedSeq 取最旧）眼里永远是「最旧」，刚被用过就被立刻再选——
	// 防集中/防惊群失效（entry.usedSeq 契约：每次被选中时取 p.pickSeq 自增值）。
	p.pickSeq++
	best.usedSeq = p.pickSeq
	return best.a
}

// inFlightFull 报告账号是否已占满在途名额（max=0 不限 → 恒 false）。
// 调用方需已持 p.mu（读锁或写锁均可，本方法只读上限字段）。上限按 realm
// 分档（global 档 maxInFlightGlobal，WAF 403 修复 P1-1；未设置回落 maxInFlight）。
func (p *Pool) inFlightFull(e *entry) bool {
	limit := p.inFlightLimit(e)
	if limit <= 0 {
		return false
	}
	return e.inFlight.Load() >= int64(limit)
}

// minPickGap 防并发撞号窗口：同一账号在该窗口内不重复被选中（除非 top5 全部刚被用过）。
// 生产默认 100ms；纯加权分布测试可临时置 0 关闭防撞号。
var minPickGap = 100 * time.Millisecond

// weighted 单个候选的选号预计算结果：权重（weightOf，每候选一次）+ 成本分层
// （tier/costReq，每候选一次）。sort 比较器与 pickWeighted 抽签都只读缓存字段，
// 任何一处现算（旧实现在比较器内重算 costTier、在 pickWeighted 内重算 weightOf）
// 都会翻成 O(n log n) 次冗余浮点/map 查找，且引入两阶段口径分裂。
type weighted struct {
	e       *entry
	w       float64
	tier    int     // costTier 结果缓存（0 免费 / 1 无观测 / 2 收费）
	costReq float64 // CostPerReq 缓存（tier 2 排序用；tier 0/1 恒 0）
}

func (e *entry) selectionCost(model string, now time.Time) (int, float64) {
	mc, ok := e.modelCostOf(model, now)
	if !ok {
		return 1, 0
	}
	if tier := mc.costTier(); tier != 2 {
		return tier, 0
	}
	return 2, mc.costPerReq()
}

// expiringWeight 快过期积分占比的权重系数（三因子之一，issue:积分过期）。
// 取 8：略低于 credits 总量项（×10），足以在"快过期多"与"总量相近"的号之间拉开差距，
// 又不至于压过总量项让"总量大但快过期少"的号被完全饿死。
const expiringWeight = 8.0

// pickWeighted 三因子加权随机（claude-api selectWeightedRandom 参考口径）：
//
//	weight = (credits 比例 × 10 + 快过期积分占比 × expiringWeight + idleWeight) × 手写权重
//
// 最后一项即 auth.Auth.PickWeight（面板「权重」，默认 1 = 与改造前逐位一致，
// issue #187）；它只缩放抽签权重，不改变候选资格。
//
//   - credits 比例 = 该号 credits / 全集最大 credits（避免量纲爆炸；全集口径：
//     tier 过滤前的全部 healthy 候选，与截断排序共享基准——见 weighted 预计算注释）
//   - 快过期积分占比 = creditsExpiring/credits（×8，issue:积分过期）
//   - idleWeight = min(距 lastUsed 小时数 × idleWeightPerHour, idleWeightMax)；从未使用给满分
//
// credits 全 0 时仍按 idle+expiring 加权（不退化均匀随机）。
// 权重为浮点，用 int64 定点（×1e6）抽签可保持确定性随机源注入（randInt64N 语义不变）。
// 随机源优先用 p.randInt64N（仅供测试注入确定性），nil 时回退 math/rand/v2 全局源。
// 候选携带调用方预计算的权重（weighted.w，maxCredits/now 均已按全集口径算好），
// 本函数**不再调用 weightOf**——单次 pick 内每个候选的权重只算一次，预计算与抽签
// 共用同一数值（旧实现在 eligible 子集上用子集 maxCredits 重算第二遍，两次口径
// 分裂：全集最大 credits 号被 minPickGap 挤出后，子集内 credits 比例整体膨胀）。
func (p *Pool) pickWeighted(cands []weighted) *entry {
	const scale = 1_000_000 // 定点放大：int64 累加权重大整数抽签
	weights := make([]int64, len(cands))
	var total int64
	for i, c := range cands {
		// 四舍五入并保底权重 ≥1：向零截断会让 w<1/scale 的低权重号权重归零，
		// 彻底失去被抽中机会（候选少时加剧选号集中，惊群测试的放大因子之一）。
		// 保底 ≥1 同时保证 total ≥ len(cands) > 0（抽签分支无需 total<=0 兜底）。
		wi := int64(c.w*scale + 0.5)
		if wi < 1 {
			wi = 1
		}
		weights[i] = wi
		total += wi
	}
	rnd := rand.Int64N
	if p.randInt64N != nil {
		rnd = p.randInt64N
	}
	r := rnd(total)
	var acc int64
	for i := range cands {
		acc += weights[i]
		if r < acc {
			return cands[i].e
		}
	}
	return cands[len(cands)-1].e
}

// weightEpsilon 等权重判定的浮点容差：权重公式微调后权重不再位级相等，
// 精确相等比较会让等权重洗牌静默失效、回到字典序截断饿死问题。
const weightEpsilon = 1e-9

// weightOf 计算单个账号的三因子权重。单次 pick 内对每个候选只调用一次
// （预计算存入 weighted.w，sort 比较器与 pickWeighted 均读缓存不重算）。
func (p *Pool) weightOf(e *entry, maxCredits int64, now time.Time) float64 {
	if p.weightOfHook != nil {
		p.weightOfHook() // DeptestOnly 观测：验证单次 pick 只算一次
	}
	if p.weightOfMaxHook != nil {
		p.weightOfMaxHook(maxCredits) // DeptestOnly 观测：验证全集口径
	}
	w := 1.0
	// 1. credits 比例 ×10（会计入 mid-credit 锚点，避免全员 0 时 credits 项为 0）。
	if maxCredits > 0 {
		w += float64(e.credits) / float64(maxCredits) * 10
	}
	// 1b. 快过期积分加成（issue:积分过期）：官方活动赠送的奖励积分按批过期，
	// 不用就作废。creditsExpiring 占总量比例越高，越应优先被消耗——把"快过期
	// 占比"作为一个独立的强权重项（×expiringWeight），让快过期积分多的号优先选。
	// 与成本分层（costTier 优先免费）正交：那是按"实测扣费"分层，这是按"过期紧迫度"。
	if expiring := p.expiringCredits(e, now); expiring > 0 {
		w += float64(expiring) / float64(e.credits) * expiringWeight
	}
	// 2. 闲置补偿。
	if e.lastUsed.IsZero() {
		w += p.idleWeightMax // 从未使用 → 满分
	} else {
		hours := now.Sub(e.lastUsed).Hours()
		idleW := hours * p.idleWeightPerHour
		if idleW > p.idleWeightMax {
			idleW = p.idleWeightMax
		}
		if idleW < 0 {
			idleW = 0 // lastUsed 在未来（时钟回拨）时钳 0
		}
		w += idleW
	}
	// （原第 3 因子「成功率 EMA ×3」已删，success-ema-review §4：双饱和计数器对
	// 真实成功率不敏感、成熟池退化为与默认值重合的常数 1.5、失败侧与熔断器
	// 100% 同源——机制名存实亡且冗余，删除后 weightOf 为三因子。）
	//
	// 4. 手写权重乘数（issue #187）：面板给该号设的权重，未设置 = 1（分布与改造前
	// 逐位一致）。放在**最后乘**而不是压平上面三项：三因子决定「同条件谁更强」，
	// 权重只放大/缩小这个结论。硬门槛（healthy / 在途 / 成本分层）在本函数之前
	// 已经过滤完，所以调大权重也不能把冷却号或已实测收费的号塞进候选。
	w *= e.a.PickWeight()
	return w
}
