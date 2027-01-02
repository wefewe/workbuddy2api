package pool

import (
	"sort"
	"time"
)

// WeightedPickAmong 在给定候选 uid 集合内按三因子权重选一个账号（供会话粘性首绑）。
//
// 为什么需要它（issue #265）：会话粘性未命中时，分配此前是
// `pool2[hashIndex(key, len(pool2))]` —— FNV-1a 取模落在「可用 UID 字典序」的某个
// 位置上，与积分余额、快过期积分、闲置时长全部无关。而 pool 为「积分过期」专门设计的
// 三因子权重（expiringWeight，见 weightOf）只在 Pick 这条路径生效。粘性默认开启，
// 带会话标识的请求（conversation 四键 / prompt_cache_key / 首条 user 消息兜底）在第一
// 轮就完成绑定并滚动续期，**永远走不到 Pick** —— 于是「快过期积分优先消耗」在默认配置
// 下基本失效：一个 creditsExpiring=0 的号可以独占整段会话流量，而两个 expiring 占比
// 24% 的号一次都轮不到。
//
// 与 pick 的差异（有意为之）：
//   - 不做成本分层硬过滤。成本分层回答「本次请求走谁更便宜」，是即时决策；粘性首绑回答
//     「这段会话长期挂谁」。按单价硬过滤会让全部会话收敛到最便宜的号，反而加剧单一账号
//     垄断 —— 正是本 issue 要消解的现象。
//   - 不做 Top-5 截断。首绑对每个会话只发生一次，没有惊群压力；截断必须先排序，而等
//     权重时的排序会系统性偏向候选集里靠前的 uid（候选来自 sort.Strings），把「加权」
//     悄悄退化成「字典序」。
//   - 不写 lastUsed / usedSeq。绑定不等于消耗：真正的在途租约与使用序号由随后的
//     PickByUIDForModel / Acquire 推进。若在这里写 lastUsed，一次绑定就把闲置补偿清零，
//     而粘性会持续命中该号，等于整个 TTL 都背着这个惩罚。
//
// 返回空串表示候选集里此刻没有可用账号，调用方自行兜底（粘性路由回落哈希分配）。
func (p *Pool) WeightedPickAmong(candidates []string, model string) string {
	return p.WeightedPickAmongRealm(candidates, model, "")
}

// WeightedPickAmongRealm 同 WeightedPickAmong，但按请求生效 realm 计算 fail_closed
// 的最高配置层。realm=="" 表示跨域合池（merge / cn_first 全量候选），
// configuredTopPriorityLocked 会跨域比较；不能从过滤后的 live 候选反推 realm，
// 否则顶层域全冷却时会误判为低优先级层并绑定低层账号（fail_closed 违背）。
func (p *Pool) WeightedPickAmongRealm(candidates []string, model, realm string) string {
	if len(candidates) == 0 {
		return ""
	}
	p.mu.RLock()
	defer p.mu.RUnlock()

	now := time.Now()
	prioritize := p.expiringFirst && p.expiryWindow > 0 && !p.singleAccount
	// 候选集已由调用方按 realm + 模型可用性筛过；这里按池内实时状态再过滤一次，缩掉
	// 「筛完到此刻之间刚进冷却 / 刚被手动停用」的时间窗 —— 否则会把一个已经不可用的号
	// 绑给会话，下一跳又得解绑重来。
	live := make([]*entry, 0, len(candidates))
	for _, uid := range candidates {
		e, found := p.byUID[uid]
		if !found || (realm != "" && e.a.NativeRealm() != realm) ||
			!p.permitsLocked(e) || !e.healthyForModel(now, model) || p.inFlightFull(e) {
			continue
		}
		if prioritize && !p.creditFloorOKLocked(e) {
			continue
		}
		live = append(live, e)
	}
	if len(live) == 0 {
		return ""
	}
	// 与会话/请求选号一致的账号路由分层：只在当前最高可用 priority 层内首绑；
	// 该层全部不可用时才落到下一层（候选集已按健康/在途状态过滤）。
	bestPriority := live[0].a.PickPriority()
	for _, e := range live[1:] {
		if pr := e.a.PickPriority(); pr > bestPriority {
			bestPriority = pr
		}
	}
	if p.accountFailover == "fail_closed" {
		if bestPriority < p.configuredTopPriorityLocked(realm) {
			return ""
		}
	}
	topLive := make([]*entry, 0, len(live))
	var maxCredits int64
	for _, e := range live {
		if e.a.PickPriority() == bestPriority {
			topLive = append(topLive, e)
			if e.credits > maxCredits {
				maxCredits = e.credits
			}
		}
	}
	live = topLive
	// 网关策略与请求选号一致：轮询 / 优先填满 / 加权轮询。粘性首绑不推进
	// lastUsed / usedSeq（绑定不等于消耗，见上方契约），只用游标/权重分流。
	switch p.accountStrategy {
	case "round_robin":
		sort.SliceStable(live, func(i, j int) bool { return live[i].a.UID < live[j].a.UID })
		idx := int((p.bindRRSeq.Add(1) - 1) % uint64(len(live)))
		return live[idx].a.UID
	case "priority_fill":
		sort.SliceStable(live, func(i, j int) bool {
			wi, wj := live[i].a.PickWeight(), live[j].a.PickWeight()
			if wi != wj {
				return wi > wj
			}
			return live[i].a.UID < live[j].a.UID
		})
		return live[0].a.UID
	}
	// 权重口径用**本候选集**最大 credits（而非全池）：粘性首绑只在给定候选集内做选择，
	// 用全池最大值会让本集合内的 credits 项整体缩水，快过期与闲置两项被动放大。
	ws := make([]weighted, len(live))
	for i, e := range live {
		ws[i] = weighted{e: e, w: p.weightOf(e, maxCredits, now)}
		if prioritize {
			ws[i].tier, ws[i].costReq = e.selectionCost(model, now)
		}
	}
	if e := p.firstExpiringLocked(ws, now); e != nil {
		return e.a.UID
	}
	return p.pickWeighted(ws).a.UID
}
