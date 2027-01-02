// sse.go 处理上游 SSE 流：聚合成单个 OpenAI 响应，或透传给客户端。
package upstream

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"workbuddy2api/internal/session"
)

// HTTP 200 的 SSE 也可能带 Retry-After。只保留经校验的秒数，不持有响应头，
// 仅在后续读到明确的限流、排队或模型繁忙错误帧时应用。
type chatRetryBody struct {
	io.ReadCloser
	wait time.Duration
}

// ChatRetryAfter 在将响应交给统计读取器前取得上游等待时间。
func ChatRetryAfter(r io.Reader) time.Duration {
	if body, ok := r.(*chatRetryBody); ok {
		return body.wait
	}
	return 0
}

func (frame *chatEvent) applyRetryHeader(wait time.Duration) {
	e := frame.failure
	if e == nil || !e.Kind.Throttled() {
		return
	}
	if wait > 0 && wait <= MaxRetryAfter {
		e.RetryAfter = wait
	}
	if e.Kind == ErrModelBusy || e.Kind == ErrSoftRate && e.Code == "14003" {
		e.Msg = e.RedactedBody()
		frame.data = e.Msg
	} else if e.RetryAfter > 0 && e.RetryAfter <= MaxRetryAfter {
		// 只发一个可信等待值。原帧的 retry_policy 可能给出不同时间，
		// 也可能带上其他请求的标识。内部仍保留原错误用于模型冷却判断。
		frame.data = e.RedactedBody()
	}
}

// errEmptyStream 上游返回 200 但没有有效 SSE 数据帧（空流/只有注释/[DONE]）。
// 用哨兵错误替代裸 fmt.Errorf：StreamHint 的调用方（handler 流式路径）需要区分
// 「上游空流」与「客户端断连写失败」——空流是上游缺陷，应记 502 观测；写失败是
// 客户端已走，日志口径不同。Aggregate 与 StreamHint 共用同一哨兵（errors.Is 判定）。
var errEmptyStream = errors.New("upstream stream contained no valid data events")

// IsEmptyStreamError 报告错误是否为「上游空流」（无有效 SSE 帧）——供 handler
// 在流式路径把空流记为失败观测（HTTP 头已发出只能 200，但日志/状态应收敛到
// upstream_parse 同语义），与客户端断连类错误区分。
func IsEmptyStreamError(err error) bool { return errors.Is(err, errEmptyStream) }

// errTruncatedStream 上游流「中途断掉」：转发过有效帧，但既没有 finish_reason
// 也没有 data: [DONE] 就 EOF（服务端流超时、限流后直接关 TCP 等）。
// 与 errEmptyStream 分开：那是「一帧都没有」，这是「有内容但没正常收尾」——
// 两种上游缺陷在日志里应能区分。
var errTruncatedStream = errors.New("upstream stream ended before completion")

// IsTruncatedStreamError 报告错误是否为「上游截断」——供 handler 在流式路径把
// 截断记为失败观测（HTTP 头已发出只能 200，但日志/状态不应留下成功）。
// 告知客户端的义务由 StreamHint 在 [DONE] 之前插入的 error 帧承担。
func IsTruncatedStreamError(err error) bool { return errors.Is(err, errTruncatedStream) }

// Aggregate 读取完整 SSE 流，聚合 delta.content 为单个 OpenAI chat.completion 响应。
// 与流式共用 nextSSEFrame，在明确的业务错误上立即终止，不能合成空回复。
// tool_calls 以流式 delta 到达（按 index 合并：首片带 id/type/name，后续只带 arguments 片段）。
func Aggregate(r io.Reader) (map[string]any, error) {
	return AggregateWithCompletion(r, nil)
}

// AggregateWithCompletion preserves the existing response on early EOF, while
// allowing cache protection to distinguish it from a confirmed completion.
func AggregateWithCompletion(r io.Reader, complete *bool) (map[string]any, error) {
	var sawFinish bool
	br := bufio.NewReaderSize(r, 64*1024)
	var (
		id, model     string
		created       float64
		content       strings.Builder
		reasoning     strings.Builder
		role          = "assistant"
		finishReason  = "stop"
		usage         map[string]any
		gotAnyContent bool
		validEvents   int
		sawDone       bool // 上游显式发过 data: [DONE]（正常收尾）
		toolCalls     = map[int]map[string]any{}
		toolOrder     []int
		// toolSeq 缺 index 的 tool_call 的分配序号源：跨帧延续「最近分配」槽位，
		// 同帧内递增（见 mergeToolCallsChunk 注释）。
		toolSeq int
		// idIndex id → 已分配的 index：跨帧持续（延续碎片的 id 常出现在后续帧），
		// 供缺 index 时按 id 归位既有调用（见 mergeToolCallsChunk 注释）。
		idIndex = map[string]int{}
	)
	// appendContent 是「已取到正文」（gotAnyContent latch）的唯一写入点：delta 与
	// message 两路 content 都必须经此并入，规约只有一份（issue #142）——
	//   S1 空串不算「已取到正文」、不占 latch 名额：OpenAI 风格 role-only 首帧
	//      （delta.content=""）和整条空 message 帧是常态帧，若空串置位 latch，
	//      后续真正文会被 message 回退分支的 !gotAnyContent 守卫静默拒绝；
	//   S2 空串本身也无可追加字节，跳过 WriteString 与追加语义自洽。
	appendContent := func(txt string) {
		if txt == "" {
			return
		}
		content.WriteString(txt)
		gotAnyContent = true
	}
	// mergeToolCallsChunk 把一段 tool_calls 数组按 index 合并进累计表。
	// delta（流式分片，按 index 累积）与 message（非 delta 整条）共用同一合并逻辑，
	// 保证「上游给的身份/函数名不丢、arguments 拼接语义一致」。
	//
	// index 缺失兼容：OpenAI 规范要求 delta 帧的 tool_call 带 index（标记分片归属），
	// 但部分上游省略它。此前缺 index 一律归 0——多调用场景下不同 call 被合并进同一
	// index 槽，arguments 串联、name 互相覆盖（数据污染）。修法按「id 优先、lastIdx 兜底」：
	//   - 带 index → 按 index 累积（合规形态，零改动）；
	//   - 缺 index 带 id 且 id 已见过 → 延续该 id 所在 index；
	//   - 缺 index 带 id 且 id 是新的 → 开新序号（多调用不合并）；
	//   - 缺 index 无 id → 追加到最近收到碎片的 index（单个调用的延续分片无 id
	//     是标准形态），无既往则开新号。
	// 带 index 的碎片照常按 index 累积，不受影响。
	// nextToolIndex 分配下一个不冲突的缺 index 序号：从 toolSeq 起递增跳过既有
	// index（合规流的 index 是 0..N-1，缺 index 的补位不能覆盖它们）。
	nextToolIndex := func() int {
		for {
			idx := toolSeq
			toolSeq++
			if _, used := toolCalls[idx]; !used {
				return idx
			}
		}
	}
	mergeToolCallsChunk := func(tcs []any) {
		for _, tc := range tcs {
			call, ok := tc.(map[string]any)
			if !ok {
				continue
			}
			idx := -1
			if v, ok := call["index"].(float64); ok {
				idx = int(v)
			} else if cid := strings.TrimSpace(func() string { v, _ := call["id"].(string); return v }()); cid != "" {
				if mid, seen := idIndex[cid]; seen {
					idx = mid // 该 id 已归位过：延续既有调用（跨帧有效）
				} else {
					idx = nextToolIndex()
				}
			} else if len(toolOrder) > 0 {
				idx = toolOrder[len(toolOrder)-1] // 无 id 碎片：延续最近调用
			} else {
				idx = nextToolIndex()
			}
			merged, seen := toolCalls[idx]
			if !seen {
				merged = map[string]any{"index": idx}
				toolCalls[idx] = merged
				toolOrder = append(toolOrder, idx)
			}
			if cid := strings.TrimSpace(func() string { v, _ := call["id"].(string); return v }()); cid != "" {
				idIndex[cid] = idx
			}
			if cid, _ := merged["id"].(string); strings.TrimSpace(cid) != "" {
				idIndex[strings.TrimSpace(cid)] = idx
			}
			mergeToolCallDelta(merged, call)
		}
	}
	// mergeMessageFields 把非 delta 的完整 message 内容并入聚合（message 是整条下发，
	// 非流式拼接，content 只取一次）。role/reasoning_content/tool_calls 与 delta 分支
	// 同构透出；content 同样置 gotAnyContent，与 delta 路径的 latch 语义一致
	// （一帧整条 message 之后，后续 delta 帧不重复追加）。
	mergeMessageFields := func(msg map[string]any) {
		if r2, ok := msg["role"].(string); ok && r2 != "" {
			role = r2
		}
		if txt, ok := msg["content"].(string); ok {
			appendContent(txt)
		}
		if rc, ok := msg["reasoning_content"].(string); ok {
			reasoning.WriteString(rc)
		}
		if tcs, ok := msg["tool_calls"].([]any); ok {
			mergeToolCallsChunk(tcs)
		}
	}
	for {
		frame, err := nextSSEFrame(br)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if frame.failure != nil {
			frame.applyRetryHeader(ChatRetryAfter(r))
			return nil, frame.failure
		}
		if frame.data == "[DONE]" {
			sawDone = true
			break
		}
		chunk := frame.obj
		if chunk == nil {
			continue
		}
		validEvents++
		if v, ok := chunk["id"].(string); ok && id == "" {
			id = v
		}
		if v, ok := chunk["model"].(string); ok && model == "" {
			model = v
		}
		if v, ok := chunk["created"].(float64); ok && created == 0 {
			created = v
		}
		if u, ok := chunk["usage"].(map[string]any); ok {
			usage = u
		}
		if ch, ok := chunk["choices"].([]any); ok {
			for _, ci := range ch {
				c, _ := ci.(map[string]any)
				if c == nil {
					continue
				}
				if fr, ok := c["finish_reason"].(string); ok && fr != "" {
					finishReason = fr
					sawFinish = true
				}
				if delta, ok := c["delta"].(map[string]any); ok {
					if r2, ok := delta["role"].(string); ok && r2 != "" {
						role = r2
					}
					if txt, ok := delta["content"].(string); ok {
						appendContent(txt)
					}
					if rc, ok := delta["reasoning_content"].(string); ok {
						reasoning.WriteString(rc)
					}
					if tcs, ok := delta["tool_calls"].([]any); ok {
						mergeToolCallsChunk(tcs)
					}
				}
				// 有的上游把完整消息放在 message 里（非 delta）：
				// 整条并入（role/content/reasoning_content/tool_calls），
				// 与 delta 分支同构。delta 已取过正文（gotAnyContent）则跳过
				// （避免与 delta 路径重复拼接——PR #134 的 latch 语义）。
				if msg, ok := c["message"].(map[string]any); ok && !gotAnyContent {
					mergeMessageFields(msg)
				}
			}
		}
	}
	if validEvents == 0 {
		// 上游返回 200 但没有任何有效数据事件（空流/只有 [DONE]/只有注释行）：
		// 不再合成空 content 的假成功响应，直接报错，由 handler 映射为 502 upstream_parse。
		return nil, errEmptyStream
	}
	if id == "" {
		id = fmt.Sprintf("chatcmpl-%d", time.Now().UnixNano())
	}
	if created == 0 {
		created = float64(time.Now().Unix())
	}
	// reasoningBackfill（issue #135）：整轮没有正文、也没有工具调用时，把思考
	// 原文当正文下发 —— 只看 content 的客户端否则会看到空回复。正常轮次零改动。
	bodyText := content.String()
	if ReasoningFallbackEnabled() && bodyText == "" && len(toolOrder) == 0 && reasoning.Len() > 0 {
		bodyText = reasoning.String()
	}
	message := map[string]any{
		"role":    role,
		"content": bodyText,
	}
	if reasoning.Len() > 0 {
		message["reasoning_content"] = reasoning.String()
	}
	if len(toolOrder) > 0 {
		sort.Ints(toolOrder)
		calls := make([]map[string]any, 0, len(toolOrder))
		for _, idx := range toolOrder {
			calls = append(calls, toolCalls[idx])
		}
		// P1b：流被截断时 tool_call 的 arguments 是残缺 JSON（解析失败），不把脏参数
		// 交给客户端——残留分片会被客户端解析成非法 JSON 卡死会话。截断的两个来源：
		//   - finish_reason=="length"（模型因 max_tokens 提前中止）；
		//   - 上游连接中断（EOF 收尾但未发 data: [DONE]，sawDone=false）。
		// 完整参数原样保留（正例零改动）；空参数（无参工具）不是截断，同样保留。
		// 此前只认 finish_reason=="length"，EOF 截断的 tool_calls 残缺参数被原样下发。
		if finishReason == "length" || !sawDone {
			calls = dropTruncatedToolCalls(calls)
		}
		// 收尾补齐仍为空的 id/type（上游整条流都没给 ID 的形态）。
		for _, call := range calls {
			if v, _ := call["id"].(string); strings.TrimSpace(v) == "" {
				call["id"] = newToolCallID()
			}
			if v, _ := call["type"].(string); strings.TrimSpace(v) == "" {
				call["type"] = "function"
			}
		}
		if len(calls) > 0 {
			message["tool_calls"] = calls
		}
	}
	resp := map[string]any{
		"id":      id,
		"object":  "chat.completion",
		"created": int64(created),
		"model":   model,
		"choices": []any{
			map[string]any{
				"index":         0,
				"message":       message,
				"finish_reason": finishReason,
			},
		},
	}
	if usage != nil {
		// OpenAI 非流式 usage 必含 total_tokens。上游若只发 prompt_tokens +
		// completion_tokens（部分上游末帧缺 total），网关合成补齐——否则严格按
		// schema 校验的客户端收不到 total_tokens。已有 total 或二者缺一不补
		// （不臆造：单边有值无法合成可信的 total）。
		resp["usage"] = ensureUsageTotal(usage)
	}
	if complete != nil {
		*complete = sawDone || sawFinish
	}
	return resp, nil
}

// ensureUsageTotal 在 usage 缺 total_tokens 但 prompt_tokens/completion_tokens 都在时
// 补齐 total = prompt + completion（通过新 map 合并，不修改原上游 map）。
// 任一缺失或已有 total 时原样返回。
func ensureUsageTotal(u map[string]any) map[string]any {
	if _, ok := u["total_tokens"]; ok {
		return u
	}
	pt, pok := num64(u["prompt_tokens"])
	ct, cok := num64(u["completion_tokens"])
	if !pok || !cok {
		return u
	}
	out := make(map[string]any, len(u)+1)
	for k, v := range u {
		out[k] = v
	}
	out["total_tokens"] = pt + ct
	return out
}

// num64 把 JSON number（float64/int64 均可）归一为 float64；非数字返回 ok=false。
//
// 注意与 payload.go 的类型 switch 语义不同：那边是翻译请求别名字段（非数字拒绝
// 整个请求），这边是聚合响应求和（非数字只跳过合成）。防后人合并两处。
func num64(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case int64:
		return float64(n), true
	case int:
		return float64(n), true
	default:
		return 0, false
	}
}

// mergeToolCallDelta 把流式 tool_call 片段合并到累计对象：
// id/type/function.name 直覆盖（后续分片通常缺省），function.arguments 拼接。
func mergeToolCallDelta(merged, delta map[string]any) {
	// id 只认首个非空值：后续空串/不同 id 不覆盖（issue #547）。
	if v, ok := delta["id"].(string); ok && strings.TrimSpace(v) != "" {
		if cur, _ := merged["id"].(string); strings.TrimSpace(cur) == "" {
			merged["id"] = strings.TrimSpace(v)
		}
	}
	if v, ok := delta["type"].(string); ok && strings.TrimSpace(v) != "" {
		if cur, _ := merged["type"].(string); strings.TrimSpace(cur) == "" {
			merged["type"] = strings.TrimSpace(v)
		}
	}
	df, _ := delta["function"].(map[string]any)
	if df == nil {
		return
	}
	mf, _ := merged["function"].(map[string]any)
	if mf == nil {
		mf = map[string]any{}
		merged["function"] = mf
	}
	if v, ok := df["name"].(string); ok && strings.TrimSpace(v) != "" {
		if cur, _ := mf["name"].(string); strings.TrimSpace(cur) == "" {
			mf["name"] = v
		}
	}
	if v, ok := df["arguments"].(string); ok && v != "" {
		if prev, _ := mf["arguments"].(string); prev != "" {
			mf["arguments"] = prev + v
		} else {
			mf["arguments"] = v
		}
	}
}

// stripToolCallNames 收敛流式 tool_calls 的 name 语义为「每个 index 只出现一次」：
// 首片保留 function.name，同一 index 后续分片里的 name 键一律删除（无论上游是
// 空串还是重复非空串）。这是 OpenAI 官方流的真实形态——首帧带 name，后续帧只带
// arguments 片段、不再出现 name 键——因此是累加型与覆盖型客户端的共同祖先行为。
//
// 两类消费模型在该形态下同时正确：
//   - 累加型（官方 WorkBuddy/CodeBuddy `name += tc_function?.name || ""`）：
//     后续分片 name 键缺失 → 追加空串，累积 name 保持唯一，不再拼成 Bash×帧数（issue #82）。
//   - 覆盖型（hawklithm#2 / Grok Build `name ?? state.name` 或 `if (name) state.name = name`）：
//     后续分片 name 键缺失 → 保留已建好的首帧 name，不被空串意外清空。
//     键缺失是比空串更安全的形态：`??` 与 truthy 守卫对缺失键必然保留旧值，
//     而对空串，`??` 会误判为重设并清空工具名。
//
// seen 记录每个 index 是否已发过首片（与 name 是否非空无关）；删除是幂等的。
// 只动 function.name 键，id/type/arguments 原样透传。
func stripToolCallNames(obj map[string]any, seen map[int]bool) {
	choices, _ := obj["choices"].([]any)
	for _, ci := range choices {
		c, _ := ci.(map[string]any)
		if c == nil {
			continue
		}
		delta, _ := c["delta"].(map[string]any)
		if delta == nil {
			continue
		}
		tcs, _ := delta["tool_calls"].([]any)
		for _, tci := range tcs {
			tc, _ := tci.(map[string]any)
			if tc == nil {
				continue
			}
			idx := 0
			if v, ok := tc["index"].(float64); ok {
				idx = int(v)
			}
			if seen[idx] {
				// 已发过首片：删除本分片的 name 键（存在即删，幂等）。
				if fn, _ := tc["function"].(map[string]any); fn != nil {
					delete(fn, "name")
				}
				continue
			}
			// 首现：保留 name 键原样（上游首片通常带非空 name；空 name 也照发，
			// 与 OpenAI 对「首帧无 name」的容忍一致），随后分片统一删除。
			seen[idx] = true
		}
	}
}

// newToolCallID 为缺失/空白工具调用 ID 生成稳定的非空 ID（issue #547）。
// 严格客户端（Codex app-server / T3 Code）要求 call_id 非空，否则中断 turn。
func newToolCallID() string {
	return "call_wb_" + session.NewMessageID()[:16]
}

type streamToolKey struct {
	choice int
	index  int
}

type streamToolState struct {
	id       string
	nameSent bool
}

// normalizeStreamToolCalls 在流式透传前统一 tool_calls 的身份字段（issue #547）：
//   - 首片 id 缺失/空白 → 生成 call_wb_xxx；type 缺失/空白 → function；
//   - 后续分片一律删除 id（上游偶尔带空串，覆盖会抹掉客户端已存的有效 call_id）；
//   - function.name 只在首次出现非空值时保留；首片只有 id 没有 name 时，允许后续
//     分片补上 name（旧实现按「首片即 seen」直接删掉后续 name，会丢工具名）。
func normalizeStreamToolCalls(obj map[string]any, state map[streamToolKey]*streamToolState) {
	choices, _ := obj["choices"].([]any)
	for _, ci := range choices {
		c, _ := ci.(map[string]any)
		if c == nil {
			continue
		}
		choiceIdx := 0
		if v, ok := c["index"].(float64); ok {
			choiceIdx = int(v)
		}
		delta, _ := c["delta"].(map[string]any)
		if delta == nil {
			continue
		}
		tcs, _ := delta["tool_calls"].([]any)
		for _, tci := range tcs {
			tc, _ := tci.(map[string]any)
			if tc == nil {
				continue
			}
			idx := 0
			if v, ok := tc["index"].(float64); ok {
				idx = int(v)
			}
			key := streamToolKey{choice: choiceIdx, index: idx}
			st := state[key]
			fn, _ := tc["function"].(map[string]any)
			if st == nil {
				id, _ := tc["id"].(string)
				if strings.TrimSpace(id) == "" {
					id = newToolCallID()
				}
				tc["id"] = id
				typ, _ := tc["type"].(string)
				if strings.TrimSpace(typ) == "" {
					tc["type"] = "function"
				}
				st = &streamToolState{id: id}
				state[key] = st
				if fn != nil {
					if name, _ := fn["name"].(string); strings.TrimSpace(name) != "" {
						st.nameSent = true
					}
				}
				continue
			}
			delete(tc, "id")
			if fn != nil {
				name, _ := fn["name"].(string)
				if st.nameSent || strings.TrimSpace(name) == "" {
					delete(fn, "name")
				} else {
					st.nameSent = true
				}
			}
		}
	}
}

// normalizeFrame 以 OpenAI 流式规范白名单重建帧：仅保留标准字段，
// 剔除上游噪声（finish_reason:"" → null、空 content/refusal、空 tool_calls 列表、
// 空占位 function_call、顶层未知字段），空 delta 键一律省略，
// usage 缺失 → null，保证任意标准客户端按规范解析。
func normalizeFrame(obj map[string]any) map[string]any {
	out := map[string]any{}
	for _, k := range []string{"id", "object", "created", "model", "system_fingerprint", "service_tier"} {
		if v, ok := obj[k]; ok && v != nil {
			out[k] = v
		}
	}
	if _, ok := out["object"]; !ok {
		out["object"] = "chat.completion.chunk"
	}
	if _, ok := out["id"]; !ok {
		out["id"] = "chatcmpl-wb2api"
	}
	if chs, ok := obj["choices"].([]any); ok {
		nchs := make([]any, 0, len(chs))
		for _, ci := range chs {
			c, ok := ci.(map[string]any)
			if !ok {
				continue
			}
			nc := map[string]any{}
			if idx, ok := c["index"]; ok {
				nc["index"] = idx
			}
			delta := map[string]any{}
			if d, ok := c["delta"].(map[string]any); ok {
				if v, ok := d["role"].(string); ok && v != "" {
					delta["role"] = v
				}
				if v, ok := d["content"].(string); ok && v != "" {
					delta["content"] = v
				}
				if v, ok := d["reasoning_content"].(string); ok && v != "" {
					delta["reasoning_content"] = v
				}
				if v, ok := d["refusal"].(string); ok && v != "" {
					delta["refusal"] = v
				}
				if tcs, ok := d["tool_calls"].([]any); ok && len(tcs) > 0 {
					delta["tool_calls"] = tcs
				}
				if fc, ok := d["function_call"]; ok && fc != nil {
					// 空占位 function_call（name/arguments 全空）视为噪声剔除
					keep := false
					if fcm, ok2 := fc.(map[string]any); ok2 {
						n, _ := fcm["name"].(string)
						a, _ := fcm["arguments"].(string)
						keep = n != "" || a != ""
					} else {
						keep = true
					}
					if keep {
						delta["function_call"] = fc
					}
				}
			}
			nc["delta"] = delta
			if fr, ok := c["finish_reason"].(string); ok && fr != "" {
				nc["finish_reason"] = fr
			} else {
				nc["finish_reason"] = nil
			}
			nchs = append(nchs, nc)
		}
		out["choices"] = nchs
	}
	if u, ok := obj["usage"]; ok {
		out["usage"] = u
	} else {
		out["usage"] = nil
	}
	return out
}

// Stream 透传上游 SSE 到 w（逐帧规范化后 flush），保证至少写一个 [DONE]。
// 调用方必须先设置过 status 200；本函数自设 SSE headers。
// 流式策略：逐帧透传（规范化已剥空 content 噪声），恢复与上游一致的平滑流式。
//
// StreamHint 可为错误帧附上 gateway_hint，认证类错误只发送固定摘要。
func Stream(w http.ResponseWriter, r io.Reader) error {
	return StreamHint(w, r, nil)
}

// StreamHint 遇到明确的请求级拒绝只发一帧错误并终止，其他错误保持原有 [DONE] 收尾，
// 并返回 *Error 供调用方登记失败。hintFn 只接收经脱敏的错误帧。
func StreamHint(w http.ResponseWriter, r io.Reader, hintFn func(string) string) error {
	return StreamWithFirstError(w, r, ChatRetryAfter(r), hintFn, nil)
}

// StreamWithFirstError 允许调用方在首个事件就是明确错误时，直接写入带状态码的
// HTTP 响应。回调返回 true 表示由调用方处理，流不再写入。心跳也算已开流。
func StreamWithFirstError(w http.ResponseWriter, r io.Reader, retryAfter time.Duration, hintFn func(string) string, firstError func(*Error) bool) error {
	return StreamWithUsage(w, r, retryAfter, hintFn, firstError, nil)
}

// StreamWithUsage exposes the last complete usage object seen by the same
// parser that handles multiline frames, the first error and [DONE]. An
// observation is meaningful only if the entire stream succeeds.
func StreamWithUsage(w http.ResponseWriter, r io.Reader, retryAfter time.Duration, hintFn func(string) string, firstError func(*Error) bool, usage *map[string]any) error {
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-cache")
	h.Set("Connection", "keep-alive")
	h.Set("X-Accel-Buffering", "no")
	fl, _ := w.(http.Flusher)

	// toolCallState 跨帧记录 delta.tool_calls 的身份字段（按 choice + tool index），
	// 供逐 chunk 透传时生成/收敛 id、type 与 name（issue #547）。
	toolCallState := map[streamToolKey]*streamToolState{}

	// 同一轮只读一次设置，保留推理回填和收尾帧的顺序。
	// 一旦有正文或工具调用，不再需要额外保存思考全文（issue #135）。
	bufferFinish := ReasoningFallbackEnabled()
	collectReasoning := bufferFinish
	var reasoningBuf strings.Builder

	// 收尾帧缓冲（issue #135 的帧序修正）：一旦出现 finish_reason，后续帧先存着，
	// 循环结束后按「补发正文 → 原收尾帧 → [DONE]」发出。
	//
	// 为什么必须重排：直接转发的话，补发的 content 排在 finish_reason **之后** ——
	// 很多 OpenAI 兼容客户端看到 finish_reason 就停止累积/渲染，那一帧等于没发，
	// 「只看正文的客户端不再空回复」这个修复对它们完全无效。
	var tailBuf strings.Builder
	// 收尾判据（**独立于 ReasoningFallback 开关**，关掉时也要生效）：
	// 上游是否显式发过 data: [DONE]、是否出现过带 finish_reason 的帧。
	// 两者皆无而流已结束 = 中途断掉，不是「模型说完了」。
	sawDone := false
	sawFinish := false
	flushTail := func() error {
		if tailBuf.Len() == 0 {
			return nil
		}
		if _, err := io.WriteString(w, tailBuf.String()); err != nil {
			return err
		}
		if fl != nil {
			fl.Flush()
		}
		tailBuf.Reset()
		return nil
	}

	// firstID 透传流的消息级 id 基准：缓存首个非空上游 id，后续帧缺失/空串时复用
	// （issue #35：同一条 SSE 消息所有帧共用一个真实 id，后台按 id 归并；此前中间帧
	// 一律补 chatcmpl-wb2api 哨兵，造成同流 id 分裂）。全流无真实 id → 才出现哨兵。
	firstID := ""

	// 错误帧和 [DONE] 不走普通帧白名单。错误时不再补发推理或成功收尾帧。
	writeRaw := func(payload string) error {
		if _, werr := io.WriteString(w, "data: "+payload+"\n\n"); werr != nil {
			return werr
		}
		if fl != nil {
			fl.Flush()
		}
		return nil
	}

	// 只有 JSON 对象才计入有效帧，保留非 JSON 文本兼容。
	writeFrame := func(frame chatEvent) (int, error) {
		payload := frame.data
		valid := 0
		if obj := frame.obj; obj != nil {
			if usage != nil {
				if u, ok := obj["usage"].(map[string]any); ok {
					*usage = u
				}
			}
			// reasoningBackfill：记录整轮是否出现正文/工具调用，并累积思考原文。
			// 放在错误帧早退之后 —— 上游错误帧不属于正常内容，不该参与判定。
			if collectReasoning {
				if chs, ok := obj["choices"].([]any); ok {
					for _, ci := range chs {
						c, _ := ci.(map[string]any)
						if c == nil {
							continue
						}
						d, _ := c["delta"].(map[string]any)
						if d == nil {
							continue
						}
						content, _ := d["content"].(string)
						tools, _ := d["tool_calls"].([]any)
						reasoning, _ := d["reasoning_content"].(string)
						if content != "" || len(tools) != 0 || len(reasoning) > maxSSEEvent-reasoningBuf.Len() {
							// 思考原文一直由 delta 转发，过长只取消可选的正文副本。
							collectReasoning = false
							reasoningBuf.Reset()
							break
						}
						reasoningBuf.WriteString(reasoning)
					}
				}
			}
			// 统一 tool_calls 的 id/type/name（首片补全 ID、后续分片不覆盖，issue #547），再规范化透传。
			normalizeStreamToolCalls(obj, toolCallState)
			// id 续传：首帧非空真实 id 缓存；后续帧缺 id / 空 id 一律用缓存值，
			// 有自己 id 的帧保持原样（不同流分裂的帧允许各自 id）。
			if firstID == "" {
				if v, ok := obj["id"].(string); ok && v != "" {
					firstID = v
				}
			} else {
				if v, ok := obj["id"].(string); !ok || v == "" {
					obj["id"] = firstID
				}
			}
			if raw, err := json.Marshal(normalizeFrame(obj)); err == nil {
				payload = string(raw)
			}
			valid = 1
			// 收尾观测：出现过 finish_reason 即算上游正常收了尾（与开关无关）。
			finish := frameHasFinish(obj)
			if finish {
				sawFinish = true
			}
			// 帧序修正：出现 finish_reason 后（含本条）先缓冲，等补发正文后再发。
			// 开关关闭时整段不执行 —— 与改造前逐字节一致。
			if bufferFinish && (tailBuf.Len() != 0 || finish) {
				if len(payload)+len("data: \n\n") <= maxSSEEvent-tailBuf.Len() {
					tailBuf.WriteString("data: ")
					tailBuf.WriteString(payload)
					tailBuf.WriteString("\n\n")
					return valid, nil
				}
				// 上游已给 finish 却迟迟不停。释放有界缓存，之后按原顺序发送。
				bufferFinish, collectReasoning = false, false
				reasoningBuf.Reset()
				if err := flushTail(); err != nil {
					return 0, err
				}
			}
		}
		if _, werr := io.WriteString(w, "data: "+payload+"\n\n"); werr != nil {
			return 0, werr
		}
		if fl != nil {
			fl.Flush()
		}
		return valid, nil
	}

	br := bufio.NewReaderSize(r, 64*1024)
	validFrames := 0
	first := true
	for {
		frame, err := nextSSEFrame(br)
		if err == io.EOF {
			break
		}
		if err == errSSETooLarge || IsTruncatedStreamError(err) {
			if werr := writeRaw(`{"error":{"message":"invalid upstream SSE event","type":"upstream_error","code":"upstream_parse"}}`); werr != nil {
				return werr
			}
			if werr := writeRaw("[DONE]"); werr != nil {
				return werr
			}
			return errTruncatedStream
		}
		if err != nil {
			return err
		}
		if frame.data == "[DONE]" {
			sawDone = true
			break
		}
		if frame.failure != nil {
			frame.applyRetryHeader(retryAfter)
			if first && firstError != nil && firstError(frame.failure) {
				return frame.failure
			}
		}
		first = false
		if frame.comment {
			// 保留心跳，不回传上游注释中可能出现的凭据。
			if _, werr := io.WriteString(w, ": ping\n\n"); werr != nil {
				return werr
			}
			if fl != nil {
				fl.Flush()
			}
			continue
		}
		if frame.failure != nil {
			payload := frame.data
			if frame.failure.RequestRejected() {
				// 上游已明确拒绝，禁止追加建议重试的提示或成功收尾。
				if werr := writeRaw(payload); werr != nil {
					return errors.Join(frame.failure, werr)
				}
				return frame.failure
			}
			if hint := frameGatewayHint(hintFn, payload); hint != "" {
				payload = attachHintToErrorFrame(payload, hint)
			}
			if werr := writeRaw(payload); werr != nil {
				return errors.Join(frame.failure, werr)
			}
			if werr := writeRaw("[DONE]"); werr != nil {
				return errors.Join(frame.failure, werr)
			}
			return frame.failure
		}
		n, werr := writeFrame(frame)
		if werr != nil {
			return werr
		}
		validFrames += n
	}
	// 空流（0 有效帧）：先写一帧 error（绕过 normalizeFrame 原样保留 error 字段），
	// 再补 [DONE] 保证客户端能正常收尾，并返回非 nil error 供调用方记录。
	if validFrames == 0 {
		if err := writeRaw(`{"error":{"message":"upstream stream ended before completion (empty upstream stream)","type":"upstream_error","code":"upstream_parse"}}`); err != nil {
			return err
		}
	}
	// 保证恰好写一个 [DONE]（上游漏发时兜底补上）。
	// reasoningBackfill：整轮无正文、无工具调用，但思考通道有内容 —— 补发一帧
	// 正文，让只看 content 的客户端拿到输出，而不是判成「模型没有输出」。
	// 放在 [DONE] 之前，客户端仍按正常流收尾；开关关闭时这段不执行。
	if collectReasoning && reasoningBuf.Len() > 0 {
		rid := firstID
		if rid == "" {
			rid = "chatcmpl-wb2api"
		}
		chunk := map[string]any{
			"id":      rid,
			"object":  "chat.completion.chunk",
			"created": time.Now().Unix(),
			"choices": []any{map[string]any{
				"index":         0,
				"delta":         map[string]any{"content": reasoningBuf.String()},
				"finish_reason": nil,
			}},
		}
		if raw, merr := json.Marshal(chunk); merr == nil {
			if _, werr := io.WriteString(w, "data: "+string(raw)+"\n\n"); werr != nil {
				return werr
			}
			if fl != nil {
				fl.Flush()
			}
		}
	}
	// 收尾帧（含 finish_reason 与之后的 usage 帧）：补发正文之后才发，
	// 客户端才会把正文算进这一轮。
	if err := flushTail(); err != nil {
		return err
	}
	// 截断判定：转发过有效帧，但上游既没给 finish_reason、也没给 [DONE] 就结束
	// —— 连接中断（流超时 / 限流后直接关 TCP），不是「模型说完了」。
	//
	// 为什么保留 [DONE] 兜底而不换掉它：管理端 responses 转换层依赖 chat 流以
	// [DONE] 收尾来补齐推理事件，去掉会让 /v1/responses 的思考内容显示不全
	// （实测回归过、已回退）。所以收尾契约不动，只在 [DONE] **之前**插一条 error
	// 帧：客户端（NarraFork 等）优先识别 error → 判失败 / 可续跑，不再把半截
	// 回答当成完成；管理端 responses.py 也会把无 choices 的 error 帧转成
	// response.failed。
	//
	// 判据与非流式 Aggregate 同构：那边同样以 !sawDone 认定「未正常收尾」。
	// 空流（validFrames == 0）走上方的 errEmptyStream 分支，不重复判定。
	truncated := validFrames > 0 && !sawDone && !sawFinish
	if truncated {
		if err := writeRaw(`{"error":{"message":"upstream stream ended before completion","type":"upstream_error","code":"upstream_truncated"}}`); err != nil {
			return err
		}
	}
	if err := writeRaw("[DONE]"); err != nil {
		return err
	}
	if validFrames == 0 {
		return errEmptyStream
	}
	if truncated {
		return errTruncatedStream
	}
	return nil
}

// frameHasFinish 判断一帧是否携带收尾信号（choices[].finish_reason 非 null / 非空）。
// 只用于流式帧序重排（issue #135）：收尾帧之后的帧要被缓冲。
func frameHasFinish(obj map[string]any) bool {
	chs, ok := obj["choices"].([]any)
	if !ok {
		return false
	}
	for _, ci := range chs {
		c, _ := ci.(map[string]any)
		if c == nil {
			continue
		}
		switch v := c["finish_reason"].(type) {
		case nil:
			// null = 还在生成
		case string:
			if v != "" {
				return true
			}
		default:
			return true
		}
	}
	return false
}

// frameGatewayHint 取 error 帧的 gateway_hint（hintFn 缺失/异常返回空串 → 不附加）。
func frameGatewayHint(hintFn func(string) string, payload string) string {
	if hintFn == nil {
		return ""
	}
	// panic 隔离：hint 判定是补充功能，任何实现缺陷不得击穿流透传主路径。
	defer func() { _ = recover() }()
	return strings.TrimSpace(hintFn(payload))
}

// attachHintToErrorFrame 在 error 帧的 error 对象上附加 gateway_hint 字段。
// message/code/requestId 等既有键原样保留（只加不改）；非 JSON / 无 error 对象 →
// payload 原样返回（宁可不加 hint 也不破坏原文透传）。
func attachHintToErrorFrame(payload, hint string) string {
	var obj map[string]any
	if json.Unmarshal([]byte(payload), &obj) != nil {
		return payload
	}
	e, ok := obj["error"].(map[string]any)
	if !ok {
		return payload
	}
	e["gateway_hint"] = hint
	out, err := json.Marshal(obj)
	if err != nil {
		return payload
	}
	return string(out)
}
