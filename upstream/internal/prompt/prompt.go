// Package prompt 提供网关自有系统提示词：文件加载 + 中性兜底提示词。
//
// 背景：客户端（Claude Code/Codex 等 CLI）在 system prompt 注入固定模板句，
// 上游内容审核按逐字精确匹配误杀合法流量（issue #36/PR39 的 11128）。
// 方案：网关在出站前用自有系统提示词替换客户端 system/developer 消息，
// 从源头消灭 system 来源的指纹误报（用户/assistant 消息里的指纹串仍由
// internal/upstream/sanitize.go 清洗，两层叠加、互不替代）。
//
// 不再内置任何人设文本（issue #498）：custom/append 模式的提示词一律由使用者
// 通过 prompt.file 提供；file 留空时只回落到中性兜底 Degraded，且该常量极短，
// 不会给每条请求打上新的、比客户端原文更独特的指纹。
package prompt

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"
)

// Degraded 降级提示词：误报处理用，刻意极简中性。
//
// 触发场景：passthrough 模式下请求被上游内容策略拦截（HTTP 400 + 审核文案），
// 判定为指纹误报后换最小中性提示词重试一次。非对抗框架——只用于绕开
// system 来源的误报，不改变用户指令的合法性语义。
//
// custom/append 模式未配置 prompt.file 时也回落到这段文本（issue #498：
// 以前回落到内置的 15 KB 人设，既不中性、又随二进制分发）。
const Degraded = "You are a helpful assistant. Respond in the user's language, follow the user's instructions, and be direct and concise."

const maxPromptBytes = 1 << 20

// Load 按 mode 与 file 加载系统提示词文本。
//   - file 非空 → 读文件（不存在/读失败返回 error，调用方 fail fast）；
//   - file 空 → 返回中性兜底 Degraded（不再有内置人设文本，issue #498）。
//
// mode 在此仅做透传记录（实际 custom/passthrough 路由由调用方决定），
// Load 只负责"拿到一段提示词文本"，不关心路由语义。
func Load(mode, file string) (string, error) {
	if strings.TrimSpace(file) == "" {
		return Degraded, nil
	}
	// ConfigMap 等部署会把路径链接到实际的文本文件。允许这类路径，
	// 但必须在打开前、打开后与读完时均为同一个普通文件。
	before, err := os.Stat(file)
	if err != nil {
		return "", fmt.Errorf("prompt file %s: %w", file, err)
	}
	if !before.Mode().IsRegular() || before.Size() <= 0 || before.Size() > maxPromptBytes {
		return "", fmt.Errorf("prompt file %s: expected a non-empty regular file up to 1 MiB", file)
	}
	f, err := os.OpenFile(file, promptReadFlags, 0)
	if err != nil {
		return "", fmt.Errorf("prompt file %s: %w", file, err)
	}
	defer f.Close()
	unchanged := func(info os.FileInfo) bool {
		return info.Mode().IsRegular() && os.SameFile(before, info) &&
			info.Size() == before.Size() && info.ModTime().Equal(before.ModTime())
	}
	if actual, err := f.Stat(); err != nil || !unchanged(actual) {
		return "", fmt.Errorf("prompt file %s: changed while opening", file)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxPromptBytes+1))
	if err != nil {
		return "", fmt.Errorf("prompt file %s: %w", file, err)
	}
	if after, err := os.Stat(file); err != nil || !unchanged(after) || int64(len(raw)) != before.Size() {
		return "", fmt.Errorf("prompt file %s: changed while reading", file)
	}
	if !utf8.Valid(raw) || bytes.IndexByte(raw, 0) >= 0 || len(bytes.TrimSpace(bytes.TrimPrefix(raw, []byte("\ufeff")))) == 0 {
		return "", fmt.Errorf("prompt file %s: expected non-blank UTF-8 text without NUL", file)
	}
	return string(raw), nil
}

// Append 解析 OpenAI 请求体并在"开头连续 system/developer 块"之后插入一条
// 网关自有 system 提示词（issue #129 append 模式）：
//   - 开头连续块 = 从 messages[0] 起向后 role 为 system/developer（精确字符串
//     匹配，与 Rewrite 删除口径一致）的消息；遇第一条非 system/developer
//     消息（含非 map 消息、无 role 消息）即停；
//   - 插入点 = 连续块末尾之后（块长 0 时即 messages 最前）；
//   - 所有既有消息（含开头块、中途 system、user/assistant/tool）逐字不动
//     ——客户端项目规范/工具约定与网关提示词并用。
//
// 守卫与 Rewrite 逐条一致：空 body / 空 systemPrompt / 坏 JSON → 原样返回
// （绝不失败）；无 messages 字段 → messages=[网关 system]，其余字段原样。
//
// 边界判定须显式同时匹配 system 与 developer：归一（developer→system）在
// 下游 prepareBody 的 normalizeRoles，Append 执行时开头块里的 developer
// 还是 developer。网关消息角色用 system 而非 developer——上游 role 白名单
// 不含 developer，插 developer 等于制造一次必然归一与多余的 11128 风险窗口。
func Append(body []byte, systemPrompt string) []byte {
	if len(body) == 0 || systemPrompt == "" {
		return body
	}
	var obj map[string]any
	if err := json.Unmarshal(body, &obj); err != nil {
		return body
	}
	msgs, ok := obj["messages"].([]any)
	if !ok {
		// 无 messages 字段或类型不符 → 插入单条 system 后原样保留其余字段。
		obj["messages"] = []any{map[string]any{"role": "system", "content": systemPrompt}}
		if out, err := json.Marshal(obj); err == nil {
			return out
		}
		return body
	}
	// 扫描开头连续 system/developer 块，遇第一条非 system/developer 即停。
	insertAt := 0
	for _, m := range msgs {
		mm, ok := m.(map[string]any)
		if !ok {
			break
		}
		role, _ := mm["role"].(string)
		if role != "system" && role != "developer" {
			break
		}
		insertAt++
	}
	gw := map[string]any{"role": "system", "content": systemPrompt}
	// 已有消息逐字不动：只在插入点拼接，不重排、不改写任何元素。
	rewritten := make([]any, 0, len(msgs)+1)
	rewritten = append(rewritten, msgs[:insertAt]...)
	rewritten = append(rewritten, gw)
	rewritten = append(rewritten, msgs[insertAt:]...)
	obj["messages"] = rewritten
	out, err := json.Marshal(obj)
	if err != nil {
		return body
	}
	return out
}

// Rewrite 解析 OpenAI 请求体并替换系统提示词：
//   - 删除 messages 中所有 role 为 system/developer 的消息；
//   - 在 messages 头部插入一条 {"role":"system","content":systemPrompt}；
//   - 其余字段与 user/assistant/tool 消息逐字不动。
//
// 解析失败 → 原样返回（绝不失败）：Rewrite 是出站改写的关键路径，
// 任何解析错误都不应阻塞请求转发，让上游按其原始语义处理。
func Rewrite(body []byte, systemPrompt string) []byte {
	if len(body) == 0 || systemPrompt == "" {
		return body
	}
	var obj map[string]any
	if err := json.Unmarshal(body, &obj); err != nil {
		return body
	}
	msgs, ok := obj["messages"].([]any)
	if !ok {
		// 无 messages 字段或类型不符 → 插入单条 system 后原样保留其余字段。
		obj["messages"] = []any{map[string]any{"role": "system", "content": systemPrompt}}
		if out, err := json.Marshal(obj); err == nil {
			return out
		}
		return body
	}
	// 过滤掉所有 system/developer 消息，保留 user/assistant/tool 及其他角色。
	kept := make([]any, 0, len(msgs)+1)
	for _, m := range msgs {
		mm, ok := m.(map[string]any)
		if !ok {
			kept = append(kept, m)
			continue
		}
		role, _ := mm["role"].(string)
		if role == "system" || role == "developer" {
			continue
		}
		kept = append(kept, m)
	}
	// 头部插入单条 system 消息（prepend 避免整体重排语义）。
	rewritten := append(
		[]any{map[string]any{"role": "system", "content": systemPrompt}},
		kept...,
	)
	obj["messages"] = rewritten
	out, err := json.Marshal(obj)
	if err != nil {
		return body
	}
	return out
}

// MoveSystemToUser 把 system/developer 消息的文本搬进首条 user 消息，system 换成
// 最小中性提示词（Degraded）。
//
// 用途（11128 渠道校验）：上游按 system 通道内容做校验，同一段文本放进 user 通道
// 可以通过。请求本身可能完全合法（例如带人格设定的系统提示词），所以给调用方一次
// **请求级**重试机会，而不是把账号判成故障。文本一字不改，只换承载通道。
//
// 保守返回 (nil,false)：无 system/developer 文本、没有 user 消息、或首条 user 的
// content 不是纯文本（数组/多模态）时，调用方按原错误处理。
func MoveSystemToUser(body []byte) ([]byte, bool) {
	if len(body) == 0 {
		return nil, false
	}
	var obj map[string]any
	if err := json.Unmarshal(body, &obj); err != nil {
		return nil, false
	}
	msgs, ok := obj["messages"].([]any)
	if !ok || len(msgs) == 0 {
		return nil, false
	}
	var sysTexts []string
	firstUser := -1
	for i, m := range msgs {
		mm, ok := m.(map[string]any)
		if !ok {
			continue
		}
		role, _ := mm["role"].(string)
		switch role {
		case "system", "developer":
			switch content := mm["content"].(type) {
			case string:
				if content != "" {
					sysTexts = append(sysTexts, content)
				}
			case []any:
				// system 也可能是 content parts 数组（部分客户端把 system 写成
				// `[{type:"text"...}]`）：只取 text part，其它 part 忽略。
				for _, part := range content {
					pm, ok := part.(map[string]any)
					if !ok || pm["type"] != "text" {
						continue
					}
					if text, ok := pm["text"].(string); ok && text != "" {
						sysTexts = append(sysTexts, text)
					}
				}
			}
		case "user":
			if firstUser < 0 {
				firstUser = i
			}
		}
	}
	if len(sysTexts) == 0 || firstUser < 0 {
		return nil, false
	}
	um, ok := msgs[firstUser].(map[string]any)
	if !ok {
		return nil, false
	}
	// system 文本放前、user 原有内容放后：语义顺序不变（设定先于用户输入）。
	//
	// 两种 content 形态都要支持（issue #479）：
	//   - 字符串：直接拼在前面（原有行为）；
	//   - 数组：Codex / 多模态客户端的 user content 是 `[{type:"text"...}, {type:"image_url"...}]`，
	//     以前这里 `.(string)` 失败就整条放弃——于是 11128 的请求级抢救对这些请求
	//     从来不生效，只能把 400 原样透给客户端。现在把 system 文本作为**第一个
	//     text part** 插到数组最前，其余 part（含图片）逐字不动。
	//   - 其它类型（nil / 数字等）：仍保守放弃，不猜结构。
	sysText := strings.Join(sysTexts, "\n\n")
	var moved any
	switch content := um["content"].(type) {
	case string:
		moved = sysText + "\n\n" + content
	case []any:
		parts := make([]any, 0, len(content)+1)
		parts = append(parts, map[string]any{"type": "text", "text": sysText})
		parts = append(parts, content...)
		moved = parts
	default:
		return nil, false
	}
	rewritten := make([]any, 0, len(msgs)-len(sysTexts)+1)
	rewritten = append(rewritten, map[string]any{"role": "system", "content": Degraded})
	for i, m := range msgs {
		mm, ok := m.(map[string]any)
		if !ok {
			rewritten = append(rewritten, m)
			continue
		}
		role, _ := mm["role"].(string)
		if role == "system" || role == "developer" {
			continue
		}
		if i == firstUser {
			mm["content"] = moved
		}
		rewritten = append(rewritten, mm)
	}
	obj["messages"] = rewritten
	out, err := json.Marshal(obj)
	if err != nil {
		return nil, false
	}
	return out, true
}
