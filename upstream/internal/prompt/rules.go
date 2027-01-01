package prompt

import (
	"fmt"
	"maps"
	"strings"
	"sync/atomic"
	"unicode"
	"unicode/utf8"
)

// A missing rule inherits the global prompt. An explicit passthrough opts out.
type Rule struct {
	Mode string `json:"mode"`
	Text string `json:"text,omitempty"`
}

type Rules map[string]Rule

func (rules Rules) Validate() error {
	if len(rules) > 256 {
		return fmt.Errorf("prompt.models: at most 256 rules")
	}
	size := 0
	for id, r := range rules {
		if len(id) == 0 || len(id) > 256 || !utf8.ValidString(id) ||
			strings.IndexFunc(id, unicode.IsControl) >= 0 || strings.IndexFunc(id, unicode.IsSpace) >= 0 {
			return fmt.Errorf("prompt.models: invalid model ID")
		}
		switch r.Mode {
		case "passthrough":
			if r.Text != "" {
				return fmt.Errorf("prompt.models: passthrough does not take text")
			}
		case "append", "custom":
			if strings.TrimSpace(r.Text) == "" || len(r.Text) > 65536 || !utf8.ValidString(r.Text) || strings.ContainsRune(r.Text, 0) {
				return fmt.Errorf("prompt.models: expected 1..65536 bytes of text")
			}
		default:
			return fmt.Errorf("prompt.models: unsupported mode")
		}
		size += len(r.Text)
	}
	if size > 1048576 {
		return fmt.Errorf("prompt.models: total text exceeds 1 MiB")
	}
	return nil
}

// Global and per-model settings are published together. A request resolves
// once, before retries, even when both settings change in the same save.
type snapshot struct {
	global Rule
	models Rules
}

type ModelRules struct {
	current      atomic.Pointer[snapshot]
	reloadFailed atomic.Bool
}

func (m *ModelRules) Store(mode, text string, rules Rules) {
	// 只在更新时复制。调用方随后重用 map 不会改变已发布的规则，也不会与请求并发读写。
	m.current.Store(&snapshot{global: Rule{Mode: mode, Text: text}, models: maps.Clone(rules)})
}

// ReloadFailed 仅暴露上一次重载是否失败，不向状态接口传递路径或正文。
func (m *ModelRules) ReloadFailed() bool {
	return m != nil && m.reloadFailed.Load()
}

func (m *ModelRules) SetReloadFailed(failed bool) {
	m.reloadFailed.Store(failed)
}

func (m *ModelRules) Resolve(requested, bare, mode, text string) (string, string) {
	if m != nil {
		if snapshot := m.current.Load(); snapshot != nil {
			rule, ok := snapshot.models[requested]
			if !ok {
				rule, ok = snapshot.models[bare]
			}
			if !ok {
				rule = snapshot.global
			}
			return rule.Mode, rule.Text
		}
	}
	return mode, text
}
