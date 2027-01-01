package upstream

import (
	"encoding/json"
	"errors"
	"strings"
)

var errInvalidToolChoice = errors.New("invalid or unsupported tool_choice")

// ValidateToolChoice 在绑定账号前复用出站转换规则。仅白名单需要读取工具声明。
func ValidateToolChoice(choice any, body []byte) error {
	if choice == nil {
		return nil
	}
	obj := map[string]any{"tool_choice": choice}
	if spec, ok := choice.(map[string]any); ok && choiceType(spec) == "allowed_tools" {
		var request struct {
			Tools []any `json:"tools"`
		}
		if err := json.Unmarshal(body, &request); err != nil {
			return errInvalidToolChoice
		}
		obj["tools"] = request.Tools
	}
	return normalizeToolChoice(obj)
}

func choiceType(choice map[string]any) string {
	kind, _ := choice["type"].(string)
	return strings.ToLower(strings.TrimSpace(kind))
}

// 工具名须可无歧义地表示为字符串，不能与上游保留的选择模式冲突。
func choiceName(raw any) (string, error) {
	choice, ok := raw.(map[string]any)
	kind := choiceType(choice)
	if !ok || (kind != "function" && kind != "tool") {
		return "", errInvalidToolChoice
	}
	name, _ := choice["name"].(string)
	if nested, exists := choice["function"]; exists {
		fn, _ := nested.(map[string]any)
		name, _ = fn["name"].(string)
		if flat, ok := choice["name"]; ok && flat != name {
			return "", errInvalidToolChoice
		}
	}
	name = strings.TrimSpace(name)
	switch strings.ToLower(name) {
	case "", "none", "required", "auto":
		return "", errInvalidToolChoice
	}
	return name, nil
}

// restrictTools 支持 Chat 的嵌套和 Responses 的扁平限制对象。只保留有唯一定义的函数，
// 不借用旧式 functions 或自动选择来补偿缺失的授权。
func restrictTools(obj, choice map[string]any) (string, error) {
	spec := choice
	if nested, exists := choice["allowed_tools"]; exists {
		_, hasMode := choice["mode"]
		_, hasTools := choice["tools"]
		if hasMode || hasTools {
			return "", errInvalidToolChoice
		}
		spec, _ = nested.(map[string]any)
	}
	mode, _ := spec["mode"].(string)
	if _, exists := spec["mode"]; !exists {
		mode = "auto"
	}
	allowed, _ := spec["tools"].([]any)
	if (mode != "auto" && mode != "required") || len(allowed) == 0 {
		return "", errInvalidToolChoice
	}
	names := make(map[string]bool, len(allowed))
	for _, item := range allowed {
		name, err := choiceName(item)
		if err != nil {
			return "", err
		}
		names[name] = false
	}
	tools, _ := obj["tools"].([]any)
	selected := make([]any, 0, len(names))
	for _, raw := range tools {
		tool, _ := raw.(map[string]any)
		if tool["type"] != "function" {
			continue
		}
		fn, _ := tool["function"].(map[string]any)
		name, _ := fn["name"].(string)
		if seen, ok := names[name]; ok {
			if seen {
				return "", errors.New("allowed_tools contains an ambiguous function")
			}
			names[name] = true
			selected = append(selected, tool)
		}
	}
	if len(selected) != len(names) {
		return "", errors.New("allowed_tools references an undeclared function")
	}
	obj["tools"] = selected
	delete(obj, "functions")
	delete(obj, "function_call")
	return mode, nil
}

// normalizeToolChoice 上游只收字符串。无法等价表达的对象不能静默退化成 auto。
func normalizeToolChoice(obj map[string]any) error {
	var mode string
	switch choice := obj["tool_choice"].(type) {
	case nil:
		delete(obj, "tool_choice")
		return nil
	case string:
		mode = strings.TrimSpace(choice)
		if mode == "" {
			return errInvalidToolChoice
		}
	case map[string]any:
		if v, exists := choice["disable_parallel_tool_use"]; exists {
			disable, ok := v.(bool)
			if !ok {
				return errInvalidToolChoice
			}
			if disable {
				obj["parallel_tool_calls"] = false
			}
		}
		mode = choiceType(choice)
		var err error
		switch mode {
		case "none", "auto", "required":
		case "any":
			mode = "required"
		case "function", "tool":
			mode, err = choiceName(choice)
		case "allowed_tools":
			mode, err = restrictTools(obj, choice)
		default:
			return errInvalidToolChoice
		}
		if err != nil {
			return err
		}
	default:
		return errInvalidToolChoice
	}
	if strings.EqualFold(mode, "none") {
		delete(obj, "tool_choice")
		delete(obj, "tools")
		delete(obj, "functions")
		delete(obj, "function_call")
	} else {
		obj["tool_choice"] = mode
	}
	return nil
}
