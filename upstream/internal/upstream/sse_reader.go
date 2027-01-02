package upstream

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"strings"
)

// 限制单行和单事件，不限制正常聊天的帧数。统计读取也必须用同一上限，
// 否则上游不换行时，外层已经把整条异常响应读进了内存。
const maxSSEEvent = 8 << 20

var errSSETooLarge = errors.New("upstream SSE event exceeded size limit")

// ReadSSELine 保留换行，供流式统计和帧解析共用。正常短行只复制一次。
func ReadSSELine(r *bufio.Reader) (string, error) {
	var line strings.Builder
	for {
		part, err := r.ReadSlice('\n')
		if len(part) > maxSSEEvent-line.Len() {
			return "", errSSETooLarge
		}
		if err != bufio.ErrBufferFull && line.Len() == 0 {
			return string(part), err
		}
		line.Write(part)
		if err != bufio.ErrBufferFull {
			return line.String(), err
		}
	}
}

type chatEvent struct {
	data    string
	obj     map[string]any
	failure *Error
	comment bool
}

func decodeFrameObject(data string, obj *map[string]any) bool {
	if json.Unmarshal([]byte(data), obj) == nil {
		return *obj != nil
	}
	// Keep the HTTP compatibility for an unquoted legacy code limited to
	// complete, confirmed error envelopes. Never repair a partial delta.
	if !strings.Contains(data, "11-128") {
		return false
	}
	fixed := quoteLegacyCode(data)
	return fixed != data && HTTPError(http.StatusOK, nil, fixed).RequestRejected() && json.Unmarshal([]byte(fixed), obj) == nil
}

// nextSSEFrame 对两种输出使用同一协议边界。常见单行 JSON 读到即返回，
// 不等下一条心跳。只有未完成的对象才按 SSE 规则合并多行 data。
func nextSSEFrame(r *bufio.Reader) (chatEvent, error) {
	var parts strings.Builder
	namedError := false
	for {
		line, err := ReadSSELine(r)
		if err != nil && err != io.EOF {
			return chatEvent{}, err
		}
		line = strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
		line = strings.TrimPrefix(line, "\uFEFF")
		if line == "" {
			if parts.Len() > 0 {
				var obj map[string]any
				if !decodeFrameObject(parts.String(), &obj) {
					return chatEvent{}, errTruncatedStream
				}
				// 多行 JSON 必须重新编码，不能向下游 data: 行注入裸换行。
				compact, _ := json.Marshal(obj)
				return classifySSEFrame(string(compact), obj, namedError), nil
			}
			if err == io.EOF {
				return chatEvent{}, err
			}
			namedError = false
			continue
		}
		if name, ok := strings.CutPrefix(line, "event:"); ok {
			namedError = strings.TrimSpace(name) == "error"
			continue
		}
		if strings.HasPrefix(line, ":") && parts.Len() == 0 && !namedError {
			return chatEvent{comment: true}, nil
		}
		data, ok := strings.CutPrefix(line, "data:")
		if !ok {
			// 个别上游 HTTP 200 直接返回一行 JSON 业务错误，不能当注释透传。
			if parts.Len() == 0 && strings.HasPrefix(strings.TrimSpace(line), "{") {
				var obj map[string]any
				if decodeFrameObject(line, &obj) {
					if frame := classifySSEFrame(line, obj, namedError); frame.failure != nil {
						return frame, nil
					}
				}
			}
			continue
		}
		data = strings.TrimSpace(data)
		if parts.Len() != 0 {
			if len(data)+1 > maxSSEEvent-parts.Len() {
				return chatEvent{}, errSSETooLarge
			}
			parts.WriteByte('\n')
			parts.WriteString(data)
			continue
		}
		if data == "" {
			continue
		}
		if data == "[DONE]" {
			return chatEvent{data: data}, nil
		}
		var obj map[string]any
		if decodeFrameObject(data, &obj) {
			return classifySSEFrame(data, obj, namedError), nil
		}
		if strings.HasPrefix(data, "{") {
			parts.WriteString(data)
			continue
		}
		if namedError || SafeErrorBody(data) != data {
			return chatEvent{}, errTruncatedStream
		}
		return chatEvent{data: data}, nil
	}
}

// 只检查顶层明确的错误信封，正常 choices（含用户文本和工具参数）绝不参与判定。
func classifySSEFrame(data string, obj map[string]any, namedError bool) chatEvent {
	namedError = namedError || obj["type"] == "error"
	clean := chatEvent{data: data, obj: obj}
	if _, choices := obj["choices"].([]any); !choices {
		if _, usage := obj["usage"].(map[string]any); !usage {
			// 只有心跳或元数据时，不能把空输出登记为聊天成功。
			clean = chatEvent{comment: true}
		}
	}
	hasError := obj["error"] != nil && obj["error"] != false && obj["error"] != ""
	if !namedError && !hasError && obj["code"] == nil && obj["errCode"] == nil && obj["errorCode"] == nil && obj["error_code"] == nil {
		return clean
	}
	choices, _ := obj["choices"].([]any)
	if _, ok := obj["choices"]; ok {
		obj = maps.Clone(obj)
		delete(obj, "choices")
		b, _ := json.Marshal(obj)
		data = string(b)
	}
	if namedError && !hasError {
		obj = map[string]any{"error": obj}
		b, _ := json.Marshal(obj)
		data = string(b)
	}
	signals := responseSignals(http.StatusOK, data)
	// choices 已从对外错误中去除，但混合输出仍不能作为 14003 的独立限流证据。
	if len(choices) != 0 {
		signals.otherCode = true
	}
	ue := signals.httpError(http.StatusOK, nil, data)
	if ue == nil {
		return clean
	}
	if IsAuthFailure(ue.Kind) {
		// 回包和 hintFn 都只能收到固定摘要，不可带原始令牌、认证头或账号标识。
		b, _ := json.Marshal(map[string]any{"error": map[string]string{
			"type": "upstream_error", "code": ue.Kind.String(), "message": ue.Msg,
		}})
		data = string(b)
	} else if ue.RequestRejected() || ue.Kind == ErrModelBusy || SafeErrorBody(data) != data {
		// Model errors carry a public reason and validated retry delay, never
		// identifiers from a previous request or an echoed prompt.
		data = ue.RedactedBody()
	} else if _, nested := obj["error"].(map[string]any); !nested {
		if obj["message"] == nil {
			if msg, ok := obj["error"].(string); ok && msg != "" {
				obj["message"] = msg
			} else {
				obj["message"] = obj["msg"]
			}
		}
		delete(obj, "error")
		b, _ := json.Marshal(map[string]any{"error": obj})
		data = string(b)
	}
	return chatEvent{data: data, failure: ue}
}
