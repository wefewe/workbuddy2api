package server

import (
	"net/http"
	"strings"
	"sync"
	"time"

	"workbuddy2api/internal/upstream"
)

// #617：模型容量不足的等待只属于该版本的这个模型。同一个网关里的其他账号
// 不能把等待缩短或跳过。只记截止时间，不留上次请求的账号、原文或请求 ID。
type busyModel struct{ realm, model string }

type modelBackoff struct {
	mu    sync.Mutex
	until map[busyModel]time.Time
}

const maxBusyModels = 1024

// 只记上游明确给出的等待。并发响应可能乱序，短等待不能覆盖尚未结束的长等待。
// 不让客户端控制的模型名无界占用内存，或挤掉其他仍有效的等待。
func (b *modelBackoff) wait(key busyModel, delay time.Duration, now time.Time) time.Duration {
	if delay < 0 || delay > upstream.MaxRetryAfter {
		delay = 0
	}
	if (key.realm != "cn" && key.realm != "global") || key.model == "" || len(key.model) > 512 {
		return delay
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if until, ok := b.until[key]; ok {
		if remaining := until.Sub(now); remaining > 0 && remaining >= delay {
			return min(remaining, upstream.MaxRetryAfter)
		}
		delete(b.until, key)
	}
	if delay == 0 {
		return 0
	}
	if len(b.until) >= maxBusyModels {
		for k, until := range b.until {
			if !until.After(now) {
				delete(b.until, k)
			}
		}
		if len(b.until) >= maxBusyModels {
			return delay
		}
	}
	if b.until == nil {
		b.until = make(map[busyModel]time.Time)
	}
	key.model = strings.Clone(key.model)
	b.until[key] = now.Add(delay)
	return delay
}

// ue 为空时在选号后、查询余额或派发前检查。已开流的错误由 StreamHint 发送，
// 这里只记录等待和真实的统计状态码。模型繁忙时保留已有会话绑定。
func (h *Handler) modelBusy(w http.ResponseWriter, st *chatStat, realm, model string, ue *upstream.Error) bool {
	var delay time.Duration
	if ue != nil {
		if ue.Kind != upstream.ErrModelBusy {
			return false
		}
		delay = ue.RetryAfter
	}
	wait := h.busyModels.wait(busyModel{realm, model}, delay, time.Now())
	if wait == 0 && ue == nil {
		return false
	}
	writeModelBusy(w, st, wait)
	return true
}

func writeModelBusy(w http.ResponseWriter, st *chatStat, wait time.Duration) {
	st.status = http.StatusTooManyRequests
	if w != nil {
		detail := map[string]any{
			"type": "api_error", "code": "rate_limit_exceeded", "reason": upstream.ErrModelBusy.String(),
			"message":      "14003: The upstream model is busy. Please wait before retrying.",
			"gateway_hint": upstream.GatewayHint(upstream.ErrModelBusy, "", upstream.HintContext{}),
		}
		if wait > 0 {
			setRetryAfter(w, wait)
			detail["retry_after"] = int64((wait-1)/time.Second) + 1
		}
		writeJSON(w, st.status, map[string]any{"error": detail})
	}
}
