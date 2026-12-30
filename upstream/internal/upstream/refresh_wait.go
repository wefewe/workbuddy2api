package upstream

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
	"unicode/utf8"

	"workbuddy2api/internal/auth"
)

// 与面板共享的只有摘要、等待类型和时间。处理中及写回失败按 RT 保护，
// 仅更换 AT 并不能说明这枚 RT 仍可重放。普通退避则只匹配完整会话。
type refreshWaitRecord struct {
	Version int    `json:"v"`
	Key     string `json:"key"`
	State   string `json:"state"`
	Until   int64  `json:"until"`
	Step    int64  `json:"step"`
}

var (
	errRefreshWaitUnsafe = fmt.Errorf("%w: cannot verify refresh wait", ErrRefreshSuperseded)
	errRotationUnsaved   = fmt.Errorf("%w: could not persist rotated credentials", ErrRefreshSuperseded)
)

func refreshWaitKey(snapshot *auth.Auth, onlyRT bool) string {
	parts := []string{snapshot.UID, snapshot.EnterpriseID, snapshot.NativeRealm(), snapshot.RefreshToken}
	if !onlyRT {
		parts = append(parts, snapshot.AccessToken)
	}
	h := sha256.New()
	var n [4]byte
	for _, part := range parts {
		binary.BigEndian.PutUint32(n[:], uint32(len(part)))
		h.Write(n[:])
		h.Write([]byte(part))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// 不接受重复字段、大小写别名、缺失字段、null 或隐式数值转换。
func parseRefreshWait(raw []byte, now time.Time) (refreshWaitRecord, bool) {
	var r refreshWaitRecord
	if !utf8.Valid(raw) || !json.Valid(raw) {
		return r, false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if token, err := d.Token(); err != nil || token != json.Delim('{') {
		return r, false
	}
	fields := map[string]any{"v": &r.Version, "key": &r.Key, "state": &r.State, "until": &r.Until, "step": &r.Step}
	for d.More() {
		token, err := d.Token()
		name, ok := token.(string)
		dst := fields[name]
		var value json.RawMessage
		if err != nil || !ok || dst == nil || d.Decode(&value) != nil || bytes.Equal(value, []byte("null")) || json.Unmarshal(value, dst) != nil {
			return r, false
		}
		delete(fields, name)
	}
	if len(fields) != 0 || r.Version != 1 || len(r.Key) != 64 || r.Until < 0 || r.Until > now.Add(MaxRetryAfter+time.Second).UnixMilli() {
		return r, false
	}
	for _, c := range r.Key {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return r, false
		}
	}
	switch r.State {
	case "pending", "throttle":
		return r, r.Until > 0 && r.Step == 0
	case "unsaved":
		return r, r.Until == 0 && r.Step == 0
	case "wait", "gateway":
		switch r.Step {
		case 60, 120, 240, 480, 960, 1800:
			return r, r.Until > 0
		}
	}
	return r, false
}

type sharedRefreshWait struct {
	file       *auth.RefreshWaitFile
	previous   time.Duration
	retryAfter time.Duration
	pending    bool
}

func readSharedRefreshWait(path string, snapshot *auth.Auth, now time.Time) (sharedRefreshWait, error) {
	var w sharedRefreshWait
	if path == "" {
		return w, nil
	}
	f, err := auth.OpenRefreshWait(path)
	if err != nil {
		return w, errRefreshWaitUnsafe
	}
	w.file = f
	raw := f.Bytes()
	if raw == nil {
		return w, nil
	}
	r, ok := parseRefreshWait(raw, now)
	if !ok {
		return w, errRefreshWaitUnsafe
	}
	if r.Key != refreshWaitKey(snapshot, r.State == "pending" || r.State == "unsaved") {
		return w, nil
	}
	if r.State == "unsaved" {
		return w, errRotationUnsaved
	}
	wait := time.UnixMilli(r.Until).Sub(now)
	if wait > 0 {
		kind := ErrServer
		switch r.State {
		case "gateway":
			kind = ErrAuthGateway
		case "throttle":
			kind = ErrSoftRate
		}
		return w, cachedRefreshWait(wait, kind)
	}
	if -wait <= refreshBackoffMax {
		w.previous = time.Duration(r.Step) * time.Second
	}
	return w, nil
}

func (w *sharedRefreshWait) write(snapshot *auth.Auth, state string, until int64, step time.Duration) error {
	r := refreshWaitRecord{Version: 1, Key: refreshWaitKey(snapshot, state == "pending" || state == "unsaved"), State: state, Until: until, Step: int64(step / time.Second)}
	raw, err := json.Marshal(r)
	if err != nil || w.file.Replace(raw) != nil {
		return errRefreshWaitUnsafe
	}
	return nil
}

// 发请求前先持久记录，避免进程退出或事后才发现目录无法写入时另一端立即补发。
func (w *sharedRefreshWait) begin(snapshot *auth.Auth) error {
	if w.file == nil {
		return nil
	}
	if err := w.write(snapshot, "pending", time.Now().Add(refreshBackoffMax+time.Millisecond-1).UnixMilli(), 0); err != nil {
		return err
	}
	w.pending = true
	return nil
}

func (w *sharedRefreshWait) finish(snapshot *auth.Auth, now time.Time, result error) error {
	if !w.pending {
		return nil
	}
	if errors.Is(result, errRotationUnsaved) {
		return w.write(snapshot, "unsaved", 0, 0)
	}
	var delay *delayedRefreshError
	if errors.As(result, &delay) && !delay.cached {
		state := "wait"
		var ue *Error
		if errors.As(result, &ue) {
			switch ue.Kind {
			case ErrAuthGateway:
				state = "gateway"
			case ErrSoftRate:
				state = "throttle"
			}
		}
		// 向上取整至毫秒，不能提前结束 Retry-After。
		return w.write(snapshot, state, now.Add(delay.wait+time.Millisecond-1).UnixMilli(), delay.step)
	}
	if w.file.Replace(nil) != nil {
		return errRefreshWaitUnsafe
	}
	return nil
}
