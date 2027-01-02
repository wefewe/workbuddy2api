// videos.go 视频生成网关：把上游 /v2/videos/* 异步任务包装成 OpenAI 风格接口。
//
// 任务只对提交它的账号可见，因此进程内台账绑定提交账号与查询账号。提交不扣费，
// completed 时按 usage.credit 只记一次账；重启后可通过有界探测重新收养任务。
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"workbuddy2api/internal/auth"
	"workbuddy2api/internal/logfmt"
	"workbuddy2api/internal/pool"
	"workbuddy2api/internal/upstream"
)

const (
	defaultVideoModel = "cn:minimax-video-h3"
	videoAttempts     = 3
	videoWaitDefault  = 15 * time.Minute
	videoWaitMax      = 30 * time.Minute
	videoTaskTTL      = 12 * time.Hour
	videoTaskMax      = 2048
	videoMaxBody      = 16 << 20
)

var videoPollInterval = 5 * time.Second

const (
	videoTaskMinPoll      = 3 * time.Second
	videoRateLimitBackoff = 30 * time.Second
)

type videoTaskOwner struct {
	scope   pool.ReplyScope
	UID     string
	Realm   string
	Model   string
	Created time.Time
	Charged bool

	Credit   float64
	Tokens   int64
	Duration int64
	Size     string
	HasUsage bool

	State    upstream.VideoTaskState
	HasState bool
	StateAt  time.Time

	LastQueryAt  time.Time
	LimitedUntil time.Time
}

type videoTaskResult struct {
	Credit   float64
	Tokens   int64
	Duration int64
	Size     string
}

type videoTaskStore struct {
	mu      sync.Mutex
	m       map[string]*videoTaskOwner
	flights map[string]*videoFlight
}

func newVideoTaskStore() *videoTaskStore {
	return &videoTaskStore{m: map[string]*videoTaskOwner{}, flights: map[string]*videoFlight{}}
}

func (s *videoTaskStore) put(id, uid, realm, model string, scope ...pool.ReplyScope) {
	if s == nil || id == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[id] = &videoTaskOwner{UID: uid, Realm: realm, Model: model, Created: time.Now()}
	if len(scope) > 0 {
		s.m[id].scope = scope[0]
	}
	s.gcLocked()
}

func (s *videoTaskStore) get(id string) (videoTaskOwner, bool) {
	if s == nil {
		return videoTaskOwner{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	o, ok := s.m[id]
	if !ok {
		return videoTaskOwner{}, false
	}
	return *o, true
}

// adopt 只补台账缺失。已完成任务按“重启前大概已记账”处理，避免重复计费。
func (s *videoTaskStore) adopt(id, uid, realm, model string, charged bool, scope ...pool.ReplyScope) {
	if s == nil || id == "" || uid == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.m[id]; ok {
		return
	}
	s.m[id] = &videoTaskOwner{UID: uid, Realm: realm, Model: model, Created: time.Now(), Charged: charged}
	if len(scope) > 0 {
		s.m[id].scope = scope[0]
	}
	s.gcLocked()
}

func (s *videoTaskStore) claimCharge(id string) bool {
	if s == nil {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	o, ok := s.m[id]
	if !ok {
		return true
	}
	if o.Charged {
		return false
	}
	o.Charged = true
	return true
}

func (s *videoTaskStore) noteResult(id string, st upstream.VideoTaskState) {
	if s == nil || id == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	o, ok := s.m[id]
	if !ok {
		return
	}
	if st.Credit > 0 || st.Tokens > 0 || st.Duration > 0 {
		o.Credit, o.Tokens, o.Duration, o.HasUsage = st.Credit, st.Tokens, st.Duration, true
	}
	if st.Size != "" {
		o.Size = st.Size
	}
}

func (s *videoTaskStore) result(id string) (videoTaskResult, bool) {
	if s == nil || id == "" {
		return videoTaskResult{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	o, ok := s.m[id]
	if !ok || (!o.HasUsage && o.Size == "") {
		return videoTaskResult{}, false
	}
	return videoTaskResult{Credit: o.Credit, Tokens: o.Tokens, Duration: o.Duration, Size: o.Size}, true
}

func (s *videoTaskStore) markQuery(id string) {
	if s == nil || id == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if o, ok := s.m[id]; ok {
		o.LastQueryAt = time.Now()
	}
}

func (s *videoTaskStore) pollWait(id string) time.Duration {
	if s == nil || id == "" {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	o, ok := s.m[id]
	if !ok {
		return 0
	}
	now := time.Now()
	if o.LimitedUntil.After(now) {
		return o.LimitedUntil.Sub(now)
	}
	if !o.LastQueryAt.IsZero() {
		if d := videoTaskMinPoll - now.Sub(o.LastQueryAt); d > 0 {
			return d
		}
	}
	return 0
}

func (s *videoTaskStore) noteLimited(id string, d time.Duration) {
	if s == nil || id == "" || d <= 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if o, ok := s.m[id]; ok {
		if until := time.Now().Add(d); until.After(o.LimitedUntil) {
			o.LimitedUntil = until
		}
	}
}

func (s *videoTaskStore) noteState(id string, st upstream.VideoTaskState) {
	if s == nil || id == "" || st.Status == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if o, ok := s.m[id]; ok {
		o.State, o.HasState, o.StateAt = st, true, time.Now()
	}
}

func (s *videoTaskStore) cachedState(id string) (upstream.VideoTaskState, time.Time, bool) {
	if s == nil || id == "" {
		return upstream.VideoTaskState{}, time.Time{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	o, ok := s.m[id]
	if !ok || !o.HasState {
		return upstream.VideoTaskState{}, time.Time{}, false
	}
	return o.State, o.StateAt, true
}

type videoFlight struct {
	done  chan struct{}
	state upstream.VideoTaskState
	uid   string
	nick  string
	err   error
}

// pollShared 合并并发同一任务查询，避免密集轮询触发上游 429。
func (s *videoTaskStore) pollShared(id string, fn func() (upstream.VideoTaskState, string, string, error)) (upstream.VideoTaskState, string, string, error) {
	return s.pollSharedContext(context.Background(), id, fn)
}

func (s *videoTaskStore) pollSharedContext(ctx context.Context, id string, fn func() (upstream.VideoTaskState, string, string, error)) (upstream.VideoTaskState, string, string, error) {
	if s == nil {
		return fn()
	}
	s.mu.Lock()
	if s.flights == nil {
		s.flights = map[string]*videoFlight{}
	}
	if f, ok := s.flights[id]; ok {
		s.mu.Unlock()
		select {
		case <-f.done:
			return f.state, f.uid, f.nick, f.err
		case <-ctx.Done():
			return upstream.VideoTaskState{}, "", "", ctx.Err()
		}
	}
	f := &videoFlight{done: make(chan struct{})}
	s.flights[id] = f
	s.mu.Unlock()

	func() {
		defer func() {
			if r := recover(); r != nil {
				f.err = fmt.Errorf("video poll panic: %v", r)
			}
			s.mu.Lock()
			delete(s.flights, id)
			s.mu.Unlock()
			close(f.done)
		}()
		f.state, f.uid, f.nick, f.err = fn()
	}()
	return f.state, f.uid, f.nick, f.err
}

func (s *videoTaskStore) gcLocked() {
	if len(s.m) <= videoTaskMax {
		cut := time.Now().Add(-videoTaskTTL)
		for id, o := range s.m {
			if o.Created.Before(cut) {
				delete(s.m, id)
			}
		}
		return
	}
	type pair struct {
		id string
		at time.Time
	}
	all := make([]pair, 0, len(s.m))
	for id, o := range s.m {
		all = append(all, pair{id, o.Created})
	}
	for i := 1; i < len(all); i++ {
		for j := i; j > 0 && all[j].at.Before(all[j-1].at); j-- {
			all[j], all[j-1] = all[j-1], all[j]
		}
	}
	drop := len(all) - videoTaskMax*3/4
	for i := 0; i < drop; i++ {
		delete(s.m, all[i].id)
	}
}

func (h *Handler) generationModel(realm, bare string) (upstream.ModelInfo, bool) {
	if h.cfg.Upstream == nil {
		return upstream.ModelInfo{}, false
	}
	for _, mi := range h.cfg.Upstream.GenerationModels(realm) {
		if mi.ID == bare {
			return mi, true
		}
	}
	return upstream.ModelInfo{}, false
}

func (h *Handler) firstAllowedGenerationVideo() (string, string, bool) {
	if !h.modelAllowlist || h.cfg.Upstream == nil {
		return "", "", false
	}
	realms := []string{"cn"}
	if h.cfg.GlobalEnabled {
		realms = append(realms, "global")
	}
	for _, realm := range realms {
		for _, mi := range h.cfg.Upstream.GenerationModels(realm) {
			if mi.GenerationKind != "video" || h.hiddenModel(realm, mi.ID) || !h.allowedModel(realm, mi.ID) {
				continue
			}
			return realm, mi.ID, true
		}
	}
	return "", "", false
}

func (h *Handler) videoModel(model string) (string, string, error) {
	named := strings.TrimSpace(model) != ""
	if !named {
		model = defaultVideoModel
	}
	realm, bare := resolveModel(model)
	if !h.allowedModel(realm, bare) {
		if named {
			return "", "", errors.New("model is not in the gateway allowlist, try another model")
		}
		fr, fb, ok := h.firstAllowedGenerationVideo()
		if !ok {
			return "", "", errors.New("model is not in the gateway allowlist, try another model")
		}
		realm, bare = fr, fb
	}
	if h.hiddenModel(realm, bare) {
		return "", "", errors.New("model is hidden by gateway configuration, try another model")
	}
	if mi, ok := h.generationModel(realm, bare); ok && mi.GenerationKind != "video" {
		return "", "", fmt.Errorf("%s 不是视频模型（kind=%s）；视频模型：cn:minimax-video-h3 / cn:kling-video-v3", bare, mi.GenerationKind)
	}
	return realm, bare, nil
}

// videos 提交出视频任务：POST /v1/videos 与 POST /v1/videos/generations。
func (h *Handler) videos(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	raw, err := io.ReadAll(io.LimitReader(r.Body, videoMaxBody+1))
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request", "read body: "+err.Error())
		return
	}
	if len(raw) > videoMaxBody {
		writeOpenAIError(w, http.StatusRequestEntityTooLarge, "invalid_request", "视频请求体超过 16 MiB 上限")
		return
	}
	req, err := videoRequest(raw)
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	prompt, _ := req["prompt"].(string)
	if strings.TrimSpace(prompt) == "" {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request",
			`prompt is required（例：{"model":"`+defaultVideoModel+`","prompt":"一只猫在草地上奔跑","seconds":4}）`)
		return
	}
	model, _ := req["model"].(string)
	realm, bare, err := h.videoModel(model)
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "model_unavailable", err.Error())
		return
	}

	syncWait, waitSet := h.videoWait(req)
	body, err := videoUpstreamBody(req, bare)
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	out, err := json.Marshal(body)
	if err != nil {
		writeOpenAIError(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}

	st := &chatStat{start: start, model: bare, mode: "video", toks: -1}
	defer st.done()
	inferenceCtx, direct := upstream.PinInferenceRoute(r.Context())
	tried := map[string]bool{}
	var guard creditChecks
	var lastErr error
	single := h.cfg.Pool.FixedAccountsEnabled()
	for attempt := 0; attempt < videoAttempts; attempt++ {
		if r.Context().Err() != nil {
			lastErr = r.Context().Err()
			st.status = 499
			break
		}
		a := h.cfg.Pool.PickExcludingForRealm(tried, bare, realm)
		if a == nil {
			break
		}
		if h.modelBusy(w, st, realm, bare, nil) {
			return
		}
		tried[a.UID] = true
		var data []byte
		var origin dispatchIdentity
		if !guard.submit(r.Context(), h, a, false, bare, func() {
			origin = captureIdentity(a)
			st.uid, st.nick, st.line = a.UID, a.Nickname, a.ProxyName
			if direct {
				st.line = upstream.DirectRouteName
			}

			data, err = h.cfg.Upstream.VideoGenerationsContext(inferenceCtx, a, json.RawMessage(out))
		}) {
			if single || h.cfg.Pool.FixedAccountsEnabled() || !guard.more(r.Context()) {
				break
			}
			attempt-- // No submission was attempted.
			continue
		}
		if err != nil {
			lastErr = err
			var ue *upstream.Error
			if errors.As(err, &ue) {
				if h.modelBusy(w, st, realm, bare, ue) {
					return
				}
				if status := h.rejectMediaRequest(w, a, bare, ue, origin); status != 0 {
					st.status = status
					return
				}
			}
			log.Printf("videos %s model=%s attempt=%d: %T", logfmt.Label(a.UID, a.Nickname), bare, attempt+1, err)
			if single || direct || a.ProxyName != "" || h.cfg.Pool.FixedAccountsEnabled() || (ue != nil && ue.Status >= 200 && ue.Status < 300) {
				break
			}
			continue
		}

		taskID, taskStatus := upstream.ParseVideoSubmit(data)
		if taskID == "" {
			lastErr = errors.New("上游提交回执缺少任务 id")
			log.Printf("videos %s model=%s: %v", logfmt.Label(a.UID, a.Nickname), bare, lastErr)
			break // 任务可能已经提交，不能重复扣费。
		}
		h.cfg.Pool.NoteSuccessFor(a, origin.current)
		h.cfg.Pool.NoteModelSuccess(a.UID, bare, origin.scope)
		st.status = http.StatusOK
		st.task = taskID
		h.videoLedger.put(taskID, a.UID, realm, bare, origin.scope)
		seed := videoTaskStateFromSubmit(taskStatus)
		if seed.Status == "" {
			seed.Status = "queued"
		}
		h.videoLedger.noteState(taskID, seed)
		log.Printf("videos %s model=%s: 任务已提交 task=%s status=%s", logfmt.Label(a.UID, a.Nickname), bare, taskID, taskStatus)

		if !waitSet || syncWait <= 0 {
			writeJSON(w, http.StatusOK, videoTaskPayload(taskID, seed, model, h.videoLedger))
			return
		}
		final, perr := h.awaitVideo(r.Context(), a, taskID, syncWait)
		if r.Context().Err() != nil {
			st.status = 499
			log.Printf("videos task=%s: 客户端断开，停止同步等待（任务已提交，可继续查询）", taskID)
			return
		}
		if perr != nil {
			log.Printf("videos task=%s 等待失败：%v（任务已提交，可继续查询）", taskID, perr)
			pending := upstream.VideoTaskState{Status: "queued"}
			st.status = http.StatusAccepted
			writeJSON(w, http.StatusAccepted, videoTaskPayload(taskID, pending, model, h.videoLedger))
			return
		}
		if !final.Done() {
			st.status = http.StatusAccepted
			writeJSON(w, http.StatusAccepted, videoTaskPayload(taskID, final, model, h.videoLedger))
			return
		}
		if !final.Succeeded() {
			st.status = http.StatusBadGateway
			writeOpenAIErrorHint(w, http.StatusBadGateway, "video_failed",
				"上游出片失败："+final.ErrorText, "任务 "+taskID+" 已终止（failed），可重新提交")
			return
		}
		if h.videoLedger.claimCharge(taskID) {
			h.recordVideoUsage(st, realm, a.UID, bare, taskID, final, origin.scope)
		}
		st.status = http.StatusOK
		writeJSON(w, http.StatusOK, videoTaskPayload(taskID, final, model, h.videoLedger))
		return
	}

	if guard.reportPreflightFailure(w, st) {
		return
	}
	if guard.denied > 0 && lastErr == nil {
		st.status = http.StatusServiceUnavailable
		st.reserveDenied = true
		guard.reserveUnavailable(w)
		return
	}
	if st.status != 499 {
		st.status = h.writeMediaFailure(w, realm, bare, lastErr)
	}
}

func videoRequest(raw []byte) (map[string]any, error) {
	var req map[string]any
	if err := json.Unmarshal(raw, &req); err != nil || req == nil {
		return nil, errors.New("invalid JSON body（视频生成只收 application/json）")
	}
	return req, nil
}

// videoUpstreamBody 转换客户端字段：image/last_image 改 URL 键，参考素材字符串数组改
// 对象数组，resolution/aspect_ratio/enable_audio 收进 extra_parameters；wait 与
// timeout_seconds 是网关开关，不下发。
func videoUpstreamBody(req map[string]any, bare string) (map[string]any, error) {
	out := map[string]any{"model": bare}
	extra := map[string]any{}
	if m, ok := req["extra_parameters"].(map[string]any); ok {
		for k, v := range m {
			extra[k] = v
		}
	}
	for _, k := range []string{"resolution", "aspect_ratio", "enable_audio"} {
		if v, ok := req[k]; ok && v != nil && v != "" {
			extra[k] = v
		}
	}
	if v, ok := req["watermark"].(bool); ok {
		out["watermark"] = v
	} else {
		out["watermark"] = true
	}
	if s, _ := req["image"].(string); s != "" {
		out["image_url"] = s
	}
	if s, _ := req["last_image"].(string); s != "" {
		out["last_image_url"] = s
	}
	for client, urlKey := range map[string]string{
		"reference_images": "image_url",
		"reference_videos": "video_url",
		"reference_audios": "audio_url",
	} {
		raw, ok := req[client]
		if !ok || raw == nil {
			continue
		}
		delete(req, client)
		if items, ok := raw.([]any); ok {
			if conv := referenceItems(items, urlKey); len(conv) > 0 {
				out[client] = conv
			}
		}
	}
	if ref, ok := req["input_reference"].(map[string]any); ok {
		if u, _ := ref["image_url"].(string); u != "" && out["image_url"] == nil {
			out["image_url"] = u
		}
		delete(req, "input_reference")
	}
	if s, ok := req["seconds"].(string); ok {
		if n, err := strconv.Atoi(s); err == nil {
			req["seconds"] = n
		}
	}
	if s, _ := req["size"].(string); s != "" {
		if _, given := extra["aspect_ratio"]; !given {
			if ar := aspectFromSize(s); ar != "" {
				extra["aspect_ratio"] = ar
			}
		}
		delete(req, "size")
	}
	for k, v := range req {
		switch k {
		case "extra_parameters", "resolution", "aspect_ratio", "enable_audio",
			"wait", "timeout_seconds", "model", "image", "last_image":
			continue
		}
		if v != nil {
			out[k] = v
		}
	}
	if len(extra) > 0 {
		out["extra_parameters"] = extra
	}
	return out, nil
}

func referenceItems(items []any, urlKey string) []map[string]any {
	out := make([]map[string]any, 0, len(items))
	for _, it := range items {
		var url string
		switch v := it.(type) {
		case string:
			url = v
		case map[string]any:
			if s, _ := v[urlKey].(string); s != "" {
				url = s
			} else if s, _ := v["url"].(string); s != "" {
				url = s
			}
		}
		if url != "" {
			out = append(out, map[string]any{urlKey: url})
		}
	}
	return out
}

func aspectFromSize(s string) string {
	var w, h int
	if n, _ := fmt.Sscanf(s, "%dx%d", &w, &h); n != 2 || w <= 0 || h <= 0 {
		return ""
	}
	switch {
	case w == h:
		return "1:1"
	case w > h:
		return "16:9"
	default:
		return "9:16"
	}
}

func (h *Handler) videoWait(req map[string]any) (time.Duration, bool) {
	wait, _ := req["wait"].(bool)
	if !wait {
		return 0, false
	}
	limit := videoWaitDefault
	if v, ok := req["timeout_seconds"]; ok {
		if n, ok := numberToInt(v); ok && n > 0 {
			limit = time.Duration(n) * time.Second
			if limit > videoWaitMax {
				limit = videoWaitMax
			}
		}
	}
	return limit, true
}

func (h *Handler) awaitVideo(ctx context.Context, a *auth.Auth, taskID string, wait time.Duration) (upstream.VideoTaskState, error) {
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	deadline := time.Now().Add(wait)
	var last upstream.VideoTaskState
	for {
		state, _, _, err := h.videoLedger.pollSharedContext(ctx, taskID, func() (upstream.VideoTaskState, string, string, error) {
			h.videoLedger.markQuery(taskID)
			return h.queryVideoTask(ctx, taskID, a, false)
		})
		if err != nil {
			return last, err
		}
		last = state
		h.videoLedger.noteResult(taskID, last)
		h.videoLedger.noteState(taskID, last)
		if last.Done() {
			return last, nil
		}
		if time.Now().Add(videoPollInterval).After(deadline) {
			return last, nil
		}
		t := time.NewTimer(videoPollInterval)
		select {
		case <-ctx.Done():
			t.Stop()
			return last, ctx.Err()
		case <-t.C:
		}
	}
}

func (h *Handler) videoTask(w http.ResponseWriter, r *http.Request) {
	id := strings.Trim(strings.TrimPrefix(r.URL.Path, "/v1/videos/"), "/")
	if id == "" || id == "tasks" || id == "generations" {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request", "缺少 task_id：GET /v1/videos/{task_id}")
		return
	}
	h.pollVideoTask(w, r, id)
}

func (h *Handler) videoTasks(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request", "read body: "+err.Error())
		return
	}
	var req struct {
		TaskID string `json:"task_id"`
		ID     string `json:"id"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request", "invalid JSON body")
		return
	}
	id := strings.TrimSpace(req.TaskID)
	if id == "" {
		id = strings.TrimSpace(req.ID)
	}
	if id == "" {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request", "task_id is required")
		return
	}
	h.pollVideoTask(w, r, id)
}

func (h *Handler) videoContent(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSuffix(strings.Trim(strings.TrimPrefix(r.URL.Path, "/v1/videos/"), "/"), "/content")
	h.pollVideoTask(w, r, id, videoPollOpts{noProbe: true, serve: h.serveVideoContent})
}

func (h *Handler) serveVideoContent(w http.ResponseWriter, r *http.Request, st *chatStat, taskID string, state upstream.VideoTaskState) {
	fail := func(status int, code, msg, hint string) {
		st.status = status
		writeOpenAIErrorHint(w, status, code, msg, hint)
	}
	recheck := "GET /v1/videos/" + taskID + " 复查"
	if !state.Succeeded() {
		msg := "任务还没有出片"
		if state.Done() {
			msg = "任务已失败，没有成品"
		}
		fail(http.StatusConflict, "video_not_ready", msg, "GET /v1/videos/"+taskID+" 查到 completed 再来取字节")
		return
	}
	if len(state.URLs) == 0 {
		fail(http.StatusBadGateway, "upstream_error", "任务已完成但上游没给成品直链", recheck)
		return
	}
	resp, err := openMedia(r.Context(), state.URLs[0])
	if errors.Is(err, errMediaBusy) {
		w.Header().Set("Retry-After", "5")
		fail(http.StatusServiceUnavailable, "media_busy", err.Error(), "稍后重试，或直接用 GET /v1/videos/"+taskID+" 里的直链下载")
		return
	}
	if err != nil {
		hint := recheck
		var se *mediaStatusError
		if errors.As(err, &se) {
			hint = "签名直链一般 12 小时有效，过期请用 " + recheck
		}
		log.Printf("videos task=%q: 取成品失败：%v", taskID, err)
		fail(http.StatusBadGateway, "upstream_error", "取成品失败："+err.Error(), hint)
		return
	}
	defer resp.Body.Close()
	n := resp.ContentLength
	switch {
	case n == 0:
		fail(http.StatusBadGateway, "upstream_error", "成品直链回了空内容", recheck)
		return
	case n > videoContentMax:
		fail(http.StatusBadGateway, "upstream_error",
			fmt.Sprintf("成品 %d 字节，超过转发上限 %d MiB，不转发；请直接用 GET /v1/videos/%s 里的直链下载", n, videoContentMax>>20, taskID), "")
		return
	}
	ct := resp.Header.Get("Content-Type")
	if ct == "" {
		ct = "video/mp4"
	}
	w.Header().Set("Content-Type", ct)
	if n > 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(n, 10))
	}
	w.WriteHeader(http.StatusOK)
	st.status = http.StatusOK
	if r.Method == http.MethodHead {
		return
	}
	copyFailed := func(written int64, err error) {
		if r.Context().Err() != nil {
			st.status = 499
			return
		}
		st.status = http.StatusBadGateway
		log.Printf("videos task=%q: 成品转发中断（已转 %d 字节，上限 %d MiB）：%v", taskID, written, videoContentMax>>20, err)
	}
	if n > 0 {
		if written, err := io.Copy(w, resp.Body); err != nil {
			copyFailed(written, err)
		}
		return
	}
	written, err := io.Copy(w, io.LimitReader(resp.Body, videoContentMax+1))
	if written > videoContentMax {
		err = &mediaTooLargeError{limit: videoContentMax}
	}
	if err != nil {
		copyFailed(written, err)
		panic(http.ErrAbortHandler)
	}
}

const videoNotFoundHint = "任务只对提交它的账号可见；网关重启后台账会清空，仍可用同一 task_id 重试（会有限次地逐个账号探测）"

func writeVideoNotFound(w http.ResponseWriter, taskID, hint string) {
	writeOpenAIErrorHint(w, http.StatusNotFound, "task_not_found", "查不到任务 "+taskID, hint)
}

func writeVideoTaskRefusal(w http.ResponseWriter, st *chatStat, ue *upstream.Error) bool {
	switch {
	case ue.RequestRejected():
		st.status = writeRequestRejection(w, ue)
	case upstream.StopAuthDispatch(ue.Kind):
		st.status = http.StatusServiceUnavailable
		writeAuthFailure(w, ue)
	case ue.Kind == upstream.ErrHardCredit:
		st.status = http.StatusServiceUnavailable
		writeOpenAIErrorReason(w, st.status, "no_account", "The upstream account has insufficient credits.", "", "credit_exhausted")
	default:
		return false
	}
	return true
}

// 只由合并后的实际查询写入一次状态。多个同步等待者不重复累计失败。
func (h *Handler) queryVideoTask(ctx context.Context, taskID string, a *auth.Auth, independent bool) (upstream.VideoTaskState, string, string, error) {
	p := h.cfg.Pool
	if st, ok := p.Status(a.UID); !ok || st.Disabled || st.ManualDisabled || !p.CanDispatch(a, "") {
		return upstream.VideoTaskState{}, a.UID, a.Nickname, errProbeUnavailable
	}
	if p.FixedAccountsEnabled() {
		release := p.Lease(a)
		if release == nil {
			return upstream.VideoTaskState{}, a.UID, a.Nickname, errProbeUnavailable
		}
		defer release()
	}
	// 仅已知归属的独立查询可触发提前续期。同步等待和未知任务探测不能用
	// 失效的凭据继续查询，也不能借查询发起额外的换发请求。
	if ctx.Err() != nil {
		return upstream.VideoTaskState{}, a.UID, a.Nickname, ctx.Err()
	}
	if independent {
		if failure := h.prepareSession(a, "", false); failure != nil {
			return upstream.VideoTaskState{}, a.UID, a.Nickname, failure
		}
	} else if p.PendingAccessRefresh(a, a.RefreshSnapshot()) {
		return upstream.VideoTaskState{}, a.UID, a.Nickname, errProbeUnavailable
	}
	origin := captureIdentity(a)
	data, err := h.cfg.Upstream.VideoTaskContext(ctx, a, taskID)
	if err != nil {
		var ue *upstream.Error
		if errors.As(err, &ue) {
			if upstream.IsAuthFailure(ue.Kind) {
				h.noteAuthFailure(a, ue, false, origin)
			} else if isTaskRateLimit(ue) {
				h.videoLedger.noteLimited(taskID, max(videoRateLimitBackoff, ue.RetryAfter))
			}
		}
		return upstream.VideoTaskState{}, a.UID, a.Nickname, err
	}
	state := upstream.ParseVideoTask(data)
	if state.ID == "" {
		state.ID = taskID
	}
	return state, a.UID, a.Nickname, nil
}

type videoPollOpts struct {
	noProbe bool
	serve   func(w http.ResponseWriter, r *http.Request, st *chatStat, taskID string, state upstream.VideoTaskState)
}

func (h *Handler) pollVideoTask(w http.ResponseWriter, r *http.Request, taskID string, opts ...videoPollOpts) {
	var opt videoPollOpts
	if len(opts) > 0 {
		opt = opts[0]
	}
	reply := func(st *chatStat, state upstream.VideoTaskState, model string) {
		if state.Tokens > 0 {
			st.toks, st.hasUsage = int(state.Tokens), true
		}
		if state.Credit > 0 {
			st.credit, st.hasCredit = state.Credit, true
		}
		if opt.serve != nil {
			opt.serve(w, r, st, taskID, state)
			return
		}
		st.status = http.StatusOK
		writeJSON(w, http.StatusOK, videoTaskPayload(taskID, state, model, h.videoLedger))
	}
	st := &chatStat{start: time.Now(), model: "", mode: "video", toks: -1}
	defer st.done()

	owner, known := h.videoLedger.get(taskID)
	if !known {
		if opt.noProbe {
			st.status = http.StatusNotFound
			writeVideoNotFound(w, taskID, videoNotFoundHint)
			return
		}
		h.pollUnknownVideoTask(r.Context(), w, st, taskID)
		return
	}
	realm := owner.Realm
	if realm == "" {
		realm = "cn"
	}
	acct := h.cfg.Pool.AuthByUID(owner.UID)
	if acct == nil || (owner.scope != (pool.ReplyScope{}) && !owner.scope.Matches(acct)) {
		st.status = http.StatusNotFound
		writeVideoNotFound(w, taskID, videoNotFoundHint)
		return
	}
	if cached, _, ok := h.videoLedger.cachedState(taskID); ok && cached.Done() {
		st.uid, st.model, st.task = owner.UID, owner.Model, taskID
		st.nick, st.line = acct.Nickname, acct.ProxyName
		st.noMetricCredit = true
		reply(st, cached, requestedModel(owner.Model, realm))
		return
	}
	if h.videoLedger.pollWait(taskID) > 0 {
		if cached, _, ok := h.videoLedger.cachedState(taskID); ok {
			st.uid, st.model, st.task = owner.UID, owner.Model, taskID
			st.nick, st.line = acct.Nickname, acct.ProxyName
			st.noMetricCredit = true
			reply(st, cached, requestedModel(owner.Model, realm))
			return
		}
		if wait := time.Until(owner.LimitedUntil); wait > 0 {
			st.status = http.StatusTooManyRequests
			setRetryAfter(w, wait)
			writeOpenAIError(w, st.status, "rate_limit_exceeded", "Please wait before polling this task again.")
			return
		}
	}

	scope := pool.ScopeOf(acct)
	state, uid, nick, err := h.videoLedger.pollSharedContext(r.Context(), taskID, func() (upstream.VideoTaskState, string, string, error) {
		h.videoLedger.markQuery(taskID)
		return h.queryVideoTask(r.Context(), taskID, acct, true)
	})
	if err == nil {
		st.uid, st.nick, st.line, st.model, st.task = uid, nick, acct.ProxyName, owner.Model, taskID
		h.videoLedger.noteResult(taskID, state)
		h.videoLedger.noteState(taskID, state)
		charged := false
		if state.Succeeded() && h.videoLedger.claimCharge(taskID) {
			h.recordVideoUsage(st, realm, uid, owner.Model, taskID, state, scope)
			charged = true
		}
		st.noMetricCredit = !charged
		reply(st, state, requestedModel(owner.Model, realm))
		return
	}
	if r.Context().Err() != nil {
		st.status = 499
		return
	}

	var renewal *refreshFailure
	if errors.As(err, &renewal) {
		st.uid, st.nick, st.task = uid, nick, taskID
		st.status = renewal.write(w, false)
		return
	}
	var ue *upstream.Error
	if errors.Is(err, errProbeUnavailable) {
		st.status = http.StatusServiceUnavailable
		writeOpenAIError(w, st.status, "no_account", "The account that submitted this task is unavailable.")
		return
	}
	if errors.As(err, &ue) && writeVideoTaskRefusal(w, st, ue) {
		st.uid, st.nick, st.task = uid, nick, taskID
		return
	}
	if isTaskRateLimit(ue) {
		st.uid, st.nick, st.task = uid, nick, taskID
		setRetryAfter(w, max(videoRateLimitBackoff, ue.RetryAfter))
		if cached, _, ok := h.videoLedger.cachedState(taskID); ok {
			st.model = owner.Model
			st.noMetricCredit = true
			reply(st, cached, requestedModel(owner.Model, realm))
			return
		}
		st.status = http.StatusTooManyRequests
		writeOpenAIErrorHint(w, http.StatusTooManyRequests, "upstream_error", ue.Msg,
			"上游对同一账号的密集查询限流：隔几秒再查；提交时用 wait=false 拿 task_id 更省心")
		return
	}

	status, code := http.StatusNotFound, "task_not_found"
	if errors.As(err, &ue) && ue.Status >= 400 {
		status, code = ue.Status, "upstream_error"
	}
	st.status = status
	log.Printf("videos task=%s: 查询失败：%v", taskID, err)
	writeOpenAIErrorHint(w, status, code, "查不到任务 "+taskID, videoNotFoundHint)
}

func (h *Handler) recordVideoUsage(st *chatStat, realm, uid, bare, taskID string, state upstream.VideoTaskState, scope pool.ReplyScope) {
	if bare == "" {
		// 重启后探测收养的任务无法从 task id 反推模型；仍必须记录实扣，
		// 用明确的未知模型桶而不是丢弃这笔账。
		bare = "unknown-video"
	}
	st.model = bare
	h.videoLedger.noteResult(taskID, state)
	st.status = http.StatusOK
	if state.Tokens > 0 {
		st.toks = int(state.Tokens)
		st.hasUsage = true
	}
	if state.Credit > 0 {
		st.credit, st.hasCredit = state.Credit, true
		h.cfg.Pool.NoteMediaCost(uid, bare, state.Credit, int(state.Tokens), scope)
	}
	log.Printf("videos %s model=%s: 出片 task=%s %ds credit=%.2f realm=%s",
		logfmt.Label(uid, st.nick), bare, taskID, state.Duration, state.Credit, realm)
}

func videoTaskStateFromSubmit(status string) upstream.VideoTaskState {
	return upstream.VideoTaskState{Status: status}
}

func videoTaskPayload(taskID string, state upstream.VideoTaskState, model string, ledger *videoTaskStore) map[string]any {
	if res, ok := ledger.result(taskID); ok {
		if state.Credit <= 0 && res.Credit > 0 {
			state.Credit, state.Tokens = res.Credit, res.Tokens
			if state.Duration <= 0 {
				state.Duration = res.Duration
			}
		}
		if state.Size == "" {
			state.Size = res.Size
		}
	}
	out := map[string]any{
		"id":                    taskID,
		"object":                "video",
		"task_id":               taskID,
		"status":                openAIVideoStatus(state.Status),
		"progress":              videoProgress(state),
		"created_at":            state.CreatedAt,
		"expires_at":            nil,
		"remixed_from_video_id": nil,
		"error":                 nil,
	}
	if model != "" {
		out["model"] = model
	}
	if state.CompletedAt > 0 {
		out["completed_at"] = state.CompletedAt
	}
	if state.Size != "" {
		out["size"] = state.Size
	}
	if state.Duration > 0 {
		out["seconds"] = strconv.FormatInt(state.Duration, 10)
	}
	if len(state.URLs) > 0 {
		items := make([]map[string]any, 0, len(state.URLs))
		for _, u := range state.URLs {
			items = append(items, map[string]any{"url": u})
		}
		out["data"] = items
		out["videos"] = items
	}
	if state.Credit > 0 {
		out["usage"] = map[string]any{
			"credit":                   state.Credit,
			"output_video_tokens":      state.Tokens,
			"output_video_duration":    state.Duration,
			"output_video_coefficient": state.Coefficient,
		}
	}
	switch {
	case state.Succeeded():
		out["hint"] = "视频地址是签名直链（约 12 小时有效）；需要长期保存请自行落盘，或 GET /v1/videos/" + taskID + "/content 取字节。"
	case state.Done():
		out["error"] = map[string]any{"code": "video_failed", "message": state.ErrorText}
	default:
		out["hint"] = "任务未完成：GET /v1/videos/" + taskID + " 继续查（或 POST /v1/videos/tasks {\"task_id\":\"" + taskID + "\"}）"
	}
	return out
}

func openAIVideoStatus(s string) string {
	switch s {
	case "", "queued", "pending", "created":
		return "queued"
	case "completed", "succeeded", "success":
		return "completed"
	case "failed", "error":
		return "failed"
	}
	return "in_progress"
}

func videoProgress(state upstream.VideoTaskState) int {
	if state.Succeeded() {
		return 100
	}
	return 0
}

func clipText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return logfmt.Truncate(s, n) + "…"
}

func numberToInt(v any) (int, bool) {
	switch n := v.(type) {
	case float64:
		return int(n), true
	case int:
		return n, true
	case int64:
		return int(n), true
	case json.Number:
		i, err := n.Int64()
		return int(i), err == nil
	}
	return 0, false
}

func requestedModel(bare, realm string) string {
	if bare == "" {
		return ""
	}
	return realm + ":" + bare
}
