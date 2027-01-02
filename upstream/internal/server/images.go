// images.go 图像端点：POST /v1/images/generations 与 POST /v1/images/edits。
//
// 模型前缀只用于网关选域，上游收到裸模型名。其余字段透传；multipart 编辑请求转换成
// 上游需要的 JSON（文件转 data URL）。回程保留上游 OpenAI 形状与 usage.credit。
package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime/multipart"
	"net/http"
	"strconv"
	"strings"
	"time"

	"workbuddy2api/internal/auth"
	"workbuddy2api/internal/logfmt"
	"workbuddy2api/internal/pool"
	"workbuddy2api/internal/upstream"
)

const (
	defaultImageModel = "cn:hunyuan-image-alpha"
	imageAttempts     = 3
)

// imageMaxBody 覆盖 JSON data URL 与 multipart 原始请求体，与管理端默认 64 MiB 对齐；
// multipart 单文件仍有 8 MiB 限制。使用 var 便于测试压缩上限。
var imageMaxBody int64 = 64 << 20

func (h *Handler) images(w http.ResponseWriter, r *http.Request, edit bool) {
	start := time.Now()
	raw, err := io.ReadAll(io.LimitReader(r.Body, imageMaxBody+1))
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request", "read body: "+err.Error())
		return
	}
	if int64(len(raw)) > imageMaxBody {
		writeOpenAIError(w, http.StatusRequestEntityTooLarge, "invalid_request", "图片请求体超过 64 MiB 上限")
		return
	}
	req, err := imageRequest(r, raw, edit)
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if n, ok := numberToInt(req["n"]); ok && n > 1 {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request",
			"n>1 暂不支持：上游一次只出一张，请逐次请求（每次一张）")
		return
	}
	prompt, _ := req["prompt"].(string)
	if strings.TrimSpace(prompt) == "" {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request",
			`prompt is required（例：{"model":"`+defaultImageModel+`","prompt":"一只猫"}）`)
		return
	}
	realm, bare, err := h.imageModel(asString(req["model"]))
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "model_unavailable", err.Error())
		return
	}
	req["model"] = bare
	out, err := json.Marshal(req)
	if err != nil {
		writeOpenAIError(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}

	st := &chatStat{start: start, model: bare, mode: imageMode(edit), toks: -1}
	defer st.done()
	inferenceCtx, direct := upstream.PinInferenceRoute(r.Context())
	tried := map[string]bool{}
	var guard creditChecks
	var lastErr error
	single := h.cfg.Pool.FixedAccountsEnabled()
	for attempt := 0; attempt < imageAttempts; attempt++ {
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

			if edit {
				data, err = h.cfg.Upstream.ImageEditsContext(inferenceCtx, a, json.RawMessage(out))
			} else {
				data, err = h.cfg.Upstream.ImageGenerationsContext(inferenceCtx, a, json.RawMessage(out))
			}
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
			log.Printf("images %s model=%s attempt=%d: %T", logfmt.Label(a.UID, a.Nickname), bare, attempt+1, err)
			if single || direct || a.ProxyName != "" || h.cfg.Pool.FixedAccountsEnabled() || (ue != nil && ue.Status >= 200 && ue.Status < 300) {
				break
			}
			continue
		}
		h.cfg.Pool.NoteSuccessFor(a, origin.current)
		h.cfg.Pool.NoteModelSuccess(a.UID, bare, origin.scope)
		lastErr = nil
		recordImageUsage(h, st, realm, a.UID, bare, data, req, origin.scope)
		if asString(req["response_format"]) == "b64_json" {
			data = b64JSONImages(r.Context(), data)
		}
		st.status = http.StatusOK
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(data)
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

// firstAllowedGenerationImage 在白名单启用时，为缺省模型挑选首个允许且未隐藏的图片模型。
func (h *Handler) firstAllowedGenerationImage() (string, string, bool) {
	if !h.modelAllowlist || h.cfg.Upstream == nil {
		return "", "", false
	}
	realms := []string{"cn"}
	if h.cfg.GlobalEnabled {
		realms = append(realms, "global")
	}
	for _, realm := range realms {
		for _, mi := range h.cfg.Upstream.GenerationModels(realm) {
			if mi.GenerationKind != "image" || h.hiddenModel(realm, mi.ID) || !h.allowedModel(realm, mi.ID) {
				continue
			}
			return realm, mi.ID, true
		}
	}
	return "", "", false
}

// imageModel 统一处理缺省模型、白名单、黑名单与已知模型种类。
func (h *Handler) imageModel(model string) (string, string, error) {
	named := strings.TrimSpace(model) != ""
	if !named {
		model = defaultImageModel
	}
	realm, bare := resolveModel(model)
	if !h.allowedModel(realm, bare) {
		if named {
			return "", "", errors.New("model is not in the gateway allowlist, try another model")
		}
		fr, fb, ok := h.firstAllowedGenerationImage()
		if !ok {
			return "", "", errors.New("model is not in the gateway allowlist, try another model")
		}
		realm, bare = fr, fb
	}
	if h.hiddenModel(realm, bare) {
		return "", "", errors.New("model is hidden by gateway configuration, try another model")
	}
	if mi, ok := h.generationModel(realm, bare); ok && mi.GenerationKind != "image" {
		return "", "", fmt.Errorf("%s 不是图片模型（kind=%s）", bare, mi.GenerationKind)
	}
	return realm, bare, nil
}

func imageMode(edit bool) string {
	if edit {
		return "edit"
	}
	return "image"
}

// 媒体路由不存在或参数错误时，换号没有意义。只有账号类型不支持时才按账号和模型冷却。
func (h *Handler) rejectMediaRequest(w http.ResponseWriter, a *auth.Auth, model string, ue *upstream.Error, origin dispatchIdentity) int {
	if ue.RequestRejected() {
		return writeRequestRejection(w, ue)
	}
	// 某些端点会把明确的会话失效或账号限制装在 HTTP 200、400 或 404 中。
	if upstream.StopAuthDispatch(ue.Kind) {
		h.noteAuthFailure(a, ue, false, origin)
		writeAuthFailure(w, ue)
		return http.StatusServiceUnavailable
	}
	if ue.Code == "11158" || upstream.CodeOf(ue.Msg) == "11158" {
		h.cfg.Pool.BlockModelBackoff(a.UID, model, "11158 model not allowed for account type", origin.scope)
		writeOpenAIError(w, http.StatusForbidden, "model_access_denied", "The upstream service denied access to this model.")
		return http.StatusForbidden
	}
	if ue.StopsReplay() && !requestLevelFailFastKind(ue.Kind) {
		h.applyErrorPolicy(a.UID, ue.Kind, ue.Msg, model, ue, origin.scope)
		return h.writeMediaFailure(w, a.NativeRealm(), model, ue)
	}
	if ue.Status != http.StatusBadRequest && ue.Status != http.StatusNotFound && !requestLevelFailFastKind(ue.Kind) {
		h.applyErrorPolicy(a.UID, ue.Kind, ue.Msg, model, ue, origin.scope)
		return 0
	}
	status := ue.Status
	if status < 400 {
		status = http.StatusBadRequest
	}
	writeOpenAIError(w, status, "upstream_error", ue.Msg)
	return status
}

func (h *Handler) writeMediaFailure(w http.ResponseWriter, realm, model string, err error) int {
	status, code, msg := http.StatusBadGateway, "upstream_error", "The media request failed upstream."
	var ue *upstream.Error
	switch {
	case err == nil:
		status, code = http.StatusServiceUnavailable, "no_account"
		msg = "No account is available for this media request."
	case errors.As(err, &ue):
		setRetryAfter(w, ue.RetryAfter)
		if explicitCreditRefusal(ue) {
			status = http.StatusServiceUnavailable
		} else if ue.Kind.Throttled() {
			status = http.StatusTooManyRequests
		} else if ue.Status >= 400 {
			status = ue.Status
		}
		if ue.Status > 0 && ue.Msg != "" {
			msg = ue.Msg
		}
	}
	var reason string
	if status == http.StatusServiceUnavailable || status == http.StatusTooManyRequests {
		reason = h.availability(w, realm, model, ue)
		if reason == "" && ue != nil && explicitCreditRefusal(ue) {
			reason = "credit_exhausted"
		}
	}
	writeOpenAIErrorReason(w, status, code, msg, "", reason)
	return status
}

func requestLevelFailFastKind(kind upstream.ErrKind) bool {
	switch kind {
	case upstream.ErrBadParams, upstream.ErrPromptTooLong, upstream.ErrImageInvalid,
		upstream.ErrEmptyMessage,
		upstream.ErrContentBlocked, upstream.ErrFallbackModelMissing:
		return true
	}
	return false
}

// recordImageUsage 把上游 usage 落到日志、metrics、ModelCosts 与分档实扣观测。
func recordImageUsage(h *Handler, st *chatStat, realm, uid, bare string, data []byte, req map[string]any, scope pool.ReplyScope) {
	var env struct {
		Quality string `json:"quality"`
		Size    string `json:"size"`
		Usage   struct {
			InputTokens  int64   `json:"input_tokens"`
			OutputTokens int64   `json:"output_tokens"`
			TotalTokens  int64   `json:"total_tokens"`
			Credit       float64 `json:"credit"`
			ImageCounts  int64   `json:"output_image_counts"`
			ImageTokens  int64   `json:"output_image_tokens"`
			Coefficient  float64 `json:"output_image_coefficient"`
		} `json:"usage"`
	}
	_ = json.Unmarshal(data, &env)
	u := env.Usage
	st.prompt, st.toks = int(u.InputTokens), int(u.TotalTokens)
	if u.TotalTokens <= 0 {
		st.toks = -1
	}
	if u.TotalTokens > 0 || u.Credit > 0 {
		st.hasUsage = true
	}
	if u.Credit > 0 {
		st.credit, st.hasCredit = u.Credit, true
		h.cfg.Pool.NoteMediaCost(uid, bare, u.Credit, int(u.TotalTokens), scope)
		if h.cfg.Upstream != nil {
			size := env.Size
			if size == "" {
				size, _ = req["size"].(string)
			}
			quality := env.Quality
			if quality == "" {
				quality, _ = req["quality"].(string)
			}
			h.cfg.Upstream.RecordImageCharge(realm, bare, size, quality, u.Credit, u.ImageTokens, u.Coefficient)
		}
	}
	imgs := u.ImageCounts
	if imgs == 0 {
		imgs = 1
	}
	log.Printf("images %s model=%s: 出图 %d 张 credit=%.2f", logfmt.Label(uid, st.nick), bare, imgs, u.Credit)
}

func imageRequest(r *http.Request, raw []byte, edit bool) (map[string]any, error) {
	ct := r.Header.Get("Content-Type")
	if strings.HasPrefix(ct, "multipart/form-data") {
		if !edit {
			return nil, errors.New("文生图请用 application/json（multipart 只用于图生图）")
		}
		return multipartToImageJSON(raw, ct)
	}
	var req map[string]any
	if err := json.Unmarshal(raw, &req); err != nil || req == nil {
		return nil, errors.New("invalid JSON body")
	}
	if edit {
		imgs, _ := req["image"].([]any)
		if len(imgs) == 0 {
			if one, ok := req["image"].(string); ok && one != "" {
				imgs = []any{one}
			}
		}
		if len(imgs) == 0 {
			return nil, errors.New("图生图需要 image（data URL / URL，或 image 数组）")
		}
		req["image"] = imgs
	}
	return req, nil
}

func multipartToImageJSON(raw []byte, ct string) (map[string]any, error) {
	br := multipart.NewReader(strings.NewReader(string(raw)), boundaryOf(ct))
	form, err := br.ReadForm(int64(len(raw)) + 1024)
	if err != nil {
		return nil, fmt.Errorf("解析 multipart 失败: %w", err)
	}
	defer form.RemoveAll()
	out := map[string]any{}
	for k, vs := range form.Value {
		if len(vs) == 0 {
			continue
		}
		if k == "n" {
			if n, err := strconv.Atoi(vs[0]); err == nil {
				out[k] = n
				continue
			}
		}
		out[k] = vs[0]
	}
	for field, files := range form.File {
		var list []any
		for _, fh := range files {
			du, err := fileToDataURL(fh)
			if err != nil {
				return nil, err
			}
			list = append(list, du)
		}
		switch field {
		case "mask":
			out["mask"] = list[0]
		case "image", "images":
			out["image"] = list
		default:
			out[field] = list
		}
	}
	if _, ok := out["image"]; !ok {
		return nil, errors.New("图生图需要 image 文件")
	}
	return out, nil
}

func fileToDataURL(fh *multipart.FileHeader) (string, error) {
	f, err := fh.Open()
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, (8<<20)+1))
	if err != nil {
		return "", err
	}
	if len(b) > 8<<20 {
		return "", errors.New("上传图片超过 8 MiB 上限")
	}
	ct := fh.Header.Get("Content-Type")
	if ct == "" {
		ct = "image/png"
	}
	return "data:" + ct + ";base64," + base64.StdEncoding.EncodeToString(b), nil
}

// b64JSONImages 在上游无视 response_format、只回直链时补做转换。取图失败保留 URL，
// 因为图片已经生成并计费，不能因转码失败丢掉成品。
func b64JSONImages(ctx context.Context, data []byte) []byte {
	var obj map[string]any
	if json.Unmarshal(data, &obj) != nil {
		return data
	}
	items, _ := obj["data"].([]any)
	changed := false
	for _, it := range items {
		m, ok := it.(map[string]any)
		if !ok {
			continue
		}
		u, _ := m["url"].(string)
		if u == "" {
			continue
		}
		raw, err := fetchMedia(ctx, u, mediaFetchMax)
		if err != nil {
			log.Printf("images: response_format=b64_json 取图失败，保留直链: %v", err)
			continue
		}
		m["b64_json"] = base64.StdEncoding.EncodeToString(raw)
		delete(m, "url")
		changed = true
	}
	if !changed {
		return data
	}
	out, err := json.Marshal(obj)
	if err != nil {
		return data
	}
	return out
}

func boundaryOf(ct string) string {
	for _, part := range strings.Split(ct, ";") {
		part = strings.TrimSpace(part)
		if strings.HasPrefix(part, "boundary=") {
			return strings.Trim(part[len("boundary="):], `"`)
		}
	}
	return ""
}

func asString(v any) string {
	s, _ := v.(string)
	return s
}
