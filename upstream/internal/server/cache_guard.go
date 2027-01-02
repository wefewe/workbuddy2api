package server

import (
	"encoding/json"
	"io"
	"net/http"

	"workbuddy2api/internal/pool"
)

func readGuardBody(w http.ResponseWriter, r *http.Request, value any) bool {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	decoder.DisallowUnknownFields()
	return decoder.Decode(value) == nil && decoder.Decode(new(any)) == io.EOF
}

func (h *Handler) adminCacheGuard(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPut:
		var body struct {
			Enabled     *bool `json:"enabled"`
			Threshold   *int  `json:"threshold"`
			Consecutive *int  `json:"consecutive"`
			MinTokens   *int  `json:"min_tokens"`
		}
		if !readGuardBody(w, r, &body) || body.Enabled == nil || body.Threshold == nil || body.Consecutive == nil || body.MinTokens == nil ||
			!h.cfg.Pool.SetCacheGuard(pool.CacheGuardPolicy{Enabled: *body.Enabled, Threshold: *body.Threshold, Consecutive: *body.Consecutive, MinTokens: *body.MinTokens}) {
			writeOpenAIError(w, 400, "invalid_request", "invalid cache guard policy")
			return
		}
	case http.MethodPost:
		var body struct {
			PauseID string `json:"pause_id"`
		}
		if !readGuardBody(w, r, &body) || len(body.PauseID) != 32 {
			writeOpenAIError(w, 400, "invalid_request", "invalid pause id")
			return
		}
		if !h.cfg.Pool.ResumeCacheGuard(body.PauseID) {
			writeOpenAIError(w, 409, "pause_changed", "cache guard pause no longer current")
			return
		}
	}
	writeJSON(w, 200, h.cfg.Pool.CacheGuardStatus())
}
