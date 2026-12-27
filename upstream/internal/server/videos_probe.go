// videos_probe.go 视频任务的有界探测：台账缺失时尝试各账号，命中后收养。
package server

import (
	"context"
	"errors"
	"net/http"
	"time"

	"workbuddy2api/internal/auth"
	"workbuddy2api/internal/upstream"
)

const (
	videoProbeMax    = 5
	videoProbeBudget = 30
	videoProbeRetry  = 30 * time.Second
	videoProbeKeep   = 10 * time.Minute
	videoProbePause  = 30 * time.Second
	videoProbeMissed = 1024
)

var videoProbeConfig = probeConfig{
	max: videoProbeMax, budget: videoProbeBudget, retry: videoProbeRetry,
	keep: videoProbeKeep, pause: videoProbePause, missed: videoProbeMissed,
	label: "videos",
}

var (
	errVideoProbeSkipped = errProbeSkipped
	errVideoNotFound     = errProbeNotFound
)

func (h *Handler) probeVideoTask(ctx context.Context, taskID string) (upstream.VideoTaskState, string, string, error) {
	var state upstream.VideoTaskState
	a, err := h.probeAccounts(ctx, &h.videoProbe, taskID, func(a *auth.Auth) error {
		data, err := h.cfg.Upstream.VideoTaskContext(ctx, a, taskID)
		if err != nil {
			if probeNotMine(err) {
				return errProbeNotMine
			}
			return err
		}
		state = upstream.ParseVideoTask(data)
		if state.ID == "" {
			state.ID = taskID
		}
		return nil
	})
	if err != nil {
		return upstream.VideoTaskState{}, "", "", err
	}
	h.videoLedger.adopt(taskID, a.UID, a.Realm(), "", state.Done())
	probeAdoptLog(videoProbeConfig.label, taskID, a)
	return state, a.UID, a.Nickname, nil
}

func (h *Handler) pollUnknownVideoTask(ctx context.Context, w http.ResponseWriter, st *chatStat, taskID string) {
	state, uid, nick, err := h.videoLedger.pollSharedContext(ctx, taskID, func() (upstream.VideoTaskState, string, string, error) {
		return h.probeVideoTask(ctx, taskID)
	})
	if err != nil {
		if ctx.Err() != nil {
			st.status = 499
			return
		}
		var ue *upstream.Error
		if errors.As(err, &ue) && ue.Status == http.StatusTooManyRequests {
			st.status = http.StatusTooManyRequests
			writeOpenAIErrorHint(w, http.StatusTooManyRequests, "upstream_error", ue.Msg,
				"上游对同一账号的密集查询限流：隔几秒再查；提交时用 wait=false 拿 task_id 更省心")
			return
		}
		st.status = http.StatusNotFound
		hint := videoNotFoundHint
		if errors.Is(err, errVideoProbeSkipped) {
			hint = "这个 task_id 近期刚探测过或探测额度已用尽，网关没有再问上游；过一会儿再试"
		}
		writeVideoNotFound(w, taskID, hint)
		return
	}
	owner, _ := h.videoLedger.get(taskID)
	st.uid, st.nick, st.model, st.task = uid, nick, owner.Model, taskID
	st.status = http.StatusOK
	if state.Tokens > 0 {
		st.toks, st.hasUsage = int(state.Tokens), true
	}
	if state.Credit > 0 {
		st.credit, st.hasCredit = state.Credit, true
		// 收养的 completed 任务按已记账处理，日志显示积分但不再累计 metrics。
		st.noMetricCredit = true
	}
	h.videoLedger.noteState(taskID, state)
	writeJSON(w, http.StatusOK, videoTaskPayload(taskID, state, requestedModel(owner.Model, owner.Realm), h.videoLedger))
}
