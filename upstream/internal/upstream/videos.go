// videos.go 出视频 / 查任务：POST {chatBase}/v2/videos/generations 与 /v2/videos/tasks。
//
// 任务只对提交它的账号可见。成品是 COS 签名直链，网关默认只转发 URL；需要长期保存时
// 由客户端落盘或走 /v1/videos/{task_id}/content。
package upstream

import (
	"context"
	"encoding/json"
	"net/http"

	"workbuddy2api/internal/auth"
)

const (
	videoGenerationsPath = "/v2/videos/generations"
	videoTasksPath       = "/v2/videos/tasks"
)

// VideoGenerations 提交出视频任务，返回上游信封拆包后的 data。
func (c *Client) VideoGenerations(a *auth.Auth, body any) (json.RawMessage, error) {
	return c.VideoGenerationsContext(context.Background(), a, body)
}

func (c *Client) VideoGenerationsContext(ctx context.Context, a *auth.Auth, body any) (json.RawMessage, error) {
	return c.growthJSONContextClass(ctx, a, trafficInference, http.MethodPost, videoGenerationsPath, body)
}

// VideoTask 查询视频任务。调用方必须传入提交该任务的账号。
func (c *Client) VideoTask(a *auth.Auth, taskID string) (json.RawMessage, error) {
	return c.VideoTaskContext(context.Background(), a, taskID)
}

func (c *Client) VideoTaskContext(ctx context.Context, a *auth.Auth, taskID string) (json.RawMessage, error) {
	// 任务状态查询不是模型生成请求；按保守/拿不准的账号类处理，沿用账号线路，
	// 避免推理直连开关打开后把带凭据的任务查询绕过账号代理。
	return c.growthJSONContextClass(ctx, a, trafficAccount, http.MethodPost, videoTasksPath, map[string]any{"task_id": taskID})
}

// VideoTaskState 轮询回执的解析结果。上游缺字段时保留零值，不编造。
type VideoTaskState struct {
	ID          string
	Status      string // queued / running / completed / failed（原样保留）
	CreatedAt   int64
	CompletedAt int64
	URLs        []string
	Size        string
	Duration    int64
	Tokens      int64
	Coefficient float64
	Credit      float64
	ErrorText   string
}

func (s VideoTaskState) Done() bool {
	switch s.Status {
	case "completed", "failed", "succeeded", "success":
		return true
	}
	return false
}

func (s VideoTaskState) Succeeded() bool {
	switch s.Status {
	case "completed", "succeeded", "success":
		return true
	}
	return false
}

// ParseVideoTask 宽解析任务回执：支持 data[].url 与顶层 url/video_url。
func ParseVideoTask(raw []byte) VideoTaskState {
	var st VideoTaskState
	var env struct {
		ID          string          `json:"id"`
		TaskID      string          `json:"task_id"`
		Status      string          `json:"status"`
		CreatedAt   int64           `json:"created_at"`
		CompletedAt int64           `json:"completed_at"`
		Size        string          `json:"size"`
		URL         string          `json:"url"`
		VideoURL    string          `json:"video_url"`
		Msg         string          `json:"msg"`
		Message     string          `json:"message"`
		Error       json.RawMessage `json:"error"`
		Data        []struct {
			URL string `json:"url"`
		} `json:"data"`
		Usage struct {
			Duration    int64   `json:"output_video_duration"`
			Tokens      int64   `json:"output_video_tokens"`
			Coefficient float64 `json:"output_video_coefficient"`
			Credit      float64 `json:"credit"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return st
	}
	st.ID = env.ID
	if st.ID == "" {
		st.ID = env.TaskID
	}
	st.Status = env.Status
	st.CreatedAt, st.CompletedAt = env.CreatedAt, env.CompletedAt
	st.Size = env.Size
	st.Duration = env.Usage.Duration
	st.Tokens = env.Usage.Tokens
	st.Coefficient = env.Usage.Coefficient
	st.Credit = env.Usage.Credit
	st.ErrorText = env.Msg
	if st.ErrorText == "" {
		st.ErrorText = env.Message
	}
	if st.ErrorText == "" && len(env.Error) > 0 {
		var s string
		if json.Unmarshal(env.Error, &s) == nil {
			st.ErrorText = s
		} else {
			var obj struct {
				Message string `json:"message"`
			}
			if json.Unmarshal(env.Error, &obj) == nil {
				st.ErrorText = obj.Message
			}
		}
	}
	for _, d := range env.Data {
		if d.URL != "" {
			st.URLs = append(st.URLs, d.URL)
		}
	}
	if len(st.URLs) == 0 {
		if env.VideoURL != "" {
			st.URLs = append(st.URLs, env.VideoURL)
		} else if env.URL != "" {
			st.URLs = append(st.URLs, env.URL)
		}
	}
	return st
}

// ParseVideoSubmit 从提交回执取 task id 与初始状态（顶层 id 优先，兼容 task_id）。
func ParseVideoSubmit(raw []byte) (taskID, status string) {
	var env struct {
		ID     string `json:"id"`
		TaskID string `json:"task_id"`
		Status string `json:"status"`
	}
	if json.Unmarshal(raw, &env) != nil {
		return "", ""
	}
	taskID = env.ID
	if taskID == "" {
		taskID = env.TaskID
	}
	return taskID, env.Status
}

// videoRouteRealm 与图片同口径：只写实测单域模型；nil 表示当前已知视频模型两域均有路由。
var videoRouteRealm map[string]string

var videoDeadModels = map[string]bool{}
