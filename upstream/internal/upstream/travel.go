// 猫猫旅行使用官方活动服务。其他成长接口保留原路由。
package upstream

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"workbuddy2api/internal/auth"
)

// growth 域路径（实测）。
const (
	travelStatusPath = "/activity/growth/buddy/travel/status"
	travelDepartPath = "/activity/growth/buddy/travel/depart"
	travelClaimPath  = "/activity/growth/buddy/travel/claim"
	buddyInfoPath    = "/activity/growth/buddy/info"
	travelConfigPath = "/activity/growth/buddy/travel/config"
	streakPath       = "/activity/growth/streak"
)

// Buddy 账号当前猫档案；nil（data.buddy 为 null）表示无猫。
type Buddy struct {
	ID     int64           `json:"id"`
	Name   string          `json:"name"`
	Agreed json.RawMessage `json:"agreed"`
}

// TravelState 猫猫旅行状态。
type TravelState struct {
	State             string `json:"state"` // idle / traveling / arrived
	DailyLimitReached *bool  `json:"daily_limit_reached"`
	BuddyID           int64  `json:"buddy_id"`
	ArriveAt          int64  `json:"arrive_at"`
	ServerNow         int64  `json:"server_now"`
	RecordID          int64  `json:"record_id"`     // 在途/到站记录 id，claim 必带
	RewardCredit      int64  `json:"reward_credit"` // 到站可领奖励积分
}

// growthJSON 发 growth 域请求并解信封；body 为 nil 时不带请求体。
// 错误语义与 doJSON 一致：HTTP 非 2xx / 业务 code != 0 → *Error。
func (c *Client) growthJSON(a *auth.Auth, method, path string, body any) (json.RawMessage, error) {
	return c.growthJSONContext(context.Background(), a, method, path, body)
}

// growthJSONContext 与 growthJSON 同协议，但请求生命周期跟随调用方 ctx。
func (c *Client) growthJSONContext(ctx context.Context, a *auth.Auth, method, path string, body any) (json.RawMessage, error) {
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.chatBase(a)+path, rdr)
	if err != nil {
		return nil, err
	}
	c.BillingHeaders(req, a)
	return c.doJSON(a, req)
}

// TravelSession 将一次巡检绑定到同一登录、同一活动域。只请求国内个人账号。
// 每次发出请求前复核池状态，绝不跟随跳转或尝试备用地址。
type TravelSession struct {
	client  *Client
	account *auth.Auth
	current func() bool
}

func (c *Client) NewTravelSession(a *auth.Auth, current func() bool) *TravelSession {
	return &TravelSession{client: c, account: a, current: current}
}

func (s *TravelSession) valid() bool {
	a := s.account
	return a != nil && !a.SkipTasks && a.NativeRealm() == "cn" && a.EnterpriseID == "" &&
		strings.TrimSpace(a.UID) != "" && strings.TrimSpace(a.AccessTokenValue()) != "" &&
		(s.current == nil || s.current())
}

var (
	ErrTravelUnavailable = errors.New("旅行未开放或目的地不可用")
	ErrBuddySetup        = errors.New("请在官方服务确认协议并完成领养后再开启旅行")
	errTravelReply       = errors.New("无法确认旅行状态")
)

// 拒绝相互覆盖的状态键。普通 map 解码会把前一个拒绝信号静默替换掉。
func travelFields(raw []byte) map[string]json.RawMessage {
	d := json.NewDecoder(bytes.NewReader(raw))
	if first, err := d.Token(); err != nil || first != json.Delim('{') {
		return nil
	}
	out := map[string]json.RawMessage{}
	for d.More() {
		tok, err := d.Token()
		key, ok := tok.(string)
		if err != nil || !ok {
			return nil
		}
		key = strings.ToLower(key)
		var v json.RawMessage
		if _, dup := out[key]; dup || d.Decode(&v) != nil {
			return nil
		}
		out[key] = v
	}
	if last, err := d.Token(); err != nil || last != json.Delim('}') {
		return nil
	}
	if _, err := d.Token(); err != io.EOF {
		return nil
	}
	return out
}

// 活动接口的成功回执必须明确。未知、过期或冲突的信号不能授权下一步写操作。
func (s *TravelSession) request(ctx context.Context, path string, body map[string]int64) (json.RawMessage, error) {
	if !s.valid() || ctx.Err() != nil {
		return nil, errTravelReply
	}
	method := http.MethodGet
	var reader io.Reader
	if body != nil {
		method = http.MethodPost
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, errTravelReply
		}
		reader = bytes.NewReader(raw)
	}
	c, a := s.client, s.account
	req, err := http.NewRequestWithContext(ctx, method, c.billingBase(a)+path, reader)
	if err != nil {
		return nil, errTravelReply
	}
	c.BillingHeaders(req, a)
	req.Header.Set("Cache-Control", "no-store, no-cache")
	client, err := c.clientFor(a, false)
	if err != nil || !s.valid() {
		return nil, errTravelReply
	}
	httpClient := *client
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, errTravelReply
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if err != nil || len(raw) > 1<<20 {
		return nil, errTravelReply
	}
	if ue := HTTPError(resp.StatusCode, resp.Header, string(raw)); ue != nil {
		ue.Msg = "旅行请求未成功"
		return nil, ue
	}
	if resp.StatusCode != http.StatusOK || (resp.Header.Get("Age") != "" && resp.Header.Get("Age") != "0") {
		return nil, errTravelReply
	}
	env := travelFields(raw)
	switch string(env["code"]) {
	case "0", "200", `"0"`, `"200"`:
	default:
		return nil, errTravelReply
	}
	data := travelFields(env["data"])
	if data == nil {
		return nil, errTravelReply
	}
	for _, fields := range []map[string]json.RawMessage{env, data} {
		for _, key := range []string{"active", "enabled", "success"} {
			if flag, ok := fields[key]; ok && string(flag) != "true" {
				return nil, ErrTravelUnavailable
			}
		}
		if flag, ok := fields["agreed"]; ok && string(flag) != "true" {
			return nil, ErrBuddySetup
		}
	}
	if path == travelStatusPath {
		if alternate, ok := data["dailylimitreached"]; ok && string(alternate) != string(data["daily_limit_reached"]) {
			return nil, errTravelReply
		}
		if id, ok := data["buddy_id"]; ok && (string(id) == "0" || string(id) == "null") {
			return nil, errTravelReply
		}
	}
	return env["data"], nil
}

// BuddyInfo 仅接受已开通的有效档案。明确无档案让用户去官方服务手动开通。
func (s *TravelSession) BuddyInfo(ctx context.Context) (*Buddy, error) {
	data, err := s.request(ctx, buddyInfoPath, nil)
	if err != nil {
		return nil, err
	}
	var info struct{ Buddy json.RawMessage }
	if json.Unmarshal(data, &info) != nil || info.Buddy == nil {
		return nil, errTravelReply
	}
	if string(info.Buddy) == "null" {
		return nil, nil
	}
	var b Buddy
	if json.Unmarshal(info.Buddy, &b) != nil || b.ID <= 0 {
		return nil, errTravelReply
	}
	if b.Agreed != nil && string(b.Agreed) != "true" {
		return nil, ErrBuddySetup
	}
	return &b, nil
}

// status 的 arrive_at 与 server_now 有秒和毫秒两种精度。只检查矛盾，不靠本地时钟推断已到站。
func travelMillis(v int64) int64 {
	if v < 0 || v > 253402300799999 || (v > 253402300799 && v < 1_000_000_000_000) {
		return -1
	}
	if v < 1_000_000_000_000 {
		v *= 1000
	}
	return v
}

func (s *TravelSession) Status(ctx context.Context) (*TravelState, error) {
	data, err := s.request(ctx, travelStatusPath, nil)
	if err != nil {
		return nil, err
	}
	var st TravelState
	if json.Unmarshal(data, &st) != nil || st.RecordID < 0 || st.BuddyID < 0 || st.RewardCredit < 0 {
		return nil, errTravelReply
	}
	st.State = strings.ToLower(strings.TrimSpace(st.State))
	st.ArriveAt, st.ServerNow = travelMillis(st.ArriveAt), travelMillis(st.ServerNow)
	if st.ArriveAt < 0 || st.ServerNow < 0 {
		return nil, errTravelReply
	}
	switch st.State {
	case "idle":
		if st.DailyLimitReached == nil {
			return nil, errTravelReply
		}
	case "traveling":
	case "arrived":
		if st.ServerNow > 0 && st.ArriveAt > st.ServerNow {
			return nil, errTravelReply
		}
	default:
		return nil, errTravelReply
	}
	return &st, nil
}

// CheckConfig 只有明确开放且目标仍可用才允许派出。到站只需确认活动开放。
func (s *TravelSession) CheckConfig(ctx context.Context, locationID int64) error {
	data, err := s.request(ctx, travelConfigPath, nil)
	if err != nil {
		return err
	}
	var cfg struct {
		Enabled   bool
		Locations []struct {
			ID      int64
			Enabled json.RawMessage
		}
	}
	if json.Unmarshal(data, &cfg) != nil || !cfg.Enabled || len(cfg.Locations) == 0 {
		return ErrTravelUnavailable
	}
	found := false
	for _, loc := range cfg.Locations {
		if loc.ID <= 0 || (locationID > 0 && loc.ID != locationID) {
			continue
		}
		if locationID > 0 && (found || (loc.Enabled != nil && string(loc.Enabled) != "true")) {
			return ErrTravelUnavailable
		}
		found = true
	}
	if !found {
		return ErrTravelUnavailable
	}
	return nil
}

func (s *TravelSession) Depart(ctx context.Context, locationID int64) error {
	if locationID <= 0 {
		return errTravelReply
	}
	data, err := s.request(ctx, travelDepartPath, map[string]int64{"location_id": locationID})
	if err != nil {
		return err
	}
	var result struct{ State string }
	if json.Unmarshal(data, &result) != nil || (result.State != "" && !strings.EqualFold(strings.TrimSpace(result.State), "traveling")) {
		return errTravelReply
	}
	return nil
}

func (s *TravelSession) Claim(ctx context.Context, recordID int64) (int64, error) {
	if recordID <= 0 {
		return 0, errTravelReply
	}
	data, err := s.request(ctx, travelClaimPath, map[string]int64{"record_id": recordID})
	if err != nil {
		return 0, err
	}
	var result struct {
		Reward *int64 `json:"reward_credit"`
	}
	if json.Unmarshal(data, &result) != nil || result.Reward == nil || *result.Reward < 0 {
		return 0, errTravelReply
	}
	return *result.Reward, nil
}

// GrowthStreak 查询连登天数（只读 oracle）。响应 `data.streak.days`（probe_active.py
// 实测口径：`(s.get("data", {}).get("streak", {}) or {}).get("days")`）。
// GET 失败（HTTP 非 2xx / 业务 code != 0）返回 *Error；缺 streak/days 字段返回 0
// （days==0 即活跃自检的「上报 200 但静默丢弃」告警信号）。
func (c *Client) GrowthStreak(a *auth.Auth) (int, error) {
	data, err := c.growthJSON(a, http.MethodGet, streakPath, nil)
	if err != nil {
		return 0, err
	}
	var resp struct {
		Streak struct {
			Days int `json:"days"`
		} `json:"streak"`
	}
	if err := json.Unmarshal(data, &resp); err != nil {
		return 0, err
	}
	return resp.Streak.Days, nil
}
