package upstream

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"workbuddy2api/internal/auth"
)

var (
	// ErrCheckinStatus 表示尚未获准提交。调用方不得按签到失败重试或追加余额请求。
	ErrCheckinStatus   = errors.New("未能确认签到活动，已跳过签到")
	ErrCheckinInactive = errors.New("签到活动未开放")
	errCheckedIn       = errors.New("今日已签到")
	errCheckinReply    = errors.New("签到响应无效")
)

type checkinMemo struct {
	until   time.Time
	day     int
	outcome error
	session [32]byte
}

// 互斥和等待仍按原账号及访问令牌生效。确认已签还需核对同一代登录，
// 不能因为只轮换了刷新令牌，就继承旧确认或重新发送签到。
type checkinIdentity struct {
	scope, session [32]byte
}

// 各 Client 单独持有。相同账号的状态查询和写操作串行，内存只存摘要与去敏后的结论。
type checkinCache struct {
	locks [64]sync.Mutex
	mu    sync.Mutex
	items map[[32]byte]checkinMemo
}

func (m *checkinCache) load(key checkinIdentity) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	item, ok := m.items[key.scope]
	if !ok {
		return nil
	}
	now := time.Now()
	if now.Before(item.until) && (item.day == 0 || item.day == now.YearDay()) {
		if item.outcome == errCheckedIn && item.session != key.session {
			return ErrCheckinStatus
		}
		return item.outcome
	}
	delete(m.items, key.scope)
	return nil
}

func (m *checkinCache) remember(key checkinIdentity, result error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.items == nil {
		m.items = make(map[[32]byte]checkinMemo)
	}
	if len(m.items) >= 1024 {
		for old := range m.items {
			delete(m.items, old)
			break
		}
	}
	now := time.Now()
	ttl, day := 30*time.Second, now.YearDay()
	var ue *Error
	if errors.As(result, &ue) {
		if ue.Kind == ErrSoftRate || ue.Status == 429 {
			ttl, day = max(5*time.Minute, ue.RetryAfter), 0
		} else if ue.RetryAfter > 0 {
			// 例如 503 也可以指明服务恢复时间，跨午夜同样须等待。
			ttl, day = max(ttl, ue.RetryAfter), 0
		}
	}
	m.items[key.scope] = checkinMemo{now.Add(ttl), day, result, key.session}
}

func (c *Client) checkinKey(a *auth.Auth) checkinIdentity {
	s := a.RefreshSnapshot()
	scope, _ := json.Marshal([]string{a.FilePath, s.UID, s.EnterpriseID, s.NativeRealm(),
		c.billingBase(s), s.Domain, s.AccessToken})
	session, _ := json.Marshal([]any{s.RefreshToken, s.ExpiresAt, s.RefreshSucceededAt})
	return checkinIdentity{sha256.Sum256(scope), sha256.Sum256(session)}
}

// DailyCheckinIfCurrent 复核令牌及调度权限。只缓存已签或不可提交的结论，不复用提交许可。
func (c *Client) DailyCheckinIfCurrent(a *auth.Auth, current func() bool) error {
	if a == nil || strings.TrimSpace(a.AccessTokenValue()) == "" ||
		(a.NativeRealm() == "global") != c.globalOn(a) {
		return ErrCheckinStatus
	}
	key := c.checkinKey(a)
	lock := &c.checkins.locks[key.scope[0]%64]
	lock.Lock()
	defer lock.Unlock()
	active := func() bool {
		return (current == nil || current()) && key == c.checkinKey(a) &&
			(a.NativeRealm() == "global") == c.globalOn(a)
	}
	if !active() {
		return ErrCheckinStatus
	}
	if result := c.checkins.load(key); result != nil {
		// 缓存命中不是第二次真实认证失败，不能重复累计失效次数。
		if errors.Is(result, ErrCheckinStatus) && !errors.Is(result, ErrCheckinInactive) {
			return ErrCheckinStatus
		}
		return result
	}
	day := time.Now().YearDay()
	data, err := c.checkinRequest(a, c.checkinActivityPath(a), active)
	if err == nil {
		if day != time.Now().YearDay() || !active() {
			return ErrCheckinStatus
		}
		err = checkinPermission(data, c.globalOn(a))
	}
	if err != nil {
		if !errors.Is(err, errCheckedIn) {
			err = fmt.Errorf("%w: %w", ErrCheckinStatus, err)
		}
		c.checkins.remember(key, err)
		return err
	}
	_, err = c.checkinRequest(a, dailyCheckinPathV2, active)
	if err == nil || IsAlreadyCheckin(err) {
		if day != time.Now().YearDay() || !active() {
			c.checkins.remember(key, ErrCheckinStatus)
			return ErrCheckinStatus
		}
		c.checkins.remember(key, errCheckedIn)
	} else {
		var ue *Error
		if errors.As(err, &ue) && (ue.StopsReplay() || ue.RetryAfter > 0) {
			c.checkins.remember(key, fmt.Errorf("%w: %w", ErrCheckinStatus, err))
		}
	}
	return err
}

// 国内旧回执可省略 active。国际版必须明确开放，两个签到字段同时存在时须一致。
func checkinPermission(data map[string]json.RawMessage, international bool) error {
	active, hasActive := data["active"]
	if string(active) == "false" {
		return ErrCheckinInactive
	}
	if (hasActive || international) && string(active) != "true" {
		return errCheckinReply
	}
	today := string(data["today_checked_in"])
	// refreshObject 对键名转小写，同时拒绝大小写别名和重复字段。
	if camel := string(data["todaycheckedin"]); camel != "" {
		if today != "" && today != camel {
			return errCheckinReply
		}
		today = camel
	}
	switch today {
	case "true":
		return errCheckedIn
	case "false":
		return nil
	default:
		return errCheckinReply
	}
}

// 状态与签到均要求明确成功的业务码，不跟随重定向，不向管理日志透出上游正文。
func (c *Client) checkinRequest(a *auth.Auth, path string, current func() bool) (map[string]json.RawMessage, error) {
	client, err := c.clientFor(a, false)
	if err != nil {
		return nil, errors.New("签到线路不可用")
	}
	req, err := http.NewRequest(http.MethodPost, c.billingBase(a)+path, strings.NewReader("{}"))
	if err != nil {
		return nil, errCheckinReply
	}
	c.CheckinHeaders(req, a)
	req.Header.Set("Cache-Control", "no-store, no-cache")
	if !current() {
		return nil, ErrCheckinStatus
	}
	httpClient := *client
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, errors.New("签到服务暂时不可用")
	}
	defer resp.Body.Close()
	if age := resp.Header.Values("Age"); len(age) > 1 || len(age) == 1 && age[0] != "0" {
		return nil, errCheckinReply
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if err != nil || len(body) > 1<<20 || !utf8.Valid(body) {
		return nil, errCheckinReply
	}
	if ue := HTTPError(resp.StatusCode, resp.Header, string(body)); ue != nil {
		if path == dailyCheckinPathV2 && (ue.Status == 200 || ue.Status == 400) &&
			(ue.Code == "10001" || ue.Code == "14001") && !StopAuthDispatch(ue.Kind) {
			msg := readErrorSignals(string(body)).text
			if strings.Contains(msg, "已签到") || strings.Contains(msg, "已经签到") ||
				strings.Contains(msg, "already checked in") {
				return nil, errCheckedIn
			}
		}
		ue.Msg = "上游拒绝了签到请求"
		if !numericBusinessCode.MatchString(ue.Code) {
			ue.Code = ""
		}
		return nil, ue
	}
	env, ok := refreshObject(body)
	if resp.StatusCode != http.StatusOK || !ok {
		return nil, errCheckinReply
	}
	switch string(env["code"]) {
	case "0", "200", "\"0\"", "\"200\"":
	default:
		return nil, errCheckinReply
	}
	if path == dailyCheckinPathV2 {
		return nil, nil
	}
	data, ok := refreshObject(env["data"])
	if !ok {
		return nil, errCheckinReply
	}
	return data, nil
}
