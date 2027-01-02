package upstream

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"workbuddy2api/internal/auth"
)

const (
	resourceSummaryPath = "/billing/meter/get-user-resource-summary"
	resourcePaidPath    = "/billing/meter/get-user-resource-paid-packages"
	resourceFreePath    = "/billing/meter/get-user-resource-free-packages"
)

var errResourceUnknown = errors.New("billing data could not be verified")

// ErrUnlimitedEnterprise 表示该企业账号没有数值额度，不能作为零余额回写。
var ErrUnlimitedEnterprise = errors.New("enterprise quota is unlimited")

type expiryRule uint8

const (
	resourceFirst expiryRule = iota // 奖励、加油包和未识别的套餐沿用原有截止顺序
	cycleCapped                     // 取本期结束和资源截止中更早的一个
	monthlyCycle                    // 免费月包仅有多年有效的资源截止时，无法确定本期截止
)

// 只为汇总中出现且需要分桶的套餐补查批次。每类最多一次，查询失败不切换端点。
// 未知商品照常参与余额汇总，不根据金额推测商品类型或月底日期。
var resourceCategories = map[string]struct {
	path string
	rule expiryRule
}{
	"TCACA_code_001_PqouKr6QWV": {resourceFreePath, cycleCapped},
	"TCACA_code_002_AkiJS3ZHF5": {resourcePaidPath, cycleCapped},
	"TCACA_code_003_FAnt7lcmRT": {resourcePaidPath, cycleCapped},
	"TCACA_code_005_maRGyrHhw1": {resourcePaidPath, cycleCapped},
	"TCACA_code_006_DbXS0lrypC": {resourceFreePath, resourceFirst},
	"TCACA_code_007_nzdH5h4Nl0": {resourceFreePath, resourceFirst},
	"TCACA_code_008_cfWoLwvjU4": {resourceFreePath, monthlyCycle},
	"TCACA_code_009_0XmEQc2xOf": {resourcePaidPath, resourceFirst},
	"TCACA_code_023_4xbGhMrE6q": {resourcePaidPath, cycleCapped},
	"TCACA_code_026_BaESVICNoi": {resourcePaidPath, cycleCapped},
	"TCACA_code_027_0FCGVA6vSa": {resourcePaidPath, cycleCapped},
	"TCACA_code_028_NtpWi0jzXs": {resourceFreePath, resourceFirst},
	"TCACA_code_029_6wCGEWquYy": {resourceFreePath, resourceFirst},
	"TCACA_code_030_BjSt89qTvr": {resourceFreePath, resourceFirst},
	"TCACA_code_035_ArVxJcGDsm": {resourceFreePath, monthlyCycle},
	"TCACA_code_036_lupO5WgNdG": {resourcePaidPath, resourceFirst},
	"TCACA_code_037_WxOD3MpI2o": {resourceFreePath, cycleCapped},
	"TCACA_code_038_OhvqZtiPKr": {resourcePaidPath, resourceFirst},
	"TCACA_code_039_KRcQj7wUat": {resourceFreePath, cycleCapped},
	"TCACA_code_040_mi9rCYg46x": {resourceFreePath, cycleCapped},
	"TCACA_code_043_6oIkxT7Z0S": {resourcePaidPath, cycleCapped},
	"TCACA_code_053_E7ena9i4Ov": {resourceFreePath, resourceFirst},
}

// 先按八位小数定点求和，最后一次性转成现有整数接口的单位。
type resourceTotals struct {
	remain, used, size int64
	count              int
	// 只保留能与汇总核对的批次，等最后一次查询返回再统一判断是否已经过期。
	dated []resourceItem
}

type resourceItem struct {
	code               string
	remain, used, size int64
	expiry             time.Time
}

type resourceFields map[string]json.RawMessage

func (f resourceFields) get(keys ...string) json.RawMessage {
	for _, k := range keys {
		if raw := f[k]; raw != nil {
			return raw
		}
	}
	return nil
}

func (f resourceFields) ownedBy(uid, enterpriseID string) bool {
	for _, k := range []string{"uid", "userid", "user_id"} {
		if raw := f[k]; raw != nil {
			var user string
			if json.Unmarshal(raw, &user) != nil || user == "" || user != uid {
				return false
			}
		}
	}
	for _, key := range []string{"enterpriseid", "tenantid", "enterprise_id", "tenant_id"} {
		var id string
		if raw := f[key]; raw != nil && (raw[0] != '"' || json.Unmarshal(raw, &id) != nil || id != enterpriseID) {
			return false
		}
	}
	return true
}

func decodeResource(raw json.RawMessage) (resourceFields, error) {
	var fields resourceFields
	if json.Unmarshal(raw, &fields) != nil || fields == nil {
		return nil, errResourceUnknown
	}
	out := make(resourceFields, len(fields))
	for k, v := range fields {
		out[strings.ToLower(k)] = v
	}
	return out, nil
}

type resourcePage struct {
	kind   string
	rows   []json.RawMessage
	source json.RawMessage
}

func resourceCount(raw json.RawMessage, allowString bool) (uint64, bool) {
	value := string(raw)
	if allowString && len(raw) > 0 && raw[0] == '"' {
		if json.Unmarshal(raw, &value) != nil || len(value) > 10 {
			return 0, false
		}
	}
	n, err := strconv.ParseUint(value, 10, 64)
	return n, err == nil
}

// 只有批次明细响应允许字符串页码。所有分页标志仍须证明这是完整的单页。
func (f resourceFields) completePage(size int, detail bool) bool {
	if (f.get("pagenumber", "pagesize") != nil && f.get("totalcount", "totalpages", "hasmore") == nil) ||
		(f["hasmore"] != nil && string(f["hasmore"]) != "false") {
		return false
	}
	for key, want := range map[string]int{"totalcount": size, "pagenumber": 1, "totalpages": 1} {
		if raw := f[key]; raw != nil {
			if n, ok := resourceCount(raw, detail); !ok || n != uint64(want) {
				return false
			}
		}
	}
	if raw := f["pagesize"]; raw != nil {
		n, ok := resourceCount(raw, detail)
		return ok && n >= uint64(max(1, size)) && n <= math.MaxInt
	}
	return true
}

func resourceList(raw json.RawMessage, uid, enterpriseID string, detail bool) (resourcePage, error) {
	if !validBillingFields(context.Background(), raw, billingDisplay) {
		return resourcePage{}, errResourceUnknown
	}
	for range 5 {
		page, err := decodeResource(raw)
		if err != nil || !page.ownedBy(uid, enterpriseID) || page["error"] != nil ||
			(page["success"] != nil && string(page["success"]) != "true") ||
			(page["ok"] != nil && string(page["ok"]) != "true") {
			break
		}
		if code := page["code"]; code != nil {
			switch string(code) {
			case "0", "200", "\"0\"", "\"200\"":
			default:
				return resourcePage{}, errResourceUnknown
			}
		}
		if page.get("limitnum", "limit_num") != nil {
			if enterpriseID == "" || page.get("data", "response", "accounts", "packages") != nil ||
				(page["limitnum"] != nil && page["limit_num"] != nil) ||
				(page["credit"] != nil && page["used_num"] != nil) {
				break
			}
			return resourcePage{kind: "enterprise", source: raw}, nil
		}
		kind := "packages"
		if page["accounts"] != nil {
			if page["packages"] != nil {
				break
			}
			kind = "accounts"
		}
		if list := page[kind]; list != nil {
			var rows []json.RawMessage
			if enterpriseID != "" || page.get("data", "response") != nil || json.Unmarshal(list, &rows) != nil || rows == nil ||
				!page.completePage(len(rows), detail && kind == "accounts") {
				break
			}
			return resourcePage{kind, rows, raw}, nil
		}
		if page["data"] != nil && page["response"] != nil {
			break
		}
		raw = page.get("data", "response")
	}
	return resourcePage{}, errResourceUnknown
}

// 账单的外层 code=401 可能只重复 HTTP 状态。检查与面板相同的错误层，
// 不采信元数据或回显字段。第二个返回值表示这些对象能否被明确解析。
func billingRateCode(raw []byte, header http.Header) (string, bool) {
	for key, values := range header {
		if strings.EqualFold(key, "WWW-Authenticate") && strings.TrimSpace(strings.Join(values, "")) != "" {
			return "", true
		}
	}
	valid := true
	object := func(data []byte) resourceFields {
		if len(data) == 0 || data[0] != '{' {
			return nil
		}
		fields, ok := uniqueResponseObject(data)
		valid = valid && ok
		return fields
	}
	root := object(bytes.TrimSpace(bytes.TrimPrefix(bytes.TrimSpace(raw), []byte("\xef\xbb\xbf"))))
	failure := object(root["error"])
	nodes := []resourceFields{root, failure, object(root["data"]), object(root["exterror"]), object(failure["data"])}
	if !valid {
		return "", false
	}
	value := func(raw json.RawMessage) string {
		var text string
		if len(raw) != 0 && raw[0] == '"' && json.Unmarshal(raw, &text) == nil {
			return strings.TrimSpace(text)
		}
		return string(raw)
	}
	switch strings.ToLower(value(root["error"])) {
	case "401", "invalid_token", "auth_rejected", "unauthorized":
		return "", true
	}
	rate := ""
	for i, node := range nodes {
		for _, key := range []string{"code", "errcode", "error_code"} {
			switch value(node[key]) {
			case "", "0", "200", "400":
			case "401":
				if i != 0 || key != "code" {
					return "", true
				}
			case "429":
				rate = "429"
			case "6020":
				if rate == "" {
					rate = "6020"
				}
			default:
				return "", true
			}
		}
	}
	return rate, true
}

func (c *Client) resourcePage(a *auth.Auth, path string, body map[string]any) (resourcePage, error) {
	// 认证信息与请求域名取自同一快照，禁止把国际版凭据送到国内域。
	current := a.AccessUnchanged()
	account := a.RefreshSnapshot()
	if account.NativeRealm() == "global" && (!c.globalOn(account) || account.RealmStored() == "cn") {
		return resourcePage{}, &Error{Kind: ErrAuthRealm, Status: http.StatusServiceUnavailable, Msg: authSummary(ErrAuthRealm)}
	}
	buf, err := json.Marshal(body)
	if err != nil {
		return resourcePage{}, errResourceUnknown
	}
	req, err := http.NewRequest(http.MethodPost, c.billingBase(account)+path, bytes.NewReader(buf))
	if err != nil {
		return resourcePage{}, errResourceUnknown
	}
	c.BillingHeaders(req, account)
	base, err := c.clientFor(a, false)
	if err != nil {
		return resourcePage{}, errors.New("billing route is unavailable")
	}
	client := &http.Client{Transport: base.Transport, Timeout: base.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if !current() {
		return resourcePage{}, errResourceUnknown
	}
	resp, err := client.Do(req)
	if err != nil {
		// A transport error can contain the request URL, proxy credentials or headers.
		if errors.Is(err, context.DeadlineExceeded) {
			return resourcePage{}, context.DeadlineExceeded
		}
		return resourcePage{}, errors.New("billing connection failed")
	}
	defer resp.Body.Close()
	if ue := redirectError(resp.StatusCode); ue != nil {
		ue.RetryAfter, _ = ParseRetryAfter(resp.Header)
		return resourcePage{}, ue
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if !current() {
		return resourcePage{}, errResourceUnknown
	}
	// 缓存或截断的账单不能确认登录失败，也不能作为余额恢复证据。
	age := resp.Header.Values("Age")
	if err != nil || len(raw) > 1<<20 || len(age) > 1 || len(age) == 1 && age[0] != "0" {
		wait, _ := ParseRetryAfter(resp.Header)
		if ue := incompleteRejection(resp); ue != nil {
			ue.RetryAfter = wait
			return resourcePage{}, ue
		}
		if wait > 0 {
			return resourcePage{}, &Error{Status: resp.StatusCode, Kind: ErrServer, Msg: "billing request failed", RetryAfter: wait}
		}
		return resourcePage{}, errResourceUnknown
	}
	if ue := HTTPError(resp.StatusCode, resp.Header, string(raw)); ue != nil {
		if IsAuthFailure(ue.Kind) {
			code, valid := billingRateCode(raw, resp.Header)
			// 路由错误或字段冲突的回执不能证明登录失效。
			if !valid || resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed {
				wait, _ := ParseRetryAfter(resp.Header)
				return resourcePage{}, &Error{Status: resp.StatusCode, Kind: ErrAuthGateway, Msg: authSummary(ErrAuthGateway), RetryAfter: wait}
			}
			if resp.StatusCode == http.StatusUnauthorized && ue.Kind == ErrAuthRejected {
				switch code {
				case "429":
					ue.Kind, ue.Code = ErrSoftRate, code
				case "6020":
					ue.Kind, ue.Code = ErrUpstreamQueue, code
				}
			}
		}
		// 部分资源信封使用 code:200，只有完整的成功清单才接受。
		if resp.StatusCode != http.StatusOK || ue.Code != "200" {
			if !StopAuthDispatch(ue.Kind) {
				ue.Msg = "billing request failed"
			}
			return resourcePage{}, ue
		}
	}
	if resp.StatusCode != http.StatusOK {
		return resourcePage{}, errResourceUnknown
	}
	return resourceList(raw, account.UID, account.EnterpriseID, path == resourcePaidPath || path == resourceFreePath)
}

// 企业 credit 是已用额度。无限额没有可加总的数值，调用方应保持未知。
func (c *Client) enterpriseResources(a *auth.Auth, soon time.Duration) (*userResourceResp, error) {
	page, err := c.resourcePage(a, reserveEnterprisePath, map[string]any{})
	if err != nil {
		return nil, err
	}
	if page.kind != "enterprise" {
		return nil, errResourceUnknown
	}
	fields, err := decodeResource(page.source)
	if err != nil {
		return nil, err
	}
	used, err := reserveSummaryAmount(fields.get("credit", "used_num"))
	if err != nil {
		return nil, errResourceUnknown
	}
	limit := fields.get("limitnum", "limit_num")
	if string(limit) == "-1" || string(limit) == "\"-1\"" {
		return nil, ErrUnlimitedEnterprise
	}
	size, err := reserveSummaryAmount(limit)
	if err != nil {
		return nil, errResourceUnknown
	}
	totals := resourceTotals{size: size, used: used, remain: max(0, size-used)}
	expiry := fields.expiry(nil, "cycleendtime", "cycleresettime")
	if soon > 0 && !expiry.IsZero() && totals.remain > 0 {
		totals.dated = []resourceItem{{remain: totals.remain, expiry: expiry}}
	}
	return &userResourceResp{summary: &totals}, nil
}

func resourceExpiry(raw json.RawMessage, strictEpoch bool) time.Time {
	value := string(raw)
	if len(raw) > 0 && raw[0] == '"' {
		if json.Unmarshal(raw, &value) != nil {
			return time.Time{}
		}
		value = strings.TrimSpace(value)
	}
	if n, err := strconv.ParseInt(value, 10, 64); err == nil {
		if len(value) > 13 || value[0] == '+' || n <= 0 {
			return time.Time{}
		}
		// 周期包和旧 Accounts 外层周期仅接受秒或毫秒时间戳，避免占位值阻断补查。
		if strictEpoch && (value[0] == '0' || (len(value) != 10 && len(value) != 13)) {
			return time.Time{}
		}
		if n >= 1e12 {
			n /= 1000
		}
		return time.Unix(n, 0)
	}
	if len(value) == len(time.DateOnly) {
		t, _ := time.ParseInLocation(time.DateOnly, value, softRateResetLoc)
		return t
	}
	if t, err := time.Parse(time.RFC3339, strings.Replace(value, " ", "T", 1)); err == nil {
		return t
	}
	t, _ := time.ParseInLocation(packageEndLayout, strings.Replace(value, "T", " ", 1), softRateResetLoc)
	return t
}

func (f resourceFields) expiry(slice resourceFields, keys ...string) time.Time {
	return f.firstExpiry(slice, false, keys...)
}

// 空值、0 或无效时间不能遮住后续有效字段。同名优先使用外层，
// 已经过期的真实时间仍然有效，不能跳过它把余额计入未来批次。
func (f resourceFields) firstExpiry(slice resourceFields, strictEpoch bool, keys ...string) time.Time {
	for _, key := range keys {
		for _, raw := range []json.RawMessage{f[key], slice[key]} {
			if raw != nil {
				if at := resourceExpiry(raw, strictEpoch); at.Unix() > 0 && at.Unix() < 253402214400 {
					return at
				}
			}
		}
	}
	return time.Time{}
}

func (f resourceFields) singlePeriod(uid string) (resourceFields, error) {
	var periods []json.RawMessage
	if raw := f["sliceperiodusagedetails"]; raw == nil || json.Unmarshal(raw, &periods) != nil || len(periods) != 1 {
		return nil, nil
	}
	period, err := decodeResource(periods[0])
	if err != nil || !period.ownedBy(uid, "") {
		return nil, errResourceUnknown
	}
	return period, nil
}

func (rule expiryRule) deadline(f, period resourceFields, legacy bool) time.Time {
	recurring := rule != resourceFirst
	// 旧 Accounts 未明确按周期计费时仍优先取外层 CycleEndTime。
	var cycle time.Time
	if legacy && !recurring {
		if outer := f.firstExpiry(nil, true, "cycleendtime"); !outer.IsZero() {
			return outer
		}
		cycle = period.expiry(nil, "cycleendtime")
	} else {
		cycle = f.firstExpiry(period, recurring, "cycleendtime")
	}
	if cycle.IsZero() && rule == monthlyCycle {
		return time.Time{}
	}
	resource := f.firstExpiry(period, recurring, "deductionendtime", "expiredtime")
	if resource.IsZero() || (recurring && !cycle.IsZero() && cycle.Before(resource)) {
		return cycle
	}
	return resource
}

func (f resourceFields) accountExpiry(period resourceFields) time.Time {
	var code string
	_ = json.Unmarshal(f["packagecode"], &code)
	return resourceCategories[code].rule.deadline(f, period, true)
}

// 多条同码明细可能跨月、跨年，汇总中的某个截止无法代表它们全部。
func (f resourceFields) packageExpiry(code string, period resourceFields, summary bool) time.Time {
	category := resourceCategories[code]
	if summary && category.path != "" {
		if n, ok := resourceCount(f["totalcount"], true); ok && n > 1 && n <= 9_999_999_999 {
			return time.Time{}
		}
	}
	return category.rule.deadline(f, period, false)
}

// 一次性包明细有时显式返回全零周期。仅接受自身有精确正容量和正余额的整包，
// 仍须经过后续容量、用量和同码汇总核对，不能用更大的整包余额覆盖有效周期。
func (f resourceFields) oneOffDetail() (bool, error) {
	for _, key := range []string{"capacitysizeprecise", "capacityremainprecise"} {
		if f[key] == nil {
			return false, nil
		}
		n, err := reserveSummaryAmount(f[key])
		if err != nil {
			return false, errResourceUnknown
		}
		if n == 0 {
			return false, nil
		}
	}
	for _, key := range []string{"cyclecapacityremainprecise", "cycleremaincapacity", "cyclecapacityremain",
		"cyclecapacitysizeprecise", "cycletotalcapacity", "cyclecapacitysize",
		"cyclecapacityusedprecise", "cycleusedcapacity", "cyclecapacityused"} {
		if f[key] == nil {
			continue
		}
		n, err := reserveSummaryAmount(f[key])
		if err != nil {
			return false, errResourceUnknown
		}
		if n != 0 {
			return false, nil
		}
	}
	return true, nil
}

func resourceItems(page resourcePage, uid string) ([]resourceItem, error) {
	items := make([]resourceItem, 0, len(page.rows))
	seen := make(map[string]bool)
	var sum int64
	for _, raw := range page.rows {
		f, err := decodeResource(raw)
		if err != nil || !f.ownedBy(uid, "") {
			return nil, errResourceUnknown
		}
		slice, err := f.singlePeriod(uid)
		if err != nil {
			return nil, err
		}
		credit, point := false, false
		for _, v := range []json.RawMessage{f["capacityunit"], f["originunit"], slice["capacityunit"], slice["originunit"]} {
			if v != nil {
				var unit string
				if json.Unmarshal(v, &unit) != nil {
					return nil, errResourceUnknown
				}
				switch strings.ToLower(strings.TrimSpace(unit)) {
				case "credit", "credits":
					credit = true
				case "point", "points":
					point = true
				default:
					return nil, errResourceUnknown
				}
			}
		}
		if credit && point {
			return nil, errResourceUnknown
		}
		if point {
			continue
		}
		var p resourceItem
		if json.Unmarshal(f["packagecode"], &p.code) != nil || p.code == "" || strings.TrimSpace(p.code) != p.code ||
			(page.kind == "packages" && seen[strings.ToLower(p.code)]) {
			return nil, errResourceUnknown
		}
		seen[strings.ToLower(p.code)] = true
		p.expiry = f.packageExpiry(p.code, slice, page.kind == "packages")
		for k, v := range slice {
			if f[k] == nil {
				f[k] = v
			}
		}
		// 周期用量不全时不能混入整包余额，否则会高估本周期的可用额度。
		remain := f.get("cyclecapacityremainprecise", "cycleremaincapacity", "cyclecapacityremain")
		size := f.get("cyclecapacitysizeprecise", "cycletotalcapacity", "cyclecapacitysize")
		used := f.get("cyclecapacityusedprecise", "cycleusedcapacity", "cyclecapacityused")
		// #657 仅在完整的个人套餐周期里核对已用量尾差，明细和别名仍按原精度。
		cycleUsed := page.kind == "packages" && size != nil && remain != nil &&
			f["cyclecapacityusedprecise"] == nil && f["cycleusedcapacity"] != nil
		frozen, err := summaryFrozen(f["cyclefrozencapacity"])
		if err != nil || frozen > 0 && (size == nil || used == nil || remain == nil) {
			return nil, errResourceUnknown
		}
		if page.kind == "accounts" && remain != nil && frozen == 0 && zeroResourceField(remain) && zeroResourceField(size) && zeroResourceField(used) {
			oneOff, err := f.oneOffDetail()
			if err != nil {
				return nil, err
			}
			if oneOff {
				remain = nil
			}
		}
		for _, prefix := range []string{"capacity", "sliceperiodcapacity"} {
			if remain != nil || !zeroResourceField(size) || !zeroResourceField(used) {
				break
			}
			remain = f.get(prefix+"remainprecise", prefix+"remain")
			size = f.get(prefix+"sizeprecise", prefix+"size")
			used = f.get(prefix+"usedprecise", prefix+"used")
		}
		p.remain, err = reserveSummaryAmount(remain)
		if err != nil {
			return nil, errResourceUnknown
		}
		if used != nil {
			p.used, err = reserveCycleAmount(used, cycleUsed)
			if err != nil || p.used > math.MaxInt64-p.remain {
				return nil, errResourceUnknown
			}
		}
		if size != nil {
			p.size, err = reserveSummaryAmount(size)
			if err != nil || p.remain > p.size {
				return nil, errResourceUnknown
			}
			if used == nil {
				p.used = p.size - p.remain
			} else {
				p.remain, err = availableCycleCredits(p.size, p.used, p.remain, frozen)
				if err != nil {
					return nil, errResourceUnknown
				}
			}
		} else if used != nil {
			p.size = p.remain + p.used
		}
		if p.remain > math.MaxInt64-sum {
			return nil, errResourceUnknown
		}
		sum += p.remain
		items = append(items, p)
	}
	if len(page.rows) > 0 && len(items) == 0 {
		return nil, errResourceUnknown
	}
	return items, nil
}

func zeroResourceField(raw json.RawMessage) bool {
	if raw == nil {
		return true
	}
	amount, err := reserveSummaryAmount(raw)
	return err == nil && amount == 0
}

func freeSlicePeriod(now time.Time) (string, string) {
	day := now.In(softRateResetLoc).Format(time.DateOnly)
	return day + " 00:00:00", day + " 23:59:59"
}

func (c *Client) personalResources(a *auth.Auth, soon time.Duration) (*userResourceResp, error) {
	current := a.AccessUnchanged()
	page, err := c.resourcePage(a, resourceSummaryPath, map[string]any{})
	if err != nil {
		return nil, err
	}
	if !current() {
		return nil, errResourceUnknown
	}
	if page.kind == "accounts" {
		// 兼容新路径仍返回的旧信封，不发送旧路径请求。
		var resp userResourceResp
		if json.Unmarshal(page.source, &resp.Response.Data) != nil {
			return nil, errResourceUnknown
		}
		// 统一过滤资源点，确保余额、套餐数和到期分桶使用同一批积分包。
		credits := resp.Response.Data.Accounts[:0]
		for i, acct := range resp.Response.Data.Accounts {
			f, err := decodeResource(page.rows[i])
			if err != nil || !f.ownedBy(a.UID, "") {
				return nil, errResourceUnknown
			}
			period, err := f.singlePeriod(a.UID)
			if err != nil {
				return nil, err
			}
			var unit, origin string
			if (period["capacityunit"] != nil && json.Unmarshal(period["capacityunit"], &unit) != nil) ||
				(period["originunit"] != nil && json.Unmarshal(period["originunit"], &origin) != nil) {
				return nil, errResourceUnknown
			}
			if !isCreditPackage(acct.CapacityUnit, acct.OriginUnit) || !isCreditPackage(unit, origin) {
				continue
			}
			key := "capacityremain"
			if acct.CycleCapacitySize > 0 {
				key = "cyclecapacityremain"
			}
			if f[key] == nil || string(f[key]) == "null" {
				return nil, errResourceUnknown
			}
			if soon > 0 {
				acct.expiry = f.accountExpiry(period)
			}
			credits = append(credits, acct)
		}
		resp.Response.Data.Accounts = credits
		return &resp, nil
	}
	packages, err := resourceItems(page, a.UID)
	if err != nil {
		return nil, err
	}
	totals := resourceTotals{count: len(packages)}
	missing := make(map[string]int64)
	for _, p := range packages {
		if p.used > math.MaxInt64-totals.used || p.size > math.MaxInt64-totals.size {
			return nil, errResourceUnknown
		}
		totals.remain += p.remain
		totals.size += p.size
		totals.used += p.used
		if soon > 0 && p.remain > 0 {
			if p.expiry.IsZero() {
				missing[p.code] = p.remain
			} else {
				totals.dated = append(totals.dated, p)
			}
		}
	}
	for _, path := range []string{resourcePaidPath, resourceFreePath} {
		var codes []string
		for code := range missing {
			if resourceCategories[code].path == path {
				codes = append(codes, code)
			}
		}
		if len(codes) == 0 {
			continue
		}
		sort.Strings(codes)
		body := map[string]any{"PageNumber": 1, "PageSize": 200, "Status": []int{0, 3}, "PackageCodes": codes}
		if path == resourcePaidPath {
			body["NeedRenewInfo"] = true
		} else {
			body["SlicePeriodStartTime"], body["SlicePeriodEndTime"] = freeSlicePeriod(time.Now())
		}
		if !current() {
			return nil, errResourceUnknown
		}
		page, err := c.resourcePage(a, path, body)
		if err != nil {
			return nil, err
		}
		if !current() || page.kind != "accounts" {
			return nil, errResourceUnknown
		}
		rows, err := resourceItems(page, a.UID)
		if err != nil {
			return nil, err
		}
		for _, code := range codes {
			var total int64
			var dated []resourceItem
			for _, row := range rows {
				if row.code != code {
					continue
				}
				total += row.remain
				if !row.expiry.IsZero() && row.remain > 0 {
					dated = append(dated, row)
				}
			}
			// 批次之和与汇总不一致时，仅保留汇总余额，不据明细提高选号优先级。
			if total == missing[code] {
				totals.dated = append(totals.dated, dated...)
			}
		}
	}
	return &userResourceResp{summary: &totals}, nil
}
