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

const resourceSummaryPath = "/billing/meter/get-user-resource-summary"

var errResourceUnknown = errors.New("billing data could not be verified")

// ErrUnlimitedEnterprise 表示该企业账号没有数值额度，不能作为零余额回写。
var ErrUnlimitedEnterprise = errors.New("enterprise quota is unlimited")

// 仅在缺失到期且需要分桶时，按汇总中出现的商品编号补查相应批次。
// 新商品不依赖此表即可参与汇总。每一类最多一次请求，失败不再切换端点。
var resourceCategories = map[string]string{
	"TCACA_code_002_AkiJS3ZHF5": "paid", "TCACA_code_009_0XmEQc2xOf": "paid",
	"TCACA_code_023_4xbGhMrE6q": "paid", "TCACA_code_026_BaESVICNoi": "paid",
	"TCACA_code_027_0FCGVA6vSa": "paid", "TCACA_code_038_OhvqZtiPKr": "paid",
	"TCACA_code_007_nzdH5h4Nl0": "free", "TCACA_code_008_cfWoLwvjU4": "free",
	"TCACA_code_028_NtpWi0jzXs": "free", "TCACA_code_029_6wCGEWquYy": "free",
	"TCACA_code_030_BjSt89qTvr": "free",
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

func resourceList(raw json.RawMessage, uid, enterpriseID string) (resourcePage, error) {
	if !validBillingFields(context.Background(), raw, false) {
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
				(page.get("pagenumber", "pagesize") != nil && page.get("totalcount", "totalpages", "hasmore") == nil) ||
				(page["totalcount"] != nil && string(page["totalcount"]) != strconv.Itoa(len(rows))) ||
				(page["hasmore"] != nil && string(page["hasmore"]) != "false") ||
				(page["pagenumber"] != nil && string(page["pagenumber"]) != "1") ||
				(page["totalpages"] != nil && string(page["totalpages"]) != "1") {
				break
			}
			if rawSize := page["pagesize"]; rawSize != nil {
				size, err := strconv.Atoi(string(rawSize))
				if err != nil || size < max(1, len(rows)) {
					break
				}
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
	raw, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if err != nil || len(raw) > 1<<20 || !current() {
		return resourcePage{}, errResourceUnknown
	}
	if ue := HTTPError(resp.StatusCode, resp.Header, string(raw)); ue != nil {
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
	return resourceList(raw, account.UID, account.EnterpriseID)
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

func resourceExpiry(raw json.RawMessage) time.Time {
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

// 空值、0 或无效时间不能遮住后续有效字段。同名优先使用外层，
// 已经过期的真实时间仍然有效，不能跳过它把余额计入未来批次。
func (f resourceFields) expiry(slice resourceFields, keys ...string) time.Time {
	for _, key := range keys {
		for _, raw := range []json.RawMessage{f[key], slice[key]} {
			if raw != nil {
				if at := resourceExpiry(raw); at.Unix() > 0 && at.Unix() < 253402214400 {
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

// 旧 Accounts 的有效外层 UTC+8 墙钟优先。仅缺失或占位时才读取其他日期。
func (f resourceFields) accountExpiry(period resourceFields) time.Time {
	var raw string
	if value := f["cycleendtime"]; value != nil && json.Unmarshal(value, &raw) == nil {
		at, err := time.ParseInLocation(packageEndLayout, strings.TrimSpace(raw), softRateResetLoc)
		if err == nil && at.Unix() > 0 && at.Unix() < 253402214400 {
			return at
		}
	}
	if at := f.expiry(period, "deductionendtime", "expiredtime"); !at.IsZero() {
		return at
	}
	return period.expiry(nil, "cycleendtime")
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
		for k, v := range slice {
			if f[k] == nil {
				f[k] = v
			}
		}
		// 周期用量不全时不能混入整包余额，否则会高估本周期的可用额度。
		remain := f.get("cyclecapacityremainprecise", "cycleremaincapacity", "cyclecapacityremain")
		size := f.get("cyclecapacitysizeprecise", "cycletotalcapacity", "cyclecapacitysize")
		used := f.get("cyclecapacityusedprecise", "cycleusedcapacity", "cyclecapacityused")
		frozen, err := summaryFrozen(f["cyclefrozencapacity"])
		if err != nil || frozen > 0 && (size == nil || used == nil || remain == nil) {
			return nil, errResourceUnknown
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
			p.used, err = reserveSummaryAmount(used)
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
		p.expiry = f.expiry(slice, "deductionendtime", "expiredtime", "cycleendtime")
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
	for _, kind := range []string{"paid", "free"} {
		var codes []string
		for code := range missing {
			if resourceCategories[code] == kind {
				codes = append(codes, code)
			}
		}
		if len(codes) == 0 {
			continue
		}
		sort.Strings(codes)
		body := map[string]any{"PageNumber": 1, "PageSize": 200, "Status": []int{0, 3}, "PackageCodes": codes}
		if kind == "paid" {
			body["NeedRenewInfo"] = true
		} else {
			body["SlicePeriodStartTime"], body["SlicePeriodEndTime"] = freeSlicePeriod(time.Now())
		}
		if !current() {
			return nil, errResourceUnknown
		}
		page, err := c.resourcePage(a, "/billing/meter/get-user-resource-"+kind+"-packages", body)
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
