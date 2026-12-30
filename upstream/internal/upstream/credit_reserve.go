package upstream

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"math"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"workbuddy2api/internal/auth"
)

const (
	reserveEnterprisePath = "/v2/billing/meter/get-enterprise-user-usage"
	reserveScale          = 1_000_000
	reserveSummaryScale   = 100_000_000
	reserveMaxBody        = 1 << 20
)

var (
	errReserveUnknown = errors.New("credit reserve could not be verified")
	zeroMultiplier    = regexp.MustCompile(`^x0(?:\.0+)?$`)
	summaryDecimal    = regexp.MustCompile(`^(?:0|[1-9][0-9]*)(?:\.[0-9]+)?$`)
	summaryID         = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,128}$`)
)

// CheckCreditReserve 只读的请求前准入。floor 是整数积分；空 chatModel 表示
// 搜索、媒体等不能按聊天目录判价的请求。余额未知时连免费例外也不放行。
// 这是一次实时快照，不预计本次消费，也不修改选号权重、冷却或缓存。
func (c *Client) CheckCreditReserve(ctx context.Context, a *auth.Auth, floor int64, chatModel string) (ok bool, err error) {
	if floor <= 0 {
		return true, nil
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if c == nil || a == nil {
		return false, errReserveUnknown
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	unchanged := a.AccessUnchanged()
	token, domain, realm := a.AccessTokenValue(), a.DomainValue(), a.Realm()
	uid, enterpriseID := a.UID, a.EnterpriseID
	enterprise := enterpriseID != ""
	// 保底只信任当前账号的官方域。global 对话声明 X-No-Enterprise-Id，
	// 企业账单无法证明它实际使用的额度；也不能把 global 凭证送到 CN。
	billing, chat := defaultBillingBaseCN, defaultChatBaseCN
	if realm == "global" {
		if enterprise {
			return false, errReserveUnknown
		}
		billing, chat = defaultGlobalBase, defaultGlobalBase
	}
	if strings.TrimSpace(token) == "" || strings.TrimSpace(enterpriseID) != enterpriseID ||
		(strings.Contains(domain, "://") && strings.TrimRight(domain, "/") != chat) ||
		realm != auth.ResolveRealm(a.RealmStored(), domain) || c.billingBase(a) != billing || c.chatBase(a) != chat {
		return false, errReserveUnknown
	}
	// 保活可能在两个请求之间刷新 token / domain。决策不得跨凭据或跨域。
	current := func() bool {
		return unchanged() && a.UID == uid && a.EnterpriseID == enterpriseID &&
			a.AccessTokenValue() == token && a.DomainValue() == domain && a.Realm() == realm
	}
	defer func() {
		var ue *Error
		if errors.As(err, &ue) && ue.StopsReplay() {
			ok = false // 即便检查期间凭据更新，也不得对另一账号重放已拒绝的请求。
			return
		}
		if ctx.Err() != nil {
			ok, err = false, ctx.Err()
		} else if !current() {
			ok, err = false, errReserveUnknown
		}
	}()

	base, err := c.clientFor(a, false)
	if err != nil {
		return false, errReserveUnknown
	}
	client := credentialClient(base)
	path, scale := resourceSummaryPath, int64(reserveSummaryScale)
	if enterprise {
		path, scale = reserveEnterprisePath, reserveScale
	} else if uid == "" || strings.TrimSpace(uid) != uid {
		return false, errReserveUnknown
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, billing+path, strings.NewReader("{}"))
	if err != nil {
		return false, errReserveUnknown
	}
	c.BillingHeaders(req, a)
	if !current() || req.Header.Get("Authorization") != "Bearer "+token || req.Header.Get("X-User-Id") != uid {
		return false, errReserveUnknown
	}
	data, err := readReserveData(client, req)
	if err != nil {
		return false, err
	}
	remain, err := reserveBalance(data, enterprise, uid)
	if err != nil {
		return false, err
	}
	if floor <= math.MaxInt64/scale && remain > floor*scale {
		return true, nil
	}
	if chatModel == "" || strings.TrimSpace(chatModel) != chatModel {
		return false, nil
	}

	// 只认本次 /v3/config 的唯一精确 ID。副目录可能同 ID 不同价格；
	// FetchModels 还会回退、合并、写缓存，不能用于这个判定。
	req, err = c.newV3Request(ctx, a)
	if err != nil || req.URL.String() != chat+v3ConfigPath || !current() ||
		req.Header.Get("Authorization") != "Bearer "+token {
		return false, errReserveUnknown
	}
	if enterprise {
		req.Header.Set("X-Enterprise-Id", enterpriseID)
		req.Header.Set("X-Tenant-Id", enterpriseID)
	}
	data, err = readReserveData(client, req)
	if err != nil {
		return false, err
	}
	return reserveFreeChat(data, chatModel)
}

func reserveFreeChat(data json.RawMessage, chatModel string) (bool, error) {
	var catalog struct{ Models []dynModelEntry }
	if json.Unmarshal(data, &catalog) != nil || len(catalog.Models) == 0 {
		return false, errReserveUnknown
	}
	found := false
	for _, m := range catalog.Models {
		if m.ID != chatModel {
			continue
		}
		if found || m.Disabled || m.MaxOutputTokens < 0 || nonChatModel(m.ID, m.MaxOutputTokens, m.Tags) ||
			!zeroMultiplier.MatchString(m.Credits) {
			return false, nil
		}
		found = true
	}
	return found, nil
}

// 不能复用 doJSON 的宽松默认 code=0 或含响应片段的错误。总超时覆盖
// 余额与后续目录查询；对解压后的正文额外读 1 字节，拒绝截断。
func readReserveData(client *http.Client, req *http.Request) (json.RawMessage, error) {
	if req.Context().Err() != nil {
		return nil, req.Context().Err()
	}
	req.Header.Set("Cache-Control", "no-cache, no-store")
	resp, err := client.Do(req)
	if err != nil {
		return nil, errReserveUnknown
	}
	defer resp.Body.Close()
	if ue := redirectError(resp.StatusCode); ue != nil {
		return nil, ue
	}
	if age := resp.Header.Values("Age"); len(age) > 1 || len(age) == 1 && age[0] != "0" {
		if ue := incompleteRejection(resp); ue != nil {
			return nil, ue
		}
		return nil, errReserveUnknown
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, reserveMaxBody+1))
	if err != nil || len(raw) > reserveMaxBody || req.Context().Err() != nil || !utf8.Valid(raw) {
		if ue := incompleteRejection(resp); ue != nil {
			return nil, ue
		}
		return nil, errReserveUnknown
	}
	// 保留明确拒绝及等待指示，绝不透传原始账单。
	if ue := HTTPError(resp.StatusCode, resp.Header, string(raw)); ue != nil {
		if StopAuthDispatch(ue.Kind) {
			return nil, ue
		}
		if ue.StopsReplay() {
			ue.Msg = "Credit reserve check was rejected."
			return nil, ue
		}
		return nil, errReserveUnknown
	}
	if resp.StatusCode != http.StatusOK {
		return nil, errReserveUnknown
	}
	var envelope struct {
		Code *int
		Data json.RawMessage
	}
	if json.Unmarshal(raw, &envelope) != nil || envelope.Code == nil || *envelope.Code != 0 ||
		len(envelope.Data) == 0 || !validBillingFields(req.Context(), raw, true) {
		return nil, errReserveUnknown
	}
	if req.URL.Path == resourceSummaryPath {
		if _, err := reserveSummaryFields(raw, req.Header.Get("X-User-Id"), "code", "data", "message", "msg",
			"success", "ok", "traceid", "requestid", "trace_id", "request_id"); err != nil {
			return nil, err
		}
	}
	return envelope.Data, nil
}

// encoding/json 会合并重复键，可能把付费条目覆盖为免费，或混合两份账单。
// null 对字符串、bool 等字段也会静默保留零值。按结构逐层检查，显式限制深度。
func validBillingFields(ctx context.Context, raw []byte, reserve bool) bool {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var visit func(int, string) bool
	visit = func(depth int, field string) bool {
		if depth > 48 || ctx.Err() != nil {
			return false
		}
		t, err := dec.Token()
		if err != nil {
			return false
		}
		if t == nil {
			switch field {
			case "CYCLEENDTIME":
				// 展示时可以回退到其他到期字段，准入时不接受不明确的有效期。
				return !reserve
			case "CAPACITYUNIT", "ORIGINUNIT", "TOTALCOUNT", "DISABLED", "TAGS", "MAXOUTPUTTOKENS":
				return false
			}
		}
		if t != json.Delim('{') && t != json.Delim('[') {
			return true
		}
		keys := make(map[string]bool)
		for dec.More() {
			var key string
			if t == json.Delim('{') {
				k, err := dec.Token()
				name, ok := k.(string)
				if err != nil || !ok {
					return false
				}
				key = strings.ToUpper(name)
				if keys[key] {
					return false
				}
				keys[key] = true
			}
			if !visit(depth+1, key) {
				return false
			}
		}
		_, err = dec.Token()
		return err == nil
	}
	return visit(0, "")
}

// 企业额度沿用六位 JSON 数字。个人 summary 还会下发八位十进制字符串。
// 两种格式均拒绝指数、负值、静默截断和整数溢出。
func reserveFixed(amount, padding string) (int64, error) {
	if len(amount) > 32 || !summaryDecimal.MatchString(amount) {
		return 0, errReserveUnknown
	}
	whole, fraction, _ := strings.Cut(amount, ".")
	fraction = strings.TrimRight(fraction, "0")
	if len(fraction) > len(padding) {
		return 0, errReserveUnknown
	}
	units, err := strconv.ParseInt(whole+fraction+padding[len(fraction):], 10, 64)
	if err != nil {
		return 0, errReserveUnknown
	}
	return units, nil
}

type reserveAmount struct {
	units int64
	set   bool
}

func (v *reserveAmount) UnmarshalJSON(raw []byte) error {
	units, err := reserveFixed(string(raw), "000000")
	if err != nil {
		return err
	}
	v.units, v.set = units, true
	return nil
}

func reserveBalance(data json.RawMessage, enterprise bool, uid string) (int64, error) {
	if !enterprise {
		return reserveSummaryBalance(data, uid)
	}
	// 企业专用接口的 credit 是本周期已用，limitNum 是分配额度。
	// 不限量(-1)与未知的响应均不构成可核验的数值余额。
	var e struct {
		LimitNum, Credit reserveAmount
		CycleEndTime     string
	}
	if json.Unmarshal(data, &e) != nil || !e.LimitNum.set || !e.Credit.set || e.Credit.units > e.LimitNum.units {
		return 0, errReserveUnknown
	}
	if e.CycleEndTime != "" {
		at, err := time.ParseInLocation(packageEndLayout, strings.Replace(e.CycleEndTime, "T", " ", 1), softRateResetLoc)
		if err != nil || !at.After(time.Now()) {
			return 0, errReserveUnknown
		}
	}
	return e.LimitNum.units - e.Credit.units, nil
}

// 仅消费准入使用严格的 summary 格式。拒绝企业字段、混合的明细/汇总、
// 新增的未知分页/额度口径。若账单回显了归属，须与本次实际凭据的 UID 一致。
func reserveSummaryFields(raw json.RawMessage, uid string, allowed ...string) (resourceFields, error) {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || fields == nil {
		return nil, errReserveUnknown
	}
	out := make(resourceFields, len(fields))
	for key, v := range fields {
		key = strings.ToLower(key)
		if string(v) == "null" || out[key] != nil {
			return nil, errReserveUnknown
		}
		switch key {
		case "uid", "userid", "user_id":
			var id string
			if json.Unmarshal(v, &id) != nil || id != uid {
				return nil, errReserveUnknown
			}
		default:
			if !slices.Contains(allowed, key) {
				return nil, errReserveUnknown
			}
			switch key {
			case "message", "msg", "traceid", "requestid", "trace_id", "request_id", "packagename":
				if v[0] != '"' {
					return nil, errReserveUnknown
				}
			case "success", "ok":
				if string(v) != "true" {
					return nil, errReserveUnknown
				}
			}
		}
		out[key] = v
	}
	return out, nil
}

func reserveSummaryExpiry(raw json.RawMessage) bool {
	if raw[0] == '"' {
		var s string
		if json.Unmarshal(raw, &s) != nil || len(s) != 19 {
			return false
		}
		at, err := time.ParseInLocation(packageEndLayout, strings.Replace(s, "T", " ", 1), softRateResetLoc)
		return err == nil && at.After(time.Now())
	}
	n, err := strconv.ParseInt(string(raw), 10, 64)
	return err == nil && (len(raw) == 10 && n > time.Now().Unix() || len(raw) == 13 && n > time.Now().UnixMilli())
}

func reserveSummaryAmount(raw json.RawMessage) (int64, error) {
	s := string(raw)
	if len(raw) > 0 && raw[0] == '"' {
		if json.Unmarshal(raw, &s) != nil {
			return 0, errReserveUnknown
		}
	}
	return reserveFixed(s, "00000000")
}

func summaryCount(raw json.RawMessage) bool {
	if len(raw) == 0 || raw[0] < '0' || raw[0] > '9' {
		return false
	}
	_, err := strconv.ParseInt(string(raw), 10, 64)
	return err == nil
}

func summaryFrozen(raw json.RawMessage) (int64, error) {
	if raw == nil {
		return 0, nil
	}
	return reserveSummaryAmount(raw)
}

// 两种账单口径都只扣一次冻结额。按减法逐步核对，避免相加溢出。
func availableCycleCredits(size, used, remain, frozen int64) (int64, error) {
	if used > size || remain > size-used {
		return 0, errReserveUnknown
	}
	if size-used-remain == frozen {
		return remain, nil
	}
	if size-used == remain && frozen <= remain {
		return remain - frozen, nil
	}
	return 0, errReserveUnknown
}

type summaryTotals struct {
	size, used, remain, frozen, available int64
}

type summaryPackage struct {
	fields resourceFields
	totals summaryTotals
}

func (t *summaryTotals) add(p summaryTotals) bool {
	// 已验证的套餐各金额都非负且不超过 size。
	if p.size > math.MaxInt64-t.size {
		return false
	}
	t.size += p.size
	t.used += p.used
	t.remain += p.remain
	t.frozen += p.frozen
	t.available += p.available
	return true
}

// 汇总只作交叉核验，不能代替套餐或增加可用积分。
func (t summaryTotals) matches(key string, n int64) bool {
	switch key {
	case "credits", "totalcredits":
		return n == t.size || n == t.remain || n == t.available
	case "remaincredits", "remainingcredits", "availablecredits":
		return n == t.available
	case "usedcredits":
		return n == t.used
	case "frozencredits":
		return n == t.frozen
	}
	return false
}

func reserveSummaryBalance(data json.RawMessage, uid string) (int64, error) {
	page, err := reserveSummaryFields(data, uid, "packages", "totalcount", "pagenumber", "pagesize", "hasmore",
		"totalpages", "success", "ok", "traceid", "requestid", "trace_id", "request_id", "totalcredits", "creditgroups")
	var packages []json.RawMessage
	if err != nil || json.Unmarshal(page["packages"], &packages) != nil || len(packages) == 0 || len(packages) > 100 {
		return 0, errReserveUnknown
	}
	if (page["pagenumber"] != nil || page["pagesize"] != nil) &&
		page["totalcount"] == nil && page["totalpages"] == nil && page["hasmore"] == nil {
		return 0, errReserveUnknown
	}
	for k, want := range map[string]string{
		"totalcount": strconv.Itoa(len(packages)), "pagenumber": "1", "totalpages": "1", "hasmore": "false",
	} {
		if raw := page[k]; raw != nil && string(raw) != want {
			return 0, errReserveUnknown
		}
	}
	if raw := page["pagesize"]; raw != nil {
		n, err := strconv.ParseInt(string(raw), 10, 64)
		if err != nil || n < int64(len(packages)) {
			return 0, errReserveUnknown
		}
	}

	seen := make(map[string]bool)
	credits := make(map[string]summaryPackage)
	var totals summaryTotals
	for _, raw := range packages {
		item, err := reserveSummaryFields(raw, uid, "packagecode", "packageid", "packagename", "capacityunit",
			"originunit", "status", "cycletotalcapacity", "cycleusedcapacity", "cycleremaincapacity",
			"cycleendtime", "deductionendtime", "expiredtime", "cyclefrozencapacity", "totalcount")
		if err != nil {
			return 0, err
		}
		// 套餐内的 TotalCount 与外层的完整分页证明无关。
		if n := item["totalcount"]; n != nil && !summaryCount(n) {
			return 0, errReserveUnknown
		}
		var code string
		for _, field := range []string{"packagecode", "packageid"} {
			if field == "packageid" && item[field] == nil {
				continue
			}
			var id string
			if json.Unmarshal(item[field], &id) != nil || !summaryID.MatchString(id) {
				return 0, errReserveUnknown
			}
			key := field + ":" + strings.ToLower(id)
			if seen[key] {
				return 0, errReserveUnknown
			}
			seen[key] = true
			if field == "packagecode" {
				code = id
			}
		}
		if status := item["status"]; status != nil && string(status) != "0" {
			return 0, errReserveUnknown
		}
		for _, k := range []string{"cycleendtime", "deductionendtime", "expiredtime"} {
			if item[k] != nil && !reserveSummaryExpiry(item[k]) {
				return 0, errReserveUnknown
			}
		}
		var unit, origin string
		if json.Unmarshal(item["capacityunit"], &unit) != nil || item["originunit"] != nil &&
			(json.Unmarshal(item["originunit"], &origin) != nil || strings.ToLower(origin) != strings.ToLower(unit)) {
			return 0, errReserveUnknown
		}
		size, e1 := reserveSummaryAmount(item["cycletotalcapacity"])
		used, e2 := reserveSummaryAmount(item["cycleusedcapacity"])
		remain, e3 := reserveSummaryAmount(item["cycleremaincapacity"])
		frozen, e4 := summaryFrozen(item["cyclefrozencapacity"])
		available, e5 := availableCycleCredits(size, used, remain, frozen)
		if e1 != nil || e2 != nil || e3 != nil || e4 != nil || e5 != nil {
			return 0, errReserveUnknown
		}
		switch strings.ToLower(unit) {
		case "point", "points":
			continue
		case "credit", "credits":
			row := summaryTotals{size: size, used: used, remain: remain, frozen: frozen, available: available}
			if !totals.add(row) {
				return 0, errReserveUnknown
			}
			credits[code] = summaryPackage{item, row}
		default:
			return 0, errReserveUnknown
		}
	}
	if raw := page["totalcredits"]; raw != nil {
		if n, err := reserveSummaryAmount(raw); err != nil || !totals.matches("totalcredits", n) {
			return 0, errReserveUnknown
		}
	}
	if len(credits) == 0 || !totals.validCreditGroups(page["creditgroups"], uid, credits) {
		return 0, errReserveUnknown
	}
	return totals.available, nil
}

func sameSummaryValue(a, b json.RawMessage) bool {
	if bytes.Equal(a, b) {
		return true
	}
	var x, y string
	return len(a) > 0 && len(b) > 0 && a[0] == '"' && b[0] == '"' &&
		json.Unmarshal(a, &x) == nil && json.Unmarshal(b, &y) == nil && x == y
}

// 分组里的套餐只能引用已核验的积分包。若附带整行，所有字段都必须相同。
func (t *summaryTotals) addGroupPackage(ref resourceFields, full bool, credits map[string]summaryPackage, seen map[string]bool) bool {
	var code string
	if ref["packagecode"] != nil || full {
		if json.Unmarshal(ref["packagecode"], &code) != nil {
			return false
		}
	} else {
		for key, pkg := range credits {
			if sameSummaryValue(pkg.fields["packageid"], ref["packageid"]) {
				code = key
				break
			}
		}
	}
	pkg, ok := credits[code]
	if !ok || seen[code] || (full && !maps.EqualFunc(pkg.fields, ref, sameSummaryValue)) ||
		(ref["packageid"] != nil && !sameSummaryValue(pkg.fields["packageid"], ref["packageid"])) {
		return false
	}
	seen[code] = true
	return t.add(pkg.totals)
}

func (t *summaryTotals) addGroupReferences(group resourceFields, credits map[string]summaryPackage, seen map[string]bool) bool {
	if group["packagecode"] != nil || group["packageid"] != nil {
		return group["packages"] == nil && t.addGroupPackage(group, false, credits, seen)
	}
	var rows []json.RawMessage
	if json.Unmarshal(group["packages"], &rows) != nil || len(rows) == 0 || len(rows) > len(credits) {
		return false
	}
	for _, row := range rows {
		ref, err := decodeResource(row)
		if err != nil || !t.addGroupPackage(ref, true, credits, seen) {
			return false
		}
	}
	return true
}

// CreditGroups 是附加展示信息。分组不能替代 Packages、改变分页或累加到余额。
// 只接受可识别的展示字段。若分组还报告金额，各组须使用相同口径且合计与套餐相符。
func (t summaryTotals) validCreditGroups(raw json.RawMessage, uid string, credits map[string]summaryPackage) bool {
	if raw == nil {
		return true
	}
	var groups []json.RawMessage
	if json.Unmarshal(raw, &groups) != nil || groups == nil || len(groups) > 100 {
		return false
	}
	seen := make(map[string]bool)
	sums := make(map[string]int64)
	for i, raw := range groups {
		group, err := reserveSummaryFields(raw, uid, "status", "success", "ok", "capacityunit", "originunit",
			"group", "groupid", "groupname", "grouptype", "creditgroup", "creditgroupid", "creditgroupname",
			"creditgrouptype", "credittype", "name", "id", "type", "code", "label", "title", "description",
			"packages", "packagecode", "packageid", "packagename", "credits", "totalcredits", "usedcredits",
			"remaincredits", "remainingcredits", "availablecredits", "frozencredits")
		if err != nil {
			return false
		}
		var referenced summaryTotals
		hasReference := group.get("packagecode", "packageid", "packages") != nil
		if hasReference && !referenced.addGroupReferences(group, credits, seen) {
			return false
		}
		var unit string
		hasContent := hasReference
		amounts := 0
		for key, v := range group {
			var s string
			switch key {
			case "uid", "userid", "user_id", "ok", "success", "packagecode", "packageid", "packages":
				continue
			case "status":
				if string(v) != "0" {
					return false
				}
			case "capacityunit", "originunit":
				if json.Unmarshal(v, &s) != nil {
					return false
				}
				s = strings.ToLower(s)
				if (s != "credit" && s != "credits") || (unit != "" && s != unit) {
					return false
				}
				unit = s
			case "credits", "totalcredits", "usedcredits", "remaincredits", "remainingcredits", "availablecredits", "frozencredits":
				n, err := reserveSummaryAmount(v)
				sum, present := sums[key]
				if err != nil || n > math.MaxInt64-sum || (i > 0 && !present) || (hasReference && !referenced.matches(key, n)) {
					return false
				}
				sums[key] = sum + n
				amounts++
				hasContent = true
			default:
				if !summaryCount(v) && (json.Unmarshal(v, &s) != nil || strings.TrimSpace(s) == "") {
					return false
				}
				hasContent = true
			}
		}
		if !hasContent || amounts != len(sums) {
			return false
		}
	}
	var totals, balances int
	for key, n := range sums {
		if !t.matches(key, n) {
			return false
		}
		switch key {
		case "credits", "totalcredits":
			totals++
		case "remaincredits", "remainingcredits", "availablecredits":
			balances++
		}
	}
	return totals <= 1 && balances <= 1
}
