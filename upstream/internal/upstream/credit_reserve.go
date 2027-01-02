package upstream

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"math"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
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

// A caller may rely on errors.Is(err, errReserveUnknown), but must never
// forward a billing response, an account identifier or a raw transport error.
type reserveFailure string

const (
	reserveBadSchema  reserveFailure = "schema"
	reserveBadGroup   reserveFailure = "group_mismatch"
	reserveWrongOwner reserveFailure = "identity"
	reserveIncomplete reserveFailure = "incomplete"
	reserveBadAmount  reserveFailure = "amount"
	reserveTimeout    reserveFailure = "timeout"
)

func (reserveFailure) Error() string { return errReserveUnknown.Error() }
func (reserveFailure) Unwrap() error { return errReserveUnknown }

// ReserveFailureReason 只给调用方提供固定类别。余额不高于保留值且无免费例外时，
// 检查返回 false, nil。此处不把无错误或不认识的错误推断成余额不足。
func ReserveFailureReason(err error) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	var failure reserveFailure
	if errors.As(err, &failure) {
		switch failure {
		case reserveBadSchema, reserveBadGroup, reserveWrongOwner, reserveIncomplete, reserveBadAmount, reserveTimeout:
			return string(failure)
		}
	}
	return "unverified"
}

func reserveReadFailure(err error) error {
	var network net.Error
	if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &network) && network.Timeout() {
		return reserveTimeout
	}
	return errReserveUnknown
}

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
			ok, err = false, reserveWrongOwner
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
		return false, reserveWrongOwner
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, billing+path, strings.NewReader("{}"))
	if err != nil {
		return false, errReserveUnknown
	}
	c.BillingHeaders(req, a)
	if !current() || req.Header.Get("Authorization") != "Bearer "+token || req.Header.Get("X-User-Id") != uid ||
		req.Header.Get("X-Enterprise-Id") != enterpriseID || req.Header.Get("X-Tenant-Id") != enterpriseID {
		return false, reserveWrongOwner
	}
	data, err := readReserveData(client, req)
	if err != nil {
		return false, err
	}
	remain, err := reserveBalance(data, uid, enterpriseID)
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
		return nil, reserveReadFailure(err)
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
		return nil, reserveReadFailure(err)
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
	mode := billingReserve
	switch req.URL.Path {
	case resourceSummaryPath:
		mode = billingPersonalReserve
	case reserveEnterprisePath:
		mode = billingEnterpriseReserve
	}
	if !validBillingFields(req.Context(), raw, mode) || json.Unmarshal(raw, &envelope) != nil || envelope.Code == nil {
		return nil, reserveBadSchema
	}
	if *envelope.Code != 0 {
		return nil, errReserveUnknown
	}
	if len(envelope.Data) == 0 || envelope.Data[0] != '{' {
		return nil, reserveBadSchema
	}
	switch mode {
	case billingEnterpriseReserve:
		if _, err := reserveEnterpriseFields(raw, req.Header.Get("X-User-Id"), req.Header.Get("X-Enterprise-Id"), true); err != nil {
			return nil, err
		}
	case billingPersonalReserve:
		if _, err := reserveSummaryFields(raw, req.Header.Get("X-User-Id"), "code", "data", "message", "msg",
			"success", "ok", "traceid", "requestid", "trace_id", "request_id"); err != nil {
			return nil, err
		}
	}
	return envelope.Data, nil
}

type billingFieldMode uint8

const (
	billingDisplay billingFieldMode = iota
	billingReserve
	billingEnterpriseReserve
	billingPersonalReserve
)

func reserveASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// encoding/json 会合并重复键，可能把付费条目覆盖为免费，或混合两份账单。
// null 对字符串、bool 等字段也会静默保留零值。按结构逐层检查，显式限制深度。
func validBillingFields(ctx context.Context, raw []byte, mode billingFieldMode) bool {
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
		if mode == billingPersonalReserve {
			// 保留整数负号。个人账单的 null 由对应字段校验，以区分账号与分组错误。
			if t == json.Number("-0") {
				return false
			}
		} else if t == nil {
			switch field {
			case "CYCLEENDTIME":
				// 展示时可以回退到其他到期字段。企业账单在核对归属后检查并报告过期原因。
				return mode == billingDisplay || mode == billingEnterpriseReserve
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
				// 个人保底账单的协议键均为 ASCII。拒绝大小写折叠后与已知键
				// 重合的兼容字符，展示值中的中文等 Unicode 文本仍可使用。
				if err != nil || !ok || mode == billingPersonalReserve && !reserveASCII(name) {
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

// 企业额度沿用六位 JSON 数字，个人 summary 还会下发八位十进制字符串。
// #657 仅周期已用量可能有减法尾差，余额、冻结与总额始终要求精确。
func reserveFixed(amount, padding string, cycleUsed bool) (int64, error) {
	maxLen := 32
	if len(padding) == 8 {
		maxLen = 64
	}
	if len(amount) > maxLen || !summaryDecimal.MatchString(amount) {
		return 0, errReserveUnknown
	}
	whole, fraction, _ := strings.Cut(amount, ".")
	fraction = strings.TrimRight(fraction, "0")
	var carry int64
	hasTail := len(fraction) > len(padding)
	if hasTail {
		// 去掉末尾的零后，第 9 到 16 位必须全为 0 或全为 9，且还有尾数。
		// 这等价于距最近八位定点值严格小于 10^-16 积分，无需使用浮点数。
		if !cycleUsed || len(padding) != 8 || len(fraction) <= 16 {
			return 0, errReserveUnknown
		}
		switch fraction[8:16] {
		case "00000000":
		case "99999999":
			carry = 1
		default:
			return 0, errReserveUnknown
		}
		fraction = fraction[:8]
	}
	units, err := strconv.ParseInt(whole+fraction+padding[len(fraction):], 10, 64)
	if err != nil || hasTail && units == math.MaxInt64 {
		return 0, errReserveUnknown
	}
	return units + carry, nil
}

var enterpriseCycleTime = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}[ T][0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?$`)

// 旧版企业账单可省略归属和到期时间。若有回显，信封与明细必须分别
// 和请求相符。保留无关的企业元数据，不从另一套账单或别名推测额度。
func reserveEnterpriseFields(raw json.RawMessage, uid, enterpriseID string, envelope bool) (resourceFields, error) {
	var obj resourceFields
	if json.Unmarshal(raw, &obj) != nil || obj == nil {
		return nil, reserveBadSchema
	}
	// 仅折叠 ASCII 账单键。避免非协议字段（如含有 İ 的拼写）覆盖实际 credit。
	fields := make(resourceFields, len(obj))
	for key, value := range obj {
		if reserveASCII(key) {
			fields[strings.ToLower(key)] = value
		}
	}
	if !fields.ownedBy(uid, enterpriseID) {
		return nil, reserveWrongOwner
	}
	if fields["error"] != nil || fields["code"] != nil && string(fields["code"]) != "0" ||
		fields["success"] != nil && string(fields["success"]) != "true" ||
		fields["ok"] != nil && string(fields["ok"]) != "true" {
		return nil, errReserveUnknown
	}
	if fields.get("response", "packages", "accounts", "limit_num", "used_num") != nil ||
		envelope && fields.get("credit", "limitnum") != nil || !envelope && fields["data"] != nil {
		return nil, reserveBadAmount
	}
	if expiry := fields["cycleendtime"]; expiry != nil && string(expiry) != `""` {
		var when string
		if json.Unmarshal(expiry, &when) != nil || !enterpriseCycleTime.MatchString(when) {
			return nil, reserveIncomplete
		}
		at, err := time.ParseInLocation(packageEndLayout, strings.Replace(when, "T", " ", 1), softRateResetLoc)
		if err != nil || !at.After(time.Now()) {
			return nil, reserveIncomplete
		}
	}
	return fields, nil
}

func reserveBalance(data json.RawMessage, uid, enterpriseID string) (int64, error) {
	if enterpriseID == "" {
		return reserveSummaryBalance(data, uid)
	}
	fields, err := reserveEnterpriseFields(data, uid, enterpriseID, false)
	if err != nil {
		return 0, err
	}
	// 企业专用接口的 credit 是本周期已用，limitNum 是分配额度。
	// 不限量(-1)与未知的响应均不构成可核验的数值余额。
	limit, e1 := reserveFixed(string(fields["limitnum"]), "000000", false)
	used, e2 := reserveFixed(string(fields["credit"]), "000000", false)
	if e1 != nil || e2 != nil || used > limit {
		return 0, reserveBadAmount
	}
	return limit - used, nil
}

// 展示名称只做类型和长度校验，不用于计算余额，也不写进错误信息。
func validSummaryLabel(raw json.RawMessage, allowEmpty bool) bool {
	var text string
	if len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &text) != nil || utf8.RuneCountInString(text) > 256 || !allowEmpty && strings.TrimSpace(text) == "" {
		return false
	}
	for _, r := range text {
		if r == utf8.RuneError || unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// 仅消费准入使用严格的 summary 格式。拒绝企业字段、混合的明细/汇总、
// 新增的未知分页/额度口径。若账单回显了归属，须与本次实际凭据的 UID 一致。
func reserveSummaryFields(raw json.RawMessage, uid string, allowed ...string) (resourceFields, error) {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || fields == nil {
		return nil, reserveBadSchema
	}
	out := make(resourceFields, len(fields))
	for key, v := range fields {
		key = strings.ToLower(key)
		if out[key] != nil {
			return nil, reserveBadSchema
		}
		switch key {
		case "uid", "userid", "user_id":
			var id string
			if v[0] != '"' || json.Unmarshal(v, &id) != nil || id != uid {
				return nil, reserveWrongOwner
			}
		case "enterpriseid", "enterprise_id", "tenantid", "tenant_id":
			return nil, reserveWrongOwner
		default:
			if string(v) == "null" || !slices.Contains(allowed, key) {
				return nil, reserveBadSchema
			}
			switch key {
			case "capacityunit", "originunit":
				var unit string
				if json.Unmarshal(v, &unit) != nil || !reserveASCII(unit) {
					return nil, reserveBadSchema
				}
			case "subscriptionpackagecode":
				var code string
				if json.Unmarshal(v, &code) != nil || code != "" && !summaryID.MatchString(code) {
					return nil, reserveBadSchema
				}
			case "subscriptionpackagename":
				if !validSummaryLabel(v, true) {
					return nil, reserveBadSchema
				}
			case "ispaiduser", "isprotectedpriceuser":
				if string(v) != "true" && string(v) != "false" {
					return nil, reserveBadSchema
				}
			case "protrialstatus":
				if !summaryCount(v) {
					return nil, reserveBadSchema
				}
			case "message", "msg", "traceid", "requestid", "trace_id", "request_id", "packagename":
				if v[0] != '"' {
					return nil, reserveBadSchema
				}
			case "success", "ok":
				if string(v) != "true" {
					return nil, reserveBadSchema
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
	return reserveCycleAmount(raw, false)
}

func reserveCycleAmount(raw json.RawMessage, cycleUsed bool) (int64, error) {
	s := string(raw)
	if len(raw) > 0 && raw[0] == '"' {
		if json.Unmarshal(raw, &s) != nil {
			return 0, errReserveUnknown
		}
	}
	return reserveFixed(s, "00000000", cycleUsed)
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

// 套餐与来源组使用同一种定点和冻结规则；不能通过宽松的展示字段
// 猜测当前周期，也不能从另一层汇总补齐缺失金额。
func summaryCycle(item resourceFields) (summaryTotals, error) {
	size, e1 := reserveSummaryAmount(item["cycletotalcapacity"])
	used, e2 := reserveCycleAmount(item["cycleusedcapacity"], true)
	remain, e3 := reserveSummaryAmount(item["cycleremaincapacity"])
	frozen, e4 := summaryFrozen(item["cyclefrozencapacity"])
	available, e5 := availableCycleCredits(size, used, remain, frozen)
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil || e5 != nil {
		return summaryTotals{}, reserveBadAmount
	}
	return summaryTotals{size: size, used: used, remain: remain, frozen: frozen, available: available}, nil
}

func reserveSummaryBalance(data json.RawMessage, uid string) (int64, error) {
	page, err := reserveSummaryFields(data, uid, "packages", "totalcount", "pagenumber", "pagesize", "hasmore",
		"totalpages", "success", "ok", "traceid", "requestid", "trace_id", "request_id", "totalcredits", "creditgroups",
		"subscriptionpackagecode", "subscriptionpackagename", "ispaiduser", "isprotectedpriceuser", "protrialstatus")
	if err != nil {
		return 0, err
	}
	var packages []json.RawMessage
	if json.Unmarshal(page["packages"], &packages) != nil || len(packages) == 0 || len(packages) > 100 {
		return 0, reserveIncomplete
	}
	if (page["pagenumber"] != nil || page["pagesize"] != nil) &&
		page["totalcount"] == nil && page["totalpages"] == nil && page["hasmore"] == nil {
		return 0, reserveIncomplete
	}
	for k, want := range map[string]string{
		"totalcount": strconv.Itoa(len(packages)), "pagenumber": "1", "totalpages": "1", "hasmore": "false",
	} {
		if raw := page[k]; raw != nil && string(raw) != want {
			return 0, reserveIncomplete
		}
	}
	if raw := page["pagesize"]; raw != nil {
		n, err := strconv.ParseInt(string(raw), 10, 64)
		if err != nil || n < int64(len(packages)) {
			return 0, reserveIncomplete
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
			return 0, reserveBadSchema
		}
		var code string
		for _, field := range []string{"packagecode", "packageid"} {
			if field == "packageid" && item[field] == nil {
				continue
			}
			var id string
			if json.Unmarshal(item[field], &id) != nil || !summaryID.MatchString(id) {
				return 0, reserveBadSchema
			}
			key := field + ":" + strings.ToLower(id)
			if seen[key] {
				return 0, reserveBadSchema
			}
			seen[key] = true
			if field == "packagecode" {
				code = id
			}
		}
		if status := item["status"]; status != nil && string(status) != "0" {
			return 0, reserveBadSchema
		}
		for _, k := range []string{"cycleendtime", "deductionendtime", "expiredtime"} {
			if item[k] != nil && !reserveSummaryExpiry(item[k]) {
				return 0, reserveIncomplete
			}
		}
		var unit, origin string
		if json.Unmarshal(item["capacityunit"], &unit) != nil || item["originunit"] != nil &&
			(json.Unmarshal(item["originunit"], &origin) != nil || strings.ToLower(origin) != strings.ToLower(unit)) {
			return 0, reserveBadSchema
		}
		row, err := summaryCycle(item)
		if err != nil {
			return 0, err
		}
		switch strings.ToLower(unit) {
		case "point", "points":
			continue
		case "credit", "credits":
			if !totals.add(row) {
				return 0, reserveBadAmount
			}
			credits[code] = summaryPackage{item, row}
		default:
			return 0, reserveBadSchema
		}
	}
	if len(credits) == 0 {
		return 0, reserveIncomplete
	}
	if raw := page["totalcredits"]; raw != nil {
		if n, err := reserveSummaryAmount(raw); err != nil || !totals.matches("totalcredits", n) {
			return 0, reserveBadAmount
		}
	}
	return totals.generalCredits(page["creditgroups"], uid, credits)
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

// 新账单的来源分组与旧式的金额/套餐引用分组互斥。分组描述同一份
// 额度，不能叠加。尚无可信的专属模型映射，因此只返回可核实的通用余额。
func (t summaryTotals) generalCredits(raw json.RawMessage, uid string, credits map[string]summaryPackage) (int64, error) {
	if raw == nil {
		return t.available, nil
	}
	var groups []json.RawMessage
	if json.Unmarshal(raw, &groups) != nil || groups == nil || len(groups) > 100 {
		return 0, reserveBadGroup
	}
	if len(groups) > 0 {
		first, err := decodeResource(groups[0])
		if err != nil {
			return 0, reserveBadGroup
		}
		if first["kind"] != nil {
			return t.sourceCredits(groups, uid)
		}
	}
	if err := t.checkLegacyGroups(groups, uid, credits); err != nil {
		return 0, err
	}
	return t.available, nil
}

func reserveGroupFields(raw json.RawMessage, uid string, allowed ...string) (resourceFields, error) {
	fields, err := reserveSummaryFields(raw, uid, allowed...)
	if err != nil && !errors.Is(err, reserveWrongOwner) {
		return nil, reserveBadGroup
	}
	return fields, err
}

func (t summaryTotals) sourceCredits(groups []json.RawMessage, uid string) (int64, error) {
	seen := make(map[string]bool)
	var sum summaryTotals
	var exclusive int64
	for _, raw := range groups {
		group, err := reserveGroupFields(raw, uid, "kind", "name", "status", "success", "ok", "capacityunit", "originunit",
			"cycletotalcapacity", "cycleusedcapacity", "cycleremaincapacity", "cyclefrozencapacity", "totalcount")
		if err != nil {
			return 0, err
		}
		var kind, unit, origin string
		if json.Unmarshal(group["kind"], &kind) != nil || seen[kind] {
			return 0, reserveBadGroup
		}
		switch kind {
		case "plan_base", "plan_bonus", "addon", "benefit", "model_exclusive":
		default:
			return 0, reserveBadGroup
		}
		seen[kind] = true
		if label := group["name"]; label != nil && !validSummaryLabel(label, false) {
			return 0, reserveBadGroup
		}
		// TotalCount 是该来源的批次数，可以是零，和分组数、页面行数无关。
		if count := group["totalcount"]; count != nil && !summaryCount(count) {
			return 0, reserveBadGroup
		}
		if status := group["status"]; status != nil && string(status) != "0" {
			return 0, reserveBadGroup
		}
		if json.Unmarshal(group["capacityunit"], &unit) != nil || group["originunit"] != nil &&
			(json.Unmarshal(group["originunit"], &origin) != nil || strings.ToLower(origin) != strings.ToLower(unit)) {
			return 0, reserveBadGroup
		}
		if unit = strings.ToLower(unit); unit != "credit" && unit != "credits" {
			return 0, reserveBadGroup
		}
		row, err := summaryCycle(group)
		if err != nil {
			return 0, err
		}
		if !sum.add(row) {
			return 0, reserveBadGroup
		}
		if kind == "model_exclusive" {
			exclusive = row.available
		}
	}
	// 冻结已扣与未扣的账单可以有不同的原始 remain，只比较核实后的净额。
	if sum.size != t.size || sum.used != t.used || sum.frozen != t.frozen || sum.available != t.available {
		return 0, reserveBadGroup
	}
	return t.available - exclusive, nil
}

// 旧版分组若报告金额，各组须使用相同口径且合计与套餐相符。
func (t summaryTotals) checkLegacyGroups(groups []json.RawMessage, uid string, credits map[string]summaryPackage) error {
	seen := make(map[string]bool)
	sums := make(map[string]int64)
	for i, raw := range groups {
		group, err := reserveGroupFields(raw, uid, "status", "success", "ok", "capacityunit", "originunit",
			"group", "groupid", "groupname", "grouptype", "creditgroup", "creditgroupid", "creditgroupname",
			"creditgrouptype", "credittype", "name", "id", "type", "code", "label", "title", "description",
			"packages", "packagecode", "packageid", "packagename", "credits", "totalcredits", "usedcredits",
			"remaincredits", "remainingcredits", "availablecredits", "frozencredits")
		if err != nil {
			return err
		}
		var referenced summaryTotals
		hasReference := group.get("packagecode", "packageid", "packages") != nil
		if hasReference && !referenced.addGroupReferences(group, credits, seen) {
			return reserveBadGroup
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
					return reserveBadGroup
				}
			case "capacityunit", "originunit":
				if json.Unmarshal(v, &s) != nil {
					return reserveBadGroup
				}
				s = strings.ToLower(s)
				if (s != "credit" && s != "credits") || (unit != "" && s != unit) {
					return reserveBadGroup
				}
				unit = s
			case "credits", "totalcredits", "usedcredits", "remaincredits", "remainingcredits", "availablecredits", "frozencredits":
				n, err := reserveSummaryAmount(v)
				if err != nil {
					return reserveBadAmount
				}
				sum, present := sums[key]
				if n > math.MaxInt64-sum || (i > 0 && !present) || (hasReference && !referenced.matches(key, n)) {
					return reserveBadGroup
				}
				sums[key] = sum + n
				amounts++
				hasContent = true
			default:
				if !summaryCount(v) && (json.Unmarshal(v, &s) != nil || strings.TrimSpace(s) == "") {
					return reserveBadGroup
				}
				hasContent = true
			}
		}
		if !hasContent || amounts != len(sums) {
			return reserveBadGroup
		}
	}
	var totals, balances int
	for key, n := range sums {
		if !t.matches(key, n) {
			return reserveBadGroup
		}
		switch key {
		case "credits", "totalcredits":
			totals++
		case "remaincredits", "remainingcredits", "availablecredits":
			balances++
		}
	}
	if totals > 1 || balances > 1 {
		return reserveBadGroup
	}
	return nil
}
