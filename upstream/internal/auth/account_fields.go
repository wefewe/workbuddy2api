package auth

import (
	"bytes"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// 与面板 validate_account_keys 对齐。只有这些字段需要精确匹配且不可重复。
// 同一账号的多种导出格式可同时保留同值别名。空值表示只检查键名，域名和
// 版本仍由 Parse 单独校验。别名校验不会改变实际取值来源或补齐缺失凭证。
var accountKeys = map[string]string{
	"accounts": "", "account": "", "auth": "",
	"uid": "uid", "user_id": "uid",
	"enterpriseId": "enterpriseId", "enterprise_id": "enterpriseId",
	"accessToken": "accessToken", "access_token": "accessToken",
	"refreshToken": "refreshToken", "refresh_token": "refreshToken",
	"expiresAt": "expiresAt", "expires_at": "expiresAt",
	"expiresIn": "expiresIn", "expires_in": "expiresIn",
	"refresh_succeeded_at": "refresh_succeeded_at", "refreshSucceededAt": "refresh_succeeded_at",
	"device_token": "", "domain": "", "realm": "", "proxy": "", "proxy_session": "",
}

var (
	errInvalidAccount   = errors.New("storage_parse_error: invalid account JSON")
	errAmbiguousAccount = errors.New("storage_parse_error: repeated or ambiguous account key")
	errAccountConflict  = errors.New("storage_parse_error: conflicting account identity or login fields")
)

type accountFields map[string]json.RawMessage

// 解码到结构体或 map 后无法区分重复键。只检查实际用于读取账号的三个对象，
// 不递归解释插件的扩展元数据。错误不包含未知的键名、字段值或原始 JSON。
func checkedAccountFields(raw []byte) (accountFields, error) {
	if !utf8.Valid(raw) || !json.Valid(raw) {
		return nil, errInvalidAccount
	}
	var sources [3]accountFields
	root, err := accountObject(raw, true)
	if err != nil {
		return nil, err
	}
	sources[0] = root
	for i, key := range []string{"account", "auth"} {
		if b := root[key]; len(b) > 0 && b[0] == '{' {
			sources[i+1], err = accountObject(b, false)
			if err != nil {
				return nil, err
			}
		}
	}
	seen := make(map[string]string)
	conflict, invalid := false, false
	for _, fields := range sources {
		for key, item := range fields {
			name := accountKeys[key]
			if name == "" || bytes.Equal(item, []byte("null")) {
				continue
			}
			value, ok := aliasValue(name, item)
			if !ok {
				// 孤立的旧字段沿用 Parse 自身的兼容处理，但不作为新旧凭证的依据。
				invalid = true
				value = ""
			} else if value == "" {
				continue
			}
			if prev, found := seen[name]; found && value != prev {
				// 旧面板写回扁平文件时只会遗留上一轮的 refreshSucceededAt。
				if name == "uid" || name == "enterpriseId" || (root["auth"] == nil && name != "refresh_succeeded_at") {
					return nil, errAccountConflict
				}
				conflict = true
			}
			seen[name] = value
		}
	}
	if conflict && (invalid || !olderLoginMirror(sources)) {
		return nil, errAccountConflict
	}
	return root, nil
}

func accountObject(raw []byte, top bool) (accountFields, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	if start, err := d.Token(); err != nil || start != json.Delim('{') {
		return nil, errInvalidAccount
	}
	fields := make(accountFields)
	for d.More() {
		token, err := d.Token()
		key, ok := token.(string)
		var item json.RawMessage
		if err != nil || !ok || d.Decode(&item) != nil {
			return nil, errInvalidAccount
		}
		if _, known := accountKeys[key]; !known {
			// 与 encoding/json 的大小写匹配一致，包括 Unicode 折叠。
			for name := range accountKeys {
				if strings.EqualFold(name, key) {
					return nil, errAmbiguousAccount
				}
			}
			if top && key != "credit_reserve" && strings.EqualFold(key, "credit_reserve") {
				return nil, errInvalidCreditReserve
			}
			continue
		}
		if _, seen := fields[key]; seen {
			return nil, errAmbiguousAccount
		}
		fields[key] = item
	}
	return fields, nil
}

func aliasTime(raw json.RawMessage, duration bool) (int64, bool) {
	if len(raw) == 0 || string(raw) == "null" {
		return 0, true
	}
	text := string(raw)
	if raw[0] == '"' {
		if json.Unmarshal(raw, &text) != nil {
			return 0, false
		}
		if text == "" {
			return 0, true
		}
	}
	if len(text) > 19 || text[0] < '0' || text[0] > '9' {
		return 0, false
	}
	n, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		return 0, false
	}
	if !duration && n >= 1_000_000_000_000 {
		n /= 1000
	}
	return n, n <= 253402300799
}

func aliasValue(name string, raw json.RawMessage) (string, bool) {
	switch name {
	case "expiresAt", "expiresIn", "refresh_succeeded_at":
		n, ok := aliasTime(raw, name == "expiresIn")
		if n == 0 || !ok {
			return "", ok
		}
		return strconv.FormatInt(n, 10), true
	case "uid", "enterpriseId":
		if raw[0] == '-' || raw[0] >= '0' && raw[0] <= '9' {
			return string(raw), !bytes.ContainsAny(raw, ".eE")
		}
	}
	var s string
	err := json.Unmarshal(raw, &s)
	return s, err == nil
}

// 旧版本曾只更新嵌套凭证。必须能证实旁边的是更早的副本，才允许按两端
// 既有优先级读取主字段。主访问令牌可自然过期，仍应允许同一登录续期。
func olderLoginMirror(sources [3]accountFields) bool {
	root, owner, cred := sources[0], sources[1], sources[2]
	if root["auth"] == nil && root["account"] == nil {
		// 扁平文件只有两个顶层签发时间待比较，仍要求主凭证完整且有效期明确。
		owner, cred = root, root
	}
	var uid, access, refresh string
	if json.Unmarshal(owner["uid"], &uid) != nil || strings.TrimSpace(uid) == "" ||
		json.Unmarshal(cred["accessToken"], &access) != nil || !ValidRefreshCredential(access) ||
		json.Unmarshal(cred["refreshToken"], &refresh) != nil || !ValidRefreshCredential(refresh) {
		return false
	}
	start, ok := aliasTime(root["refresh_succeeded_at"], false)
	end, valid := aliasTime(cred["expiresAt"], false)
	if !ok || !valid || start == 0 || start > time.Now().Unix() || end <= start {
		return false
	}
	older := false
	for _, fields := range sources {
		for key, raw := range fields {
			switch accountKeys[key] {
			case "expiresAt", "refresh_succeeded_at":
				n, ok := aliasTime(raw, false)
				if !ok || n > end || accountKeys[key] == "refresh_succeeded_at" && n > start {
					return false
				}
				older = older || n > 0 && n < start
			}
		}
	}
	return older
}

// accountTime 只在凭证校验完成后读取标准字段。接受无损的整秒或毫秒表示，
// 避免用浮点转换把非零尾数误判为零。
// 用于判断新旧凭据和字段冲突的 aliasTime 仍严格匹配原格式。
func accountTime(raw json.RawMessage) (int64, bool) {
	if len(raw) > 0 && raw[0] == '"' {
		var text string
		if json.Unmarshal(raw, &text) != nil {
			return 0, false
		}
		text = strings.TrimSpace(text)
		if text == "" || text[0] < '0' || text[0] > '9' {
			return 0, false
		}
		raw = json.RawMessage(text)
	} else if whole, fraction, found := bytes.Cut(raw, []byte(".")); found {
		if len(fraction) == 0 || len(bytes.TrimRight(fraction, "0")) != 0 {
			return 0, false
		}
		raw = whole
	}
	if value, ok := aliasTime(raw, false); ok {
		return value, true
	}
	return 0, false
}

// #623 原有整数仍交给 Parse 统一处理未知值及毫秒。旧导出的字符串和
// 小数仅接受能精确还原的时间，不能把格式错误的到期时间当成未知。
type expiry int64

func (e *expiry) UnmarshalJSON(raw []byte) error {
	if n, err := strconv.ParseInt(string(raw), 10, 64); err == nil {
		*e = expiry(n)
		return nil
	}
	n, ok := accountTime(raw)
	if !ok {
		return errInvalidAccount
	}
	*e = expiry(n)
	return nil
}
