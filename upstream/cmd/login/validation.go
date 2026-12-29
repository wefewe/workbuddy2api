package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	auth2 "workbuddy2api/internal/auth"
)

const loginTTL = 15 * time.Minute
const loginMaxLifetime = 10 * 365 * 86400

var (
	errInvalidLogin = errors.New("invalid login response")
	errLoginPending = errors.New("authorization not completed")
	loginUID        = regexp.MustCompile(`^[0-9A-Za-z_-]{1,80}$`)
	hostLabel       = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	loginCode       = regexp.MustCompile(`^-?[0-9]{1,10}$`)
	loginSeconds    = regexp.MustCompile(`^[0-9]{1,19}$`)
)

type loginToken struct {
	AccessToken, RefreshToken, Domain string
	ExpiresAt, ReceivedAt             int64
	EnterpriseID                      *string
}

type loginAccount struct {
	UID          string `json:"uid"`
	EnterpriseID string `json:"enterpriseId"`
	Nickname     string `json:"nickname"`
}

// Decode only a complete, unambiguous object. encoding/json otherwise lets
// later keys replace earlier ones, including case aliases in typed structs.
func loginObject(raw []byte) (map[string]json.RawMessage, bool) {
	if !utf8.Valid(raw) || !json.Valid(raw) {
		return nil, false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return nil, false
	}
	out := make(map[string]json.RawMessage)
	for d.More() {
		t, err := d.Token()
		key, ok := t.(string)
		if err != nil || !ok {
			return nil, false
		}
		key = strings.ToLower(key)
		if _, dup := out[key]; dup {
			return nil, false
		}
		var value json.RawMessage
		if d.Decode(&value) != nil {
			return nil, false
		}
		out[key] = value
	}
	return out, len(out) > 0
}

func numberText(v json.RawMessage) string {
	if len(v) > 0 && v[0] == '"' {
		var s string
		if json.Unmarshal(v, &s) != nil {
			return ""
		}
		return s
	}
	return string(v)
}

func loginData(raw []byte) (json.RawMessage, error) {
	env, ok := loginObject(raw)
	if !ok {
		return nil, errInvalidLogin
	}
	code := strings.TrimSpace(numberText(env["code"]))
	if !loginCode.MatchString(code) {
		return nil, errInvalidLogin
	}
	if n, _ := strconv.ParseInt(code, 10, 64); n != 0 {
		return nil, errLoginPending
	}
	data, ok := loginObject(env["data"])
	if !ok {
		return nil, errInvalidLogin
	}
	// One response must describe one grant. Do not join a nested token
	// with expiry or credential fields from another copy of the grant.
	for _, field := range []string{"accesstoken", "access_token", "refreshtoken", "refresh_token",
		"expiresin", "expires_in", "expiresat", "expires_at"} {
		if env[field] != nil {
			return nil, errInvalidLogin
		}
	}
	if c := data["code"]; c != nil && numberText(c) != "0" {
		return nil, errInvalidLogin
	}
	for _, node := range []map[string]json.RawMessage{env, data} {
		switch string(node["error"]) {
		case "", "null", "false", `""`:
		default:
			return nil, errInvalidLogin
		}
		if value := node["success"]; value != nil && string(value) != "true" {
			return nil, errInvalidLogin
		}
	}
	return env["data"], nil
}

func validOpaque(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '!' || s[i] > '~' {
			return false
		}
	}
	return true
}

func trustedLoginURL(raw, base, state string) bool {
	if !validOpaque(raw) || strings.Contains(raw, `\`) {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Hostname() == "" || strings.HasSuffix(u.Host, ":") {
		return false
	}
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return false
	}
	if values, present := query["state"]; present && (len(values) != 1 || values[0] != state) {
		return false
	}
	// The configured upstream itself may use an explicit port (also useful
	// for an isolated test server). All public aliases use HTTPS port 443.
	if endpoint, err := url.Parse(base); err == nil && strings.EqualFold(u.Host, endpoint.Host) &&
		(endpoint.Scheme == "https" || endpoint.Hostname() == "127.0.0.1" || endpoint.Hostname() == "::1") {
		return true
	}
	if u.Port() != "" && u.Port() != "443" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if !hostLabel.MatchString(label) {
			return false
		}
	}
	if host == "copilot.tencent.com" {
		return true
	}
	for _, suffix := range []string{"workbuddy.cn", "workbuddy.ai", "codebuddy.cn", "codebuddy.ai"} {
		if host == suffix || strings.HasSuffix(host, "."+suffix) {
			return true
		}
	}
	return false
}

// loginObject has already rejected repeated keys, including case variants.
// Accept camelCase and snake_case together only if their values agree.
func loginString(fields map[string]json.RawMessage, keys ...string) (string, bool) {
	var result string
	found := false
	for _, key := range keys {
		raw, exists := fields[key]
		if !exists {
			continue
		}
		var s string
		if len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &s) != nil || (found && s != result) {
			return "", false
		}
		result, found = s, true
	}
	return result, true
}

// Absolute times can be Unix seconds or milliseconds. The relative clock
// starts when the grant arrives, never when the account check or save ends.
func loginExpiry(fields map[string]json.RawMessage, received int64) (int64, bool) {
	var absolute, relative int64
	for _, key := range []string{"expiresat", "expires_at", "expiresin", "expires_in"} {
		if fields[key] == nil {
			continue
		}
		s := numberText(fields[key])
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil || !loginSeconds.MatchString(s) || n <= 0 {
			return 0, false
		}
		if key == "expiresat" || key == "expires_at" {
			if n >= 1_000_000_000_000 {
				n /= 1000
			}
			if n <= received || n-received >= loginMaxLifetime || (absolute != 0 && n != absolute) {
				return 0, false
			}
			absolute = n
		} else {
			if n >= loginMaxLifetime || (relative != 0 && n != relative) {
				return 0, false
			}
			relative = n
		}
	}
	if relative == 0 {
		return absolute, true // both absent: unknown
	}
	end := received + relative
	if absolute == 0 {
		return end, true
	}
	// Same skew tolerance as the refresh path, without extending the grant.
	if end-absolute > 30 || absolute-end > 30 {
		return 0, false
	}
	return min(end, absolute), true
}

func loginRegionMatches(raw []byte, realm string) bool {
	fields, ok := loginObject(raw)
	claimed, valid := loginString(fields, "realm")
	if !ok || !valid || (claimed != "" && claimed != realm) {
		return false
	}
	host, valid := loginString(fields, "domain")
	if !valid || len(host) > 253 {
		return false
	}
	if host == "" {
		return true
	}
	host = strings.ToLower(host)
	for _, label := range strings.Split(host, ".") {
		if !hostLabel.MatchString(label) {
			return false
		}
	}
	for suffix, region := range map[string]string{
		"codebuddy.ai": realmGlobal, "workbuddy.ai": realmGlobal,
		"codebuddy.cn": realmCN, "workbuddy.cn": realmCN, "copilot.tencent.com": realmCN,
	} {
		if host == suffix || strings.HasSuffix(host, "."+suffix) {
			return region == realm
		}
	}
	return true
}

func loginIdentity(fields map[string]json.RawMessage, state string) (string, *string, bool) {
	uid, ok := loginString(fields, "uid", "userid", "user_id")
	if !ok || ((fields["uid"] != nil || fields["userid"] != nil || fields["user_id"] != nil) && !loginUID.MatchString(uid)) {
		return "", nil, false
	}
	if s, ok := loginString(fields, "state"); !ok || (fields["state"] != nil && s != state) {
		return "", nil, false
	}
	if fields["enterpriseid"] == nil && fields["enterprise_id"] == nil {
		return uid, nil, true
	}
	id, ok := loginString(fields, "enterpriseid", "enterprise_id")
	return uid, &id, ok && (id == "" || validOpaque(id))
}

func parseLoginToken(raw []byte, state string) (loginToken, string, bool) {
	received := time.Now().Unix()
	fields, ok := loginObject(raw)
	uid, enterprise, identityOK := loginIdentity(fields, state)
	access, accessOK := loginString(fields, "accesstoken", "access_token")
	refresh, refreshOK := loginString(fields, "refreshtoken", "refresh_token")
	domain, domainOK := loginString(fields, "domain")
	expiry, expiryOK := loginExpiry(fields, received)
	if !ok || !identityOK || !accessOK || !refreshOK || !domainOK || !expiryOK ||
		!validOpaque(access) || (refresh != "" && !validOpaque(refresh)) ||
		(domain != "" && !validOpaque(domain)) {
		return loginToken{}, "", false
	}
	return loginToken{
		AccessToken: access, RefreshToken: refresh, Domain: domain, EnterpriseID: enterprise,
		ExpiresAt: expiry, ReceivedAt: received,
	}, uid, true
}

func parseLoginAccount(raw []byte, state, expectedUID string) (loginAccount, bool) {
	fields, ok := loginObject(raw)
	uid, enterprise, identityOK := loginIdentity(fields, state)
	nickname, valid := loginString(fields, "nickname", "nick_name")
	if !ok || !identityOK || !valid || uid == "" || (expectedUID != "" && expectedUID != uid) ||
		strings.IndexFunc(nickname, unicode.IsControl) >= 0 || strings.ContainsAny(nickname, "\u2028\u2029\ufffd") {
		return loginAccount{}, false
	}
	acct := loginAccount{UID: uid, Nickname: nickname}
	if enterprise != nil {
		acct.EnterpriseID = *enterprise
	}
	return acct, true
}

// Write via a private file in the same directory. Never follow an existing
// link or reuse a file with permissive access bits.
func saveState(path string, raw []byte) error {
	if len(raw) > 64<<10 {
		return errInvalidLogin
	}
	if fi, err := os.Lstat(path); err == nil && !fi.Mode().IsRegular() {
		return errInvalidLogin
	} else if err != nil && !os.IsNotExist(err) {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".wb-login-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, werr := f.Write(raw)
	cerr := f.Close()
	if werr != nil {
		return werr
	}
	if cerr != nil {
		return cerr
	}
	return os.Rename(f.Name(), path)
}

func readState(path string) (loginState, error) {
	var state loginState
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > 64<<10 || time.Since(fi.ModTime()) > loginTTL || fi.ModTime().After(time.Now().Add(time.Minute)) {
		return state, errInvalidLogin
	}
	raw, err := auth2.ReadAuthFile(path)
	if err != nil {
		return state, errInvalidLogin
	}
	fields, ok := loginObject(raw)
	if !ok || json.Unmarshal(raw, &state) != nil || !validOpaque(state.State) {
		return loginState{}, errInvalidLogin
	}
	if fields["started_at_ns"] == nil {
		state.StartedAtNS = fi.ModTime().UnixNano() // legacy state
	}
	started := time.Unix(0, state.StartedAtNS)
	if time.Since(started) > loginTTL || started.After(time.Now().Add(time.Second)) {
		return loginState{}, errInvalidLogin
	}
	return state, nil
}
