package auth

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// 热加载前后的 *Auth 各有自己的 mu，可能同时回写同一个文件。
var saveMu sync.Mutex

var errStorageChanged = errors.New("auth file changed, reload before saving")

// MaxAuthFileBytes 为面板的 2 MiB 导入上限留出格式化空间。
const MaxAuthFileBytes = 4 << 20

// ErrUnsafeAuthFile 表示应跳过的非普通文件或超大文件。
var ErrUnsafeAuthFile = errors.New("auth file is not regular or exceeds 4 MiB")

// ReadAuthFile 拒绝符号链接，核对实际打开的文件，并限制读取期间增长的文件。
func ReadAuthFile(path string) ([]byte, error) {
	raw, _, err := readAuthFile(path)
	return raw, err
}

// 原子替换时沿用实际读取的普通文件属主，不能另按路径查找一个可能已被替换的文件。
func readAuthFile(path string) ([]byte, os.FileInfo, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > MaxAuthFileBytes {
		return nil, nil, ErrUnsafeAuthFile
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !os.SameFile(fi, actual) {
		return nil, nil, errStorageChanged
	}
	raw, err := io.ReadAll(io.LimitReader(f, MaxAuthFileBytes+1))
	if err != nil {
		return nil, nil, err
	}
	if len(raw) > MaxAuthFileBytes {
		return nil, nil, ErrUnsafeAuthFile
	}
	return raw, actual, nil
}

// 只保留上次读写时的凭证指纹，避免长期持有轮换前的明文。
func (a *Auth) tokenVersion() [32]byte {
	raw, _ := json.Marshal([2]string{a.AccessToken, a.RefreshToken})
	return sha256.Sum256(raw)
}

func (a *Auth) rememberFile(raw []byte) {
	a.onDisk, a.storedFile = true, sha256.Sum256(raw)
}

// AccessUnchanged 为一次请求记录本对象内的整代凭据。服务端可能沿用 AT，
// 仅轮换 RT 或延长有效期。旧请求的失败和余额不能影响该次续期后的会话。
func (a *Auth) AccessUnchanged() func() bool {
	if a == nil {
		return func() bool { return false }
	}
	// 在同一把锁内读取；闭包只保留摘要和时间，不保留旧令牌明文。
	type version struct {
		access, refresh  [32]byte
		expires, success int64
	}
	read := func() version {
		a.mu.Lock()
		defer a.mu.Unlock()
		return version{sha256.Sum256([]byte(a.AccessToken)), sha256.Sum256([]byte(a.RefreshToken)),
			a.ExpiresAt, a.RefreshSucceededAt}
	}
	before := read()
	return func() bool {
		return before == read()
	}
}

// SameRefreshSession 用于热加载期间迟到的刷新限流。只改权重等设置仍属于原会话，
// 但任一令牌、企业或版本变化后不能让旧回执暂停新会话。两份凭据分别加锁。
func (a *Auth) SameRefreshSession(other *Auth) bool {
	if a == nil || other == nil {
		return false
	}
	if a == other {
		return true
	}
	next := other.RefreshSnapshot()
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.sameOwnerLocked(next) && a.AccessToken != "" && a.RefreshToken != "" &&
		a.AccessToken == next.AccessToken && a.RefreshToken == next.RefreshToken
}

// SameLoadedFile 比较两个来自账号文件的快照。可变凭据各自在自己的锁内读取，
// 避免交换两个账号时嵌套锁。不能只看令牌，线路、余额保护等策略也可能变化。
func (a *Auth) SameLoadedFile(other *Auth) bool {
	if a == other {
		return true
	}
	if a == nil || other == nil || a.FilePath == "" || a.FilePath != other.FilePath ||
		a.UID != other.UID || a.EnterpriseID != other.EnterpriseID || a.Nickname != other.Nickname ||
		a.DeviceToken != other.DeviceToken || a.ProxyName != other.ProxyName || a.Weight != other.Weight ||
		a.Priority != other.Priority ||
		a.SkipTasks != other.SkipTasks || a.CreditReserve != other.CreditReserve {
		return false
	}
	type credentials struct {
		access, refresh, domain, realm string
		expires, refreshed             int64
	}
	read := func(a *Auth) (credentials, [32]byte, bool) {
		a.mu.Lock()
		defer a.mu.Unlock()
		return credentials{a.AccessToken, a.RefreshToken, a.Domain, a.realm, a.ExpiresAt, a.RefreshSucceededAt}, a.storedFile, a.onDisk
	}
	prev, before, loaded := read(a)
	next, after, stored := read(other)
	// 别的文件变化恰逢当前账号在内存中完成续期，不能重新装入仍未写回的旧令牌。
	return loaded && stored && (prev == next || (before != [32]byte{} && before == after && prev.realm == next.realm))
}

// sameOwnerLocked 归属按原始的账号、企业、落盘版本以及域名路由共同核对。
// 即使运行时关闭国际版，也不能把 global 账号当成同 UID 的国内账号。
// 调用方持有 a.mu，next 是尚未公开的磁盘快照。
func (a *Auth) sameOwnerLocked(next *Auth) bool {
	realm := ResolveRealm(a.realm, a.Domain)
	return strings.TrimSpace(a.UID) != "" && a.UID == next.UID && a.EnterpriseID == next.EnterpriseID &&
		(realm == "cn" || realm == "global") && realm == ResolveRealm(next.realm, next.Domain) &&
		a.nativeRealmLocked() == next.nativeRealmLocked()
}

// ReadStoredSession 只复核先前已从磁盘加载的同一份账号文件。管理请求不提供路径。
func (a *Auth) ReadStoredSession() (*Auth, error) {
	return a.readStoredSession(true)
}

// ReadRefreshSession 也用于由命令行 Parse 后直接指定 FilePath 的账号。
// 仍须存在有效的在用文件；刷新不能复活已删除或改名停用的账号。
func (a *Auth) ReadRefreshSession() (*Auth, error) {
	return a.readStoredSession(false)
}

func (a *Auth) readStoredSession(requireLoaded bool) (*Auth, error) {
	a.mu.Lock()
	path, version, loaded := a.FilePath, a.storedFile, a.onDisk
	a.mu.Unlock()
	if (requireLoaded && !loaded) || path == "" || strings.HasSuffix(strings.ToLower(path), ".disabled") {
		return nil, errStorageChanged
	}
	if _, err := os.Lstat(path + ".disabled"); !os.IsNotExist(err) {
		return nil, errStorageChanged
	}
	raw, err := ReadAuthFile(path)
	if err != nil {
		return nil, err
	}
	next, err := Parse(raw)
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.sameOwnerLocked(next) || a.storedFile != version || a.FilePath != path {
		return nil, errStorageChanged
	}
	if a.refreshWriteFailed && next.RefreshToken == a.RefreshToken {
		return nil, errStorageChanged
	}
	if next.storedTokens == a.storedTokens && a.tokenVersion() != a.storedTokens {
		return nil, errStorageChanged // 续期已在内存中完成，但落盘尚未结束
	}
	next.FilePath = path
	next.rememberFile(raw)
	if !requireLoaded {
		if a.ProxyName != next.ProxyName || a.DeviceToken != next.DeviceToken {
			return nil, errStorageChanged
		}
		if !loaded && a.tokenVersion() == next.storedTokens {
			a.onDisk, a.storedTokens, a.storedFile = true, next.storedTokens, next.storedFile
		}
	}
	return next, nil
}

// RefreshSnapshot 同时获取原始版本、线路和凭证。显式 global 账号可能没有域名，
// 仅拷贝 Domain 会让刷新请求错误地使用国内版的版本判断。
func (a *Auth) RefreshSnapshot() *Auth {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.refreshSnapshotLocked()
}

func (a *Auth) refreshSnapshotLocked() *Auth {
	return &Auth{
		UID: a.UID, EnterpriseID: a.EnterpriseID, realm: a.realm, Domain: a.Domain,
		Nickname: a.Nickname, ProxyName: a.ProxyName, DeviceToken: a.DeviceToken,
		AccessToken: a.AccessToken, RefreshToken: a.RefreshToken, ExpiresAt: a.ExpiresAt,
		RefreshSucceededAt: a.RefreshSucceededAt, storedFile: a.storedFile,
	}
}

// MatchesRefreshLocked 对照发起换发前的私有快照。调用方持有 a.mu，或两者均为私有快照。
func (a *Auth) MatchesRefreshLocked(before *Auth) bool {
	return a.UID == before.UID && a.EnterpriseID == before.EnterpriseID &&
		a.ProxyName == before.ProxyName && a.DeviceToken == before.DeviceToken &&
		a.Domain == before.Domain && ResolveRealm(a.realm, a.Domain) == ResolveRealm(before.realm, before.Domain) &&
		a.AccessToken == before.AccessToken && a.RefreshToken == before.RefreshToken &&
		a.ExpiresAt == before.ExpiresAt && a.RefreshSucceededAt == before.RefreshSucceededAt
}

// AdoptNewerTokens 采纳其他进程已轮换的同一账号凭证。
// 同时记录写回基线。面板设置仍由热加载整体替换，不原地修改。
func (a *Auth) AdoptNewerTokens(disk *Auth) bool {
	if disk == nil || disk == a {
		return false
	}
	next := disk.RefreshSnapshot()
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.CanAdoptLocked(next) {
		return false
	}
	a.AccessToken, a.RefreshToken, a.ExpiresAt = next.AccessToken, next.RefreshToken, next.ExpiresAt
	a.RefreshSucceededAt = next.RefreshSucceededAt
	a.refreshWriteFailed = false
	// 归属已核验。同步实际落盘的域和版本，避免下一次换证带着旧路由写回。
	a.Domain, a.realm = next.Domain, next.realm
	a.storedTokens, a.onDisk = next.tokenVersion(), true
	a.storedFile = next.storedFile
	return true
}

// CanAdoptLocked 供磁盘同步和同一对象等待后复核共用。调用方持有 a.mu 或两者均为私有快照。
// 这里仅比对归属和代次；用于当次请求前还需确认 AT 有效期及线路。
func (a *Auth) CanAdoptLocked(next *Auth) bool {
	if !a.sameOwnerLocked(next) || strings.TrimSpace(next.AccessToken) == "" ||
		strings.TrimSpace(next.RefreshToken) == "" {
		return false
	}
	now := time.Now()
	candidate := RefreshTiming{ExpiresAt: next.ExpiresAt, SucceededAt: next.RefreshSucceededAt}
	if candidate.OlderThan(RefreshTiming{ExpiresAt: a.ExpiresAt, SucceededAt: a.RefreshSucceededAt}, now) {
		return false
	}
	if next.AccessToken == a.AccessToken {
		// 原 AT 只有在锁内看到明确的成功时间和有效期，且 RT 已轮换或
		// 到期时间延长时才能复用。只改文件时间或仅编辑到期时间不算续期。
		if _, ok := candidate.LastSuccess(now); !ok || next.ExpiresAt <= now.Unix() ||
			(next.RefreshToken == a.RefreshToken && next.ExpiresAt <= a.ExpiresAt) {
			return false
		}
	}
	return true
}

// 手工停用会把 .json 改名成 .json.disabled。旧刷新任务不能复活它。
func (a *Auth) readForSave() ([]byte, os.FileInfo, error) {
	raw, info, err := readAuthFile(a.FilePath)
	if err != nil && (a.onDisk || !os.IsNotExist(err)) {
		return nil, nil, err // 已被移除或改名的来源必须保留 os.ErrNotExist。
	}
	if _, err := os.Lstat(a.FilePath + ".disabled"); !os.IsNotExist(err) {
		return nil, nil, errStorageChanged
	}
	return raw, info, nil // 仅全新文件可以在没有原始字节时继续创建。
}

// 补 realm 也会替换整个文件。不能让启动迁移在面板轮换凭据时写回旧快照。
func (a *Auth) saveRealmBackfill() error {
	release, err := TryRefreshLock(a.FilePath)
	if err != nil {
		if _, _, readErr := a.readForSave(); readErr != nil {
			return readErr
		}
		return err
	}
	defer release()
	return a.SaveAtomic()
}

// 刷新只拥有凭证字段。磁盘中的策略（含新值、显式 0 及删除键）、账号信息、
// 插件扩展字段均优先，避免旧内存把新设置重置。UseNumber 避免大整数失真。
func (a *Auth) mergeStored(before []byte, fresh map[string]any, expected *Auth) (map[string]any, error) {
	if before == nil {
		return fresh, nil
	}
	disk, err := Parse(before)
	if err != nil {
		return nil, err
	}
	if !a.sameOwnerLocked(disk) || (expected != nil && !disk.MatchesRefreshLocked(expected)) {
		return nil, errStorageChanged
	}
	if a.storedTokens != [32]byte{} && disk.storedTokens != a.storedTokens && disk.storedTokens != a.tokenVersion() {
		return nil, errStorageChanged
	}
	var doc map[string]any
	dec := json.NewDecoder(bytes.NewReader(before))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		return nil, err
	}
	credentials, nested := doc["auth"].(map[string]any)
	if !nested {
		// 存量扁平文件沿用 SaveAtomic 的嵌套化迁移，不在顶层留下旧凭证。
		credentials = make(map[string]any)
		doc["auth"] = credentials
		account, _ := doc["account"].(map[string]any)
		if account == nil {
			account = make(map[string]any)
			doc["account"] = account
		}
		account["uid"], account["enterpriseId"], account["nickname"] = disk.UID, disk.EnterpriseID, disk.Nickname
		delete(doc, "access_token")
		if disk.RefreshToken != "" {
			delete(doc, "refresh_token")
		}
		if disk.ExpiresAt != 0 || expected != nil {
			delete(doc, "expires_at")
		}
		for k := range doc {
			switch strings.ToLower(k) {
			case "accesstoken", "refreshtoken", "expiresat", "domain", "realm", "uid", "enterpriseid", "nickname":
				delete(doc, k)
			}
		}
	}
	for k, v := range fresh["auth"].(map[string]any) {
		credentials[k] = v
	}
	if refreshed, ok := fresh["refresh_succeeded_at"]; ok {
		doc["refresh_succeeded_at"] = refreshed
	}
	if disk.realm != "" {
		credentials["realm"] = disk.realm
	}
	// 保留旧格式中已有的非空别名，不能在正常换发后留下相互矛盾的值。
	account, _ := doc["account"].(map[string]any)
	_, refreshed := fresh["refresh_succeeded_at"]
	for _, fields := range []map[string]any{doc, account, credentials} {
		for key, value := range fields {
			if value == nil || value == "" {
				continue
			}
			if key == "domain" && expected != nil && a.Domain != "" && a.Domain != expected.Domain {
				fields[key] = a.Domain
			}
			switch accountKeys[key] {
			case "accessToken":
				fields[key] = a.AccessToken
			case "refreshToken":
				if a.RefreshToken != "" {
					fields[key] = a.RefreshToken
				}
			case "expiresAt":
				if a.ExpiresAt != 0 || expected != nil {
					fields[key] = a.ExpiresAt
				}
			case "refresh_succeeded_at":
				if refreshed {
					fields[key] = a.RefreshSucceededAt
				}
			case "expiresIn":
				if refreshed {
					fields[key] = max(int64(0), a.ExpiresAt-a.RefreshSucceededAt)
				}
			}
		}
	}
	return doc, nil
}

// 调用方持 a.mu。临时文件不匹配账号 glob，替换前再次核对磁盘内容。
func (a *Auth) saveMerged(fresh map[string]any, expected *Auth, rename func(string, string) error) error {
	saveMu.Lock()
	defer saveMu.Unlock()
	for merged := false; ; merged = true {
		before, original, err := a.readForSave()
		if err != nil {
			return err
		}
		if before != nil {
			a.onDisk = true
		}
		doc, err := a.mergeStored(before, fresh, expected)
		if err != nil {
			return err
		}
		raw, err := marshalAuthFile(doc)
		if err != nil {
			return err
		}
		err = a.replaceAuthFile(raw, before, original, rename)
		if !merged && errors.Is(err, errStorageChanged) {
			continue // 写临时文件时面板修改了策略，只重新读取并合并一次。
		}
		var link *os.LinkError
		if expected != nil && original != nil && errors.As(err, &link) && link.Op == "rename" && transientRefreshRename(link.Err) {
			// 仅在换证后的原子替换遇到明确临时冲突时短暂等待一次。账号锁不释放，
			// 重建临时文件，以首次写入前的完整内容、文件身份和停用状态重新核验。
			// 不再合并变更，不重发请求，也不在本次调用外保留新凭证。
			time.Sleep(20 * time.Millisecond)
			return a.replaceAuthFile(raw, before, original, rename)
		}
		return err
	}
}

func marshalAuthFile(doc map[string]any) ([]byte, error) {
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxAuthFileBytes {
		raw, err = json.Marshal(doc)
		if err != nil {
			return nil, err
		}
		if len(raw) > MaxAuthFileBytes {
			return nil, ErrUnsafeAuthFile
		}
	}
	return raw, nil
}

func (a *Auth) replaceAuthFile(raw, before []byte, original os.FileInfo, rename func(string, string) error) error {
	tmp, err := os.CreateTemp(filepath.Dir(a.FilePath), ".auth-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	writeErr := a.writeReplacement(tmp, raw, before, original)
	closeErr := tmp.Close()
	if writeErr != nil || closeErr != nil {
		return errors.Join(writeErr, closeErr)
	}
	if err := rename(tmp.Name(), a.FilePath); err != nil {
		return err
	}
	a.storedTokens = a.tokenVersion()
	a.rememberFile(raw)
	return nil
}

func (a *Auth) writeReplacement(tmp *os.File, raw, before []byte, original os.FileInfo) error {
	if _, err := tmp.Write(raw); err != nil {
		return err
	}
	current, info, err := a.readForSave()
	if err != nil {
		return err
	}
	if (original == nil) != (info == nil) || !bytes.Equal(before, current) ||
		(original != nil && (!os.SameFile(original, info) || original.Mode() != info.Mode() ||
			!original.ModTime().Equal(info.ModTime()))) {
		return errStorageChanged
	}
	return preserveAuthOwner(tmp, original, info)
}
