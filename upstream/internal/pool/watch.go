// watch.go 轮询账号目录，适用于原生和容器部署。账号文件由写入方原子替换。
// 同名、等长且保留修改时间的替换也要生效，尤其是账号的余额保护设置。
package pool

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"hash"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"workbuddy2api/internal/auth"
)

// NewWatched 创建服务端账号池。仅在目录首次完整可读时恢复状态，
// 防止尚未挂载的目录被当成空目录并清除冷却或手动停用记录。
func NewWatched(stateFp, dir string, store StoreSnapshotter) (*Pool, func(), error) {
	return newWatched(stateFp, dir, store, 5*time.Second)
}

func newWatched(stateFp, dir string, store StoreSnapshotter, interval time.Duration) (*Pool, func(), error) {
	if dir != "" {
		if _, err := auth.LoadAuthFilesStrict(dir); err != nil {
			// Windows 对普通文件调用 ReadDir 可能也会报告路径不存在。
			if _, statErr := os.Stat(dir); !os.IsNotExist(err) || !os.IsNotExist(statErr) {
				return nil, nil, err
			}
		}
	}
	p := New("")
	p.stateFp = stateFp
	p.SetStore(store)
	if stateFp != "" {
		p.startFlusher()
	}
	state := authWatch{restore: stateFp != "", deferBalances: true}
	if dir != "" {
		state.initial = make(chan struct{})
		p.authReady = state.initial
	}
	return p, state.start(p, dir, interval), nil
}

// AuthDirReady 在首次完整读取账号目录（包括确实为空的目录）并恢复状态后关闭。
// 手动构造、无需等待监听器的池返回 nil。
func (p *Pool) AuthDirReady() <-chan struct{} { return p.authReady }

// StartAuthDirWatch 在接收请求前再同步一次，覆盖首次加载与开始监听之间的写入。
// 目录暂时不可读时保留已有池并重试。停止函数可重复调用，返回后不再更新池。
func (p *Pool) StartAuthDirWatch(dir string) func() {
	return p.startAuthDirWatch(dir, 5*time.Second)
}

func (p *Pool) startAuthDirWatch(dir string, watchInterval time.Duration) func() {
	return (&authWatch{}).start(p, dir, watchInterval)
}

func (state *authWatch) start(p *Pool, dir string, watchInterval time.Duration) func() {
	if dir == "" {
		log.Printf("[watch] auths 目录未配置，跳过热加载监听")
		return func() {}
	}
	state.poll(p, dir)
	state.deferBalances = false // 服务启动时先等调用方设置临期窗口，后续轮询再接收面板结果。
	log.Printf("[watch] auths 目录监听已启用（每 %s 检查一次）", watchInterval)

	done, stopped := make(chan struct{}), make(chan struct{})
	ticker := time.NewTicker(watchInterval)
	go func() {
		defer close(stopped)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				state.poll(p, dir)
			}
		}
	}()
	return sync.OnceFunc(func() {
		close(done)
		<-stopped
	})
}

type authWatch struct {
	initial       chan struct{}
	last          string
	ready, failed bool
	restore       bool
	deferBalances bool
	balances      map[string]os.FileInfo
}

func (s *authWatch) poll(p *Pool, dir string) {
	// 未变化时只计算指纹，不重新解析或替换池里的凭证。
	var fp string
	ok := true
	if s.ready || s.restore {
		fp, ok = dirFingerprint(dir)
	}
	if ok && (!s.ready || s.last != fp) {
		if !s.ready && s.restore {
			fp, ok = p.restoreAuthDir(dir)
		} else {
			fp, ok = p.reloadAuthDir(dir)
		}
	}
	if !ok {
		if !s.failed {
			log.Printf("WARN: [watch] 账号目录暂时无法完整读取，保留当前账号池并自动重试")
		}
		s.failed = true
		return
	}
	if s.failed || (s.ready && fp != s.last) {
		log.Printf("[watch] 已同步账号目录")
	}
	if !s.ready && s.initial != nil {
		close(s.initial)
	}
	s.last, s.ready, s.failed = fp, true, false
	if !s.deferBalances {
		s.pollBalances(p, dir)
	}
}

// 在独立的临时池中恢复状态，避免把只有 UID 的占位条目交给选号或定时任务。
// 目录重新核对成功才整体移交。读取磁盘和 Redis 时不持有服务池的锁。
func (p *Pool) restoreAuthDir(dir string) (string, bool) {
	p.mu.RLock()
	pending := &Pool{stateFp: p.stateFp, store: p.store, byUID: make(map[string]*entry)}
	p.mu.RUnlock()
	pending.load()
	pending.RestoreFromSnapshot()
	fp, ok := pending.reloadAuthDir(dir)
	if !ok {
		return "", false
	}
	p.mu.Lock()
	p.byUID = pending.byUID
	p.quarantined = pending.quarantined
	p.primary = pending.primary
	p.active = pending.active
	p.alignActiveLocked()
	p.persistFails = pending.persistFails
	if pending.dirty.Load() {
		p.dirty.Store(true)
	}
	p.mu.Unlock()
	return fp, true
}

// reloadAuthDir 只提交完整读取、核对过的快照。读取期间可能发生停用、
// 凭证更新或首次补写 realm。变化时重读一次，持续变化则留待下一轮。
func (p *Pool) reloadAuthDir(dir string) (string, bool) {
	p.snapshotMu.Lock()
	defer p.snapshotMu.Unlock()
	for i := 0; i < 2; i++ {
		var loaded authFingerprint
		files := make(map[string]bool)
		accounts, err := auth.LoadDirWithReader(dir, func(path string) ([]byte, error) {
			files[path] = true
			return loaded.read(path)
		}, loaded.disabledFile)
		if err != nil {
			return "", false
		}
		current, ok := dirFingerprint(dir)
		if !ok {
			return "", false
		}
		if current == loaded.sum() {
			for _, a := range accounts {
				delete(files, a.FilePath)
			}
			rejected := make(map[string]bool, len(files))
			for f := range files {
				rejected[authFileID(f)] = true
			}
			if len(rejected) > 0 {
				log.Printf("WARN: [watch] %d 个账号文件暂不可用，保留原有状态并暂停对应账号", len(rejected))
			}
			p.syncToDir(accounts, rejected, loaded.disabled)
			return current, true
		}
	}
	return "", false
}

// 只关联同目录下的文件名，状态快照不写入完整路径或任何凭据指纹。
func authFileID(path string) string {
	if path == "" {
		return ""
	}
	id := sha256.Sum256([]byte(filepath.Base(path)))
	return hex.EncodeToString(id[:])
}

// quarantineLocked 保留账号的停用、冷却和调度状态，但不再提供凭证。
func (p *Pool) quarantineLocked(e *entry) {
	p.observeRefreshLocked(e, e.observeSession(e.a), time.Now())
	p.drainLocked(e)
	if p.quarantined == nil {
		p.quarantined = make(map[string]*entry)
	}
	uid := e.a.UID
	e.a = &auth.Auth{UID: uid}
	p.quarantined[uid] = e
	delete(p.byUID, uid)
}

// 不能继续用回滚的令牌，也不能绕过磁盘上的新线路设置沿用内存中的旧配置。
// 只暂停该文件，待同一账号恢复到原来的或更新的凭据后由观察器重新核对。
func (p *Pool) quarantineRollbackLocked(e *entry, path string) {
	if id := authFileID(path); id != "" && id != e.fileID {
		e.fileID = id
		p.dirty.Store(true)
	}
	if p.quarantined[e.a.UID] != nil {
		return
	}
	p.quarantineLocked(e)
	p.dirty.Store(true)
	log.Printf("WARN: [watch] 账号文件的成功续期时间早于本地记录，已暂停该账号，请核对账号目录")
}

// 没有连续失败或旧快照缺少凭证基线时，状态查询无需计算凭证摘要。
func (e *entry) observeSession(a *auth.Auth) auth.SessionObservation {
	if e.sessionDeadFails == 0 || e.failedSession == nil {
		return auth.SessionObservation{RefreshTiming: a.RefreshTiming()}
	}
	return a.ObserveSession()
}

// 账号文件可能刚被另一个进程换发，目录监听还没来得及读到。只在会话失败
// 路径、池锁之外检查，不能把普通的文件编辑当作登录证明，也不能丢弃账号级限制。
// 本次不使用新令牌重试，目录监听会照常核对整批账号后再加载。
func supersededOnDisk(a *auth.Auth, reason string) bool {
	if a.FilePath == "" || !isReauthReason(reason) {
		return false
	}
	before := a.RefreshSnapshot()
	disk, err := a.ReadStoredSession()
	if err != nil {
		return false
	}
	now := time.Now()
	timing := disk.RefreshTiming()
	if _, valid := timing.LastSuccess(now); !valid || timing.SucceededAt < before.RefreshSucceededAt ||
		(timing.ExpiresAt > 0 && timing.ExpiresAt <= now.Unix()) {
		return false
	}
	if timing.SucceededAt == before.RefreshSucceededAt {
		return disk.ObserveSession().RotatedWithinSecond(before.ObserveSession(), now)
	}
	return disk.AccessToken != before.AccessToken || timing.ExpiresAt > before.ExpiresAt ||
		(timing.ExpiresAt > now.Unix() && disk.RefreshToken != "" && disk.RefreshToken != before.RefreshToken)
}

func (e *entry) olderRefresh(timing auth.RefreshTiming, now time.Time) bool {
	return e.refreshAt != nil && timing.OlderThan(auth.RefreshTiming{SucceededAt: *e.refreshAt}, now)
}

// 读取状态与更新计数共用这个判断。原地续期完成后，池回调可能还没执行。
// 旧快照首次见到续期时间时只建立基线，失效的回执不能清零，已生效的禁用保持不变。
func (e *entry) failuresAfterRefresh(timing auth.SessionObservation, now time.Time) (failures int, advanced bool) {
	if _, valid := timing.LastSuccess(now); !valid || (e.refreshAt != nil && timing.SucceededAt < *e.refreshAt) {
		return e.sessionDeadFails, false
	}
	if e.refreshAt != nil && timing.SucceededAt == *e.refreshAt {
		if !e.disabled && e.sessionDeadFails > 0 && e.failedSession != nil && timing.RotatedWithinSecond(*e.failedSession, now) {
			return 0, true
		}
		return e.sessionDeadFails, false
	}
	if e.refreshAt != nil && !e.disabled && (timing.ExpiresAt == 0 || timing.ExpiresAt > now.Unix()) {
		return 0, true
	}
	return e.sessionDeadFails, true
}

// 更新基线和中断旧会话的连续失败必须在同一把池锁下完成。
func (p *Pool) observeRefreshLocked(e *entry, timing auth.SessionObservation, now time.Time) {
	failures, advanced := e.failuresAfterRefresh(timing, now)
	if !advanced {
		return
	}
	if e.refreshAt != nil {
		p.dirty.Store(true)
	}
	e.sessionDeadFails = failures
	e.failedSession = nil
	stamp := timing.SucceededAt
	e.refreshAt = &stamp
}

// ReviveSession 仅由管理端在已验证登录成功后显式调用。监听发现新令牌本身
// 并不表示通过了认证。先同步读取本账号，避免旧令牌在下一轮监听之前重新出池。
// ok=false 表示账号在复核中消失或发生变化，调用方应保留禁用并提示稍后重试。
func (p *Pool) ReviveSession(uid string) (changed, ok bool) {
	p.snapshotMu.Lock()
	defer p.snapshotMu.Unlock()
	prev := p.AuthByUID(uid)
	if prev == nil {
		return false, false
	}
	unchanged := prev.AccessUnchanged()
	current, err := prev.ReadStoredSession()
	if err != nil {
		return false, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.selectedLocked(uid, prev, unchanged)
	if e == nil || prev.NativeRealm() != current.NativeRealm() {
		return false, false
	}
	now := time.Now()
	p.observeRefreshLocked(e, e.observeSession(prev), now)
	timing := e.observeSession(current)
	if e.olderRefresh(timing.RefreshTiming, now) || (timing.ExpiresAt > 0 && timing.ExpiresAt <= now.Unix()) {
		return false, false
	}
	if e.disabled && !isReauthReason(e.reason) {
		return false, true
	}
	changed = e.disabled || e.sessionDeadFails != 0
	p.observeRefreshLocked(e, timing, now)
	// 即使同一登录被重复确认，也不能接受上一代正在结束的请求回写。
	// changed 仍只表示禁用或连续失败状态发生了变化。
	p.drainLocked(e)
	e.a = current
	if changed {
		if e.disabled {
			e.disabled, e.reason = false, ""
		}
		e.resetSessionFailures()
		p.dirty.Store(true)
	}
	return changed, true
}

// authFingerprint 仅保留摘要。文件名按字节排序，NUL 分隔文件名，
// 固定长度摘要区分内容。被拒绝的文件独立标记，避免每轮重复告警。
type authFingerprint struct {
	h        hash.Hash
	disabled map[string]bool
}

// 面板的临时停用会把账号改名为 *.json.disabled。只将原文件名纳入指纹，
// 不打开停用文件。内容变化不触发加载，真正删除和启用会改变目录指纹。
func (fp *authFingerprint) disabledFile(name string) {
	if fp.h == nil {
		fp.h = sha256.New()
	}
	if fp.disabled == nil {
		fp.disabled = make(map[string]bool)
	}
	fp.h.Write([]byte(name))
	fp.h.Write([]byte{0, 2})
	fp.disabled[authFileID(name)] = true
}

func (fp *authFingerprint) read(path string) ([]byte, error) {
	raw, err := auth.ReadAuthFile(path)
	if err != nil && !errors.Is(err, auth.ErrUnsafeAuthFile) {
		return nil, err
	}
	if fp.h == nil {
		fp.h = sha256.New()
	}
	fp.h.Write([]byte(filepath.Base(path)))
	if err != nil {
		fp.h.Write([]byte{0, 0})
	} else {
		fp.h.Write([]byte{0, 1})
		digest := sha256.Sum256(raw)
		fp.h.Write(digest[:])
	}
	return raw, err
}

func (fp *authFingerprint) sum() string {
	if fp.h == nil {
		return ""
	}
	return hex.EncodeToString(fp.h.Sum(nil))
}

// 空目录是有效快照。目录或文件读取失败时不可把空结果当作全部删除。
func dirFingerprint(dir string) (string, bool) {
	var fp authFingerprint
	files, err := auth.LoadAuthFilesStrict(dir, fp.disabledFile)
	if err != nil {
		return "", false
	}
	for _, f := range files {
		if _, err := fp.read(f); err != nil && !errors.Is(err, auth.ErrUnsafeAuthFile) {
			return "", false
		}
	}
	return fp.sum(), true
}
