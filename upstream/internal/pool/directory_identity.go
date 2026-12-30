package pool

import (
	"log"
	"time"

	"workbuddy2api/internal/auth"
)

// 在池锁外建立索引。相同 UID 可能有多份文件，目录读取顺序不能作为登录新旧的证据。
type authDirectory struct {
	latest, byFile map[string]*auth.Auth
	duplicates     map[string][]*auth.Auth
}

func indexAuthDirectory(accounts []*auth.Auth) authDirectory {
	d := authDirectory{
		latest:     make(map[string]*auth.Auth, len(accounts)),
		byFile:     make(map[string]*auth.Auth, len(accounts)),
		duplicates: make(map[string][]*auth.Auth),
	}
	for _, a := range accounts {
		if id := authFileID(a.FilePath); id != "" {
			d.byFile[id] = a
		}
		if prev := d.latest[a.UID]; prev != nil && (a.FilePath != "" || prev.FilePath != "") {
			if d.duplicates[a.UID] == nil {
				d.duplicates[a.UID] = []*auth.Auth{prev}
			}
			d.duplicates[a.UID] = append(d.duplicates[a.UID], a)
		}
		d.latest[a.UID] = a
	}
	return d
}

// 没有可信文件记录时，仅在同一归属、只有一个未过期凭证且其余均明确过期时才可确认。
func onlyCurrentFile(files []*auth.Auth, now int64) *auth.Auth {
	scope := ScopeOf(files[0])
	var current *auth.Auth
	for _, a := range files {
		if !scope.Matches(a) {
			return nil
		}
		expires := a.ExpiresAtValue()
		if expires <= 0 {
			return nil
		}
		if expires > now {
			if current != nil || !auth.ValidRefreshCredential(a.AccessTokenValue()) {
				return nil
			}
			current = a
		}
	}
	return current
}

// 核对原文件。登录代次、原文件中的新凭据仍交由 upsertLocked 处理。
func (d authDirectory) resolve(uid string, previous *entry, now int64) *auth.Auth {
	var original *auth.Auth
	if previous != nil && previous.fileID != "" {
		original = d.byFile[previous.fileID]
		if original != nil && original.UID != uid {
			return nil // 原路径已属于另一个账号，不能继续使用旁边的同 UID 副本。
		}
	}
	copies := d.duplicates[uid]
	if len(copies) == 0 {
		return d.latest[uid] // 单一文件改名、删除和明确停用继续使用原有规则。
	}
	for _, a := range copies {
		// 直接调用 SyncToDir 时不能放宽目录加载器对重复保留积分的限制。
		if a.FilePath == "" || a.CreditReserve != 0 {
			return nil
		}
	}
	if previous == nil || previous.fileID == "" {
		original = onlyCurrentFile(copies, now)
	}
	if original != nil && previous != nil && previous.billingID != "" && previous.billingID != ScopeOf(original).billingID() {
		return nil
	}
	return original
}

// 目录冲突和文件损坏一样隔离，不能按删除处理，否则会遗失禁用、冷却和原接单名额。
func (d authDirectory) reconcileLocked(previous map[string]*entry) map[string]bool {
	conflicts := make(map[string]bool)
	now := time.Now().Unix()
	for uid := range d.latest {
		if selected := d.resolve(uid, previous[uid], now); selected != nil {
			d.latest[uid] = selected
		} else {
			conflicts[uid] = true
			delete(d.latest, uid)
		}
	}
	if len(conflicts) != 0 {
		log.Printf("WARN: [watch] %d 个账号的重复文件或归属存在冲突，已暂停加载，请核对账号目录", len(conflicts))
	}
	return conflicts
}
