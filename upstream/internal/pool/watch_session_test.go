package pool

import (
	"bytes"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
)

func TestSingleAccountEnableWaitsForOrdinaryRequests(t *testing.T) {
	p := New("")
	defer p.Close()
	a, b := &auth.Auth{UID: "a"}, &auth.Auth{UID: "b"}
	world := &auth.Auth{UID: "w", Domain: "www.workbuddy.ai"}
	p.SyncToDir([]*auth.Auth{a, b, world})
	doneA, doneB := p.Lease(a), p.Lease(b)
	if doneA == nil || doneB == nil {
		t.Fatal("normal pool did not grant leases")
	}
	p.SetSingleAccount(true)
	if p.Pick("m") != nil || p.ServableForRealm("cn") || p.SingleStatus().CN.State != "busy" {
		t.Fatal("new binding while old accounts active")
	}
	if p.PickExcludingForRealm(nil, "m", "global") != world {
		t.Fatal("unrelated version blocked")
	}
	doneB()
	p.SetSingleAccount(true)
	if p.Pick("m") != nil || p.SingleStatus().CN.State != "busy" {
		t.Fatal("resumed with one account outstanding")
	}
	doneA()
	next := p.Pick("m")
	if next == nil || p.Pick("different") != next {
		t.Fatal("did not bind after drain")
	}
}

func TestSingleAccountRemovedPrimaryDrains(t *testing.T) {
	for _, uid := range []string{"same", "different"} {
		t.Run(uid, func(t *testing.T) {
			p := New("")
			defer p.Close()
			a := &auth.Auth{UID: "same"}
			b := &auth.Auth{UID: uid}
			world := &auth.Auth{UID: "world", Domain: "www.workbuddy.ai"}
			p.SetSingleAccount(true)
			p.Add(a)
			done := p.Lease(p.Pick("m"))
			if done == nil || !p.Acquire(a.UID) {
				t.Fatal("leases not acquired")
			}
			p.SyncToDir(nil)
			p.SyncToDir([]*auth.Auth{b, world})
			assertHeld := func() {
				t.Helper()
				if p.SingleStatus().CN.State != "busy" || p.Pick("m") != nil ||
					p.PickByUIDForModel(uid, "m") != nil || p.CanDispatch(a, "m") ||
					p.Lease(b) != nil || p.ServableForRealm("cn") ||
					len(p.AvailableUIDsForModelRealm("m", "cn")) != 0 ||
					p.WeightedPickAmong([]string{uid}, "m") != "" {
					t.Fatal("removed primary was still in flight")
				}
			}
			assertHeld()
			if p.PickExcludingForRealm(nil, "m", "global") != world {
				t.Fatal("drain crossed realms")
			}
			p.Release(a.UID)
			assertHeld()
			done()
			if p.Pick("m") != b || !p.CanDispatch(b, "m") {
				t.Fatal("did not resume after the last release")
			}
			next := p.Lease(b)
			if next == nil {
				t.Fatal("replacement not leasable")
			}
			done()
			if p.byUID[uid].inFlight.Load() != 1 {
				t.Fatal("duplicate release affected new lease")
			}
			next()
		})
	}
}

func TestReplacedSessionResultsStayWithOriginalSelection(t *testing.T) {
	p := New("")
	defer p.Close()
	p.SetSingleAccount(true)
	a := &auth.Auth{UID: "fixture", AccessToken: "old"}
	b := &auth.Auth{UID: "fixture", AccessToken: "new"}
	p.Add(a)
	done := p.Lease(p.Pick("m"))
	if done == nil {
		t.Fatal("missing lease")
	}
	p.SyncToDir([]*auth.Auth{b})
	if p.Pick("m") != nil || p.CanDispatch(a, "m") {
		t.Fatal("credential changed during preflight")
	}
	p.NoteAuthFailureFor(b, "401 auth rejected")
	p.NoteSuccessFor(a)
	p.ClearSessionDeadFor(a)
	p.DisableFor(a, sessionDeadReason)
	for i := 0; i < SessionDeadThreshold(); i++ {
		p.NoteAuthFailureFor(a, sessionDeadReason)
	}
	if e := p.byUID[a.UID]; e.disabled || e.sessionDeadFails != 1 || e.successCount != 0 {
		t.Fatal("old events affected replacement")
	}
	done()
	if p.Pick("m") != b || !p.CanDispatch(b, "m") {
		t.Fatal("new credential not usable")
	}
	p.ClearSessionDeadFor(b)
	p.NoteSuccessFor(b)
	if e := p.byUID[b.UID]; e.sessionDeadFails != 0 || e.successCount != 1 {
		t.Fatal("current events ignored")
	}
	p.DisableFor(b, "401 token revoked")
	p.DisableFor(b, sessionDeadReason)
	for i := 0; i < SessionDeadThreshold(); i++ {
		p.NoteAuthFailureFor(b, "401 auth rejected")
	}
	if p.byUID[b.UID].reason != "401 token revoked" {
		t.Fatal("late generic rejection overwrote explicit revocation")
	}
	const restriction = "account restricted by upstream (policy restriction)"
	p.DisableFor(b, restriction)
	p.DisableFor(b, sessionDeadReason)
	for i := 0; i < SessionDeadThreshold(); i++ {
		p.NoteAuthFailureFor(b, "401 auth rejected")
	}
	if p.byUID[b.UID].reason != restriction {
		t.Fatal("credential error downgraded policy restriction")
	}
}

func TestWatchUnrelatedEditDoesNotInvalidateSelection(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "workbuddy-main.json")
	rewriteWatchWeight(t, path, 1)
	p := New("")
	defer p.Close()
	p.SetSingleAccount(true)
	var w authWatch
	w.poll(p, dir)
	a := p.Pick("m")
	done := p.Lease(a)
	if done == nil {
		t.Fatal("missing lease")
	}
	defer done()
	writeAuthFile(t, dir, "u2", "second")
	w.poll(p, dir)
	if p.AuthByUID("u1") != a || !p.CanDispatch(a, "m") {
		t.Fatal("unrelated file replaced active object")
	}
	a.Lock()
	a.AccessToken, a.RefreshToken = "just-refreshed", "pending-save"
	a.Unlock()
	writeAuthFile(t, dir, "u3", "third")
	w.poll(p, dir)
	if p.AuthByUID("u1") != a || !p.CanDispatch(a, "m") {
		t.Fatal("unrelated file rolled back a pending refresh")
	}
	if _, ok := p.ReviveSession(a.UID); ok {
		t.Fatal("revived a stale disk session during refresh")
	}
	if err := a.SaveAtomic(); err != nil {
		t.Fatal(err)
	}
	w.poll(p, dir)
	if p.AuthByUID("u1") != a || !p.CanDispatch(a, "m") {
		t.Fatal("a self-save invalidated the refreshed object")
	}
	rewriteWatchWeight(t, path, 2)
	w.poll(p, dir)
	if p.AuthByUID("u1") == a || p.CanDispatch(a, "m") {
		t.Fatal("policy change ignored")
	}
	p.SetSingleAccount(false)
	if p.CanDispatch(a, "m") {
		t.Fatal("obsolete object dispatched outside single-account mode")
	}
}

func TestWatchPanelPauseRetainsRestrictionsUntilDeletion(t *testing.T) {
	for _, mode := range []string{"reload", "restart"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "workbuddy-operator-label.json")
			stopped := path + ".disabled"
			state := filepath.Join(dir, "state.json")
			rewriteWatchWeight(t, path, 1)
			start := func() *Pool {
				t.Helper()
				p, stop, err := NewWatched(state, dir, nil)
				if err != nil {
					t.Fatal(err)
				}
				stop()
				t.Cleanup(p.Close)
				p.SetSingleAccount(true)
				return p
			}
			p := start()
			a := p.Pick("m")
			done := p.Lease(a)
			if done == nil {
				t.Fatal("missing initial lease")
			}
			p.CooldownSoftForModel("u1", time.Hour, time.Now().Add(time.Hour), "m", "6004 model rate limit")
			p.NoteAuthFailureFor(a, sessionDeadReason)
			p.DisableFor(a, "401 token revoked")
			p.PauseRefreshRateLimited(a.UID, time.Hour)
			if err := os.Rename(path, stopped); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "workbuddy-other.json"), []byte(`{"uid":"u2","accessToken":"backup","realm":"cn"}`), 0600); err != nil {
				t.Fatal(err)
			}
			var w authWatch
			w.poll(p, dir)
			if p.AuthByUID(a.UID) != nil || p.CanDispatch(a, "m") || p.Pick("m") != nil || p.SingleStatus().CN.State != "busy" {
				t.Fatal("paused account exposed or replaced too early")
			}
			// 先停用、后收到本次请求的 429。只能按已知版本和企业记下真正的限流。
			wait := time.Now().Add(time.Hour)
			s := ScopeOf(a)
			wrong := ScopeOf(&auth.Auth{UID: a.UID, EnterpriseID: "different"})
			p.CooldownSoftForModel(a.UID, time.Minute, wait, "no-scope", "6004 model rate limit")
			p.CooldownSoftForModel(a.UID, time.Minute, wait, "wrong", "6004 model rate limit", wrong)
			p.CooldownSoftForModel(a.UID, time.Minute, wait, "late", "6004 model rate limit", s)
			p.CooldownSoftRate(a.UID, time.Minute, wait.Add(time.Hour), "429 rate limit", wrong)
			p.CooldownSoftRate(a.UID, time.Minute, wait, "429 rate limit", s)
			p.BlockModelBackoff(a.UID, "unavailable", "11102 unavailable", s)
			p.Cooldown(a.UID, CoolHard, time.Hour, "余额不足", s)
			done()
			if next := p.Pick("m"); next == nil || next.UID != "u2" {
				t.Fatal("explicit pause did not release primary")
			}
			raw, err := os.ReadFile(stopped)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(stopped, append(raw, ' '), 0600); err != nil {
				t.Fatal(err)
			}
			if fp, ok := dirFingerprint(dir); !ok || fp != w.last {
				t.Fatal("inactive credential contents changed the fingerprint")
			}
			if mode == "restart" {
				p.Close()
				p = start()
				if p.AuthByUID(a.UID) != nil || len(p.List()) != 1 {
					t.Fatal("restart exposed inactive account")
				}
			}
			if err := os.Rename(stopped, path); err != nil {
				t.Fatal(err)
			}
			w.poll(p, dir)
			e := p.byUID[a.UID]
			if e == nil || !e.disabled || e.reason != "401 token revoked" || e.sessionDeadFails != 1 || !e.refreshRiskActive(time.Now()) || !e.modelCooled(time.Now(), "m") {
				t.Fatal("temporary rename erased account protections")
			}
			now := time.Now()
			if e.rateLimit == nil || !e.rateLimit.Until.Equal(wait) || !e.creditCooling(now) ||
				!e.modelCooled(now, "late") || !e.modelCooled(now, "unavailable") ||
				e.modelCooled(now, "no-scope") || e.modelCooled(now, "wrong") {
				t.Fatal("late or unrelated limits mishandled during temporary pause")
			}
			if err := os.Rename(path, stopped); err != nil {
				t.Fatal(err)
			}
			w.poll(p, dir)
			if err := os.Remove(stopped); err != nil {
				t.Fatal(err)
			}
			w.poll(p, dir)
			if _, ok := readInitialState(t, state).Accounts[a.UID]; ok {
				t.Fatal("retained a permanently deleted inactive account")
			}
		})
	}
}

func TestWatchConflictingPauseMarkerIsNotAnExplicitRelease(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "workbuddy-operator-label.json")
	rewriteWatchWeight(t, path, 1)
	p := New("")
	defer p.Close()
	p.SetSingleAccount(true)
	var w authWatch
	w.poll(p, dir)
	a := p.Pick("m")
	if err := os.WriteFile(path+".disabled", []byte("unreadable fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "workbuddy-other.json"), []byte(`{"uid":"u2","accessToken":"backup","realm":"cn"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, ok := p.ReviveSession(a.UID); ok {
		t.Fatal("accepted ambiguous credentials")
	}
	if err := a.SaveAtomic(); err == nil {
		t.Fatal("wrote credentials despite a conflicting disabled marker")
	}
	w.poll(p, dir)
	if p.AuthByUID(a.UID) != nil || p.Pick("m") != nil || p.SingleStatus().CN.State != "unavailable" {
		t.Fatal("ambiguous files surrendered the primary")
	}
	if err := os.Remove(path + ".disabled"); err != nil {
		t.Fatal(err)
	}
	w.poll(p, dir)
	if current := p.Pick("m"); current == nil || current.UID != a.UID {
		t.Fatal("removed marker was not detected")
	}
}

func TestWatchConcurrentReLoginAndLateReply(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "workbuddy-operator-label.json")
	rewriteWatchWeight(t, path, 1)
	p := New("")
	defer p.Close()
	p.SetSingleAccount(true)
	if _, ok := p.reloadAuthDir(dir); !ok {
		t.Fatal("initial directory not loaded")
	}
	a := p.Pick("m")
	done := p.Lease(a)
	if done == nil {
		t.Fatal("missing initial lease")
	}
	p.DisableFor(a, sessionDeadReason)
	if err := os.WriteFile(path, []byte(`{"uid":"u1","accessToken":"next-fixture","realm":"cn"}`), 0600); err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	var wg sync.WaitGroup
	run := func(f func()) {
		wg.Add(1)
		go func() { defer wg.Done(); <-start; f() }()
	}
	run(func() {
		if _, ok := p.reloadAuthDir(dir); !ok {
			t.Error("directory sync failed")
		}
	})
	run(func() {
		if _, ok := p.ReviveSession(a.UID); !ok {
			t.Error("re-login sync failed")
		}
	})
	run(func() {
		p.DisableFor(a, sessionDeadReason)
		p.NoteAuthFailureFor(a, sessionDeadReason)
		done()
	})
	close(start)
	wg.Wait()
	if got := p.Pick("m"); got == nil || got == a || got.AccessTokenValue() != "next-fixture" || p.byUID[a.UID].sessionDeadFails != 0 {
		t.Fatal("late reply or directory poll defeated explicit re-login")
	}
}

func TestWatchDamagedFileProtectsStateAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "workbuddy-manually-named.json")
	state := filepath.Join(dir, "state.json")
	rewriteWatchWeight(t, path, 1)
	start := func() *Pool {
		t.Helper()
		p, stop, err := NewWatched(state, dir, nil)
		if err != nil {
			t.Fatal(err)
		}
		stop()
		t.Cleanup(p.Close)
		p.SetSingleAccount(true)
		return p
	}
	p := start()
	a := p.Pick("m")
	if a == nil {
		t.Fatal("fixture not loaded")
	}
	p.CooldownSoftForModel("u1", time.Hour, time.Now().Add(time.Hour), "m", "6004 model rate limit")
	p.SetManualDisabled("u1", true, "maintenance")
	p.NoteAuthFailureFor(a, sessionDeadReason)
	backup := filepath.Join(dir, "workbuddy-backup.json")
	if err := os.WriteFile(backup, []byte(`{"uid":"u2","accessToken":"backup-token","realm":"cn"}`), 0600); err != nil {
		t.Fatal(err)
	}
	for _, broken := range []string{`{"uid":"u1",`, `{"accessToken":"partial"}`, `{"uid":"u1","accessToken":"partial","credit_reserve":-1}`} {
		if err := os.WriteFile(path, []byte(broken), 0600); err != nil {
			t.Fatal(err)
		}
		if _, ok := p.reloadAuthDir(dir); !ok {
			t.Fatal("failed to reconcile other valid files")
		}
		if p.AuthByUID("u1") != nil || p.AuthByUID("u2") == nil || p.Pick("other") != nil ||
			p.CanDispatch(a, "other") || p.Lease(a) != nil || len(p.List()) != 1 || p.ServableNow() {
			t.Fatal("malformed primary was used, dropped, or displaced")
		}
	}
	p.Close()
	raw, err := os.ReadFile(state)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"manually-named", "private-fixture-token", "backup-token"} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatal("private file metadata persisted")
		}
	}
	q := start()
	if q.AuthByUID("u1") != nil || q.Pick("other") != nil || q.SingleStatus().CN.State != "unavailable" {
		t.Fatal("restart exposed malformed primary")
	}
	rewriteWatchWeight(t, path, 2)
	if _, ok := q.reloadAuthDir(dir); !ok {
		t.Fatal("repair not applied")
	}
	e := q.byUID["u1"]
	if e == nil || !e.manualDisabled || e.manualReason != "maintenance" || e.sessionDeadFails != 1 || !e.modelCooled(time.Now(), "m") {
		t.Fatal("lost state during repair")
	}
	q.SetManualDisabled("u1", false, "")
	if q.Pick("m") != nil || q.Pick("other") != e.a {
		t.Fatal("model cooldown or original binding lost")
	}
	if err := os.WriteFile(path, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	q.reloadAuthDir(dir)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	q.reloadAuthDir(dir)
	if got := q.Pick("other"); got == nil || got.UID != "u2" {
		t.Fatal("actual removal kept an orphan binding")
	}
}
