package pool

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
)

func activeFixture(t *testing.T, path string, n, limit int) (*Pool, []*auth.Auth) {
	t.Helper()
	p := New(path)
	t.Cleanup(p.Close)
	accounts := make([]*auth.Auth, 0, n)
	for i := 0; i < n; i++ {
		uid := fmt.Sprintf("member-%d", i)
		accounts = append(accounts, &auth.Auth{UID: uid, AccessToken: "private-access-" + uid, FilePath: "workbuddy-" + uid + ".json"})
	}
	p.SyncToDir(accounts)
	p.SetAccountPolicy(false, limit)
	return p, accounts
}

func TestActiveAccountConcurrentFirstBatchAndSticky(t *testing.T) {
	p, accounts := activeFixture(t, "", 8, 2)
	for i := range 5 {
		p.Add(&auth.Auth{UID: fmt.Sprintf("global-%d", i), Domain: "www.workbuddy.ai"})
	}
	if p.PickByUIDForModel(accounts[0].UID, "first") != nil || p.Lease(accounts[0]) != nil || p.CanDispatch(accounts[0], "first") {
		t.Fatal("stale direct request elected a member")
	}
	if !p.ServableNow() || p.WeightedPickAmong(p.AvailableUIDsForRealm("cn"), "first") == "" || p.ActiveStatus() != (ActiveAccountStatus{Limit: 2}) {
		t.Fatal("read changed membership")
	}
	var wg sync.WaitGroup
	for i := range 128 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			realm := []string{"global", "cn"}[i%2]
			m := fmt.Sprintf("model-%d", i%7)
			a := p.PickExcludingForRealm(nil, m, realm)
			if a == nil || a.NativeRealm() != realm || !p.CanDispatch(a, m) {
				t.Errorf("bad realm or selection %s", realm)
				return
			}
			release := p.Lease(a)
			if release == nil {
				t.Error("missing lease")
				return
			}
			defer release()
			members := p.AvailableUIDsForModelRealm(m, realm)
			if len(members) != 2 || !slices.Contains(members, a.UID) {
				t.Errorf("membership drift %v", members)
			}
			if p.PickExcludingForRealm(map[string]bool{a.UID: true}, m, realm) != nil {
				t.Error("request replayed")
			}
		}()
	}
	wg.Wait()
	if got := p.ActiveStatus(); got != (ActiveAccountStatus{Limit: 2, CN: 2, Global: 2}) {
		t.Fatal(got)
	}
	if raw, _ := json.Marshal(p.ActiveStatus()); string(raw) != `{"limit":2,"cn":2,"global":2}` {
		t.Fatalf("identity exposed: %s", raw)
	}
	for _, a := range accounts {
		bound := slices.Contains(p.AvailableUIDsForRealm("cn"), a.UID)
		if (p.PickByUIDForModel(a.UID, "m") != nil) != bound ||
			(p.WeightedPickAmong([]string{a.UID}, "m") != "") != bound ||
			p.CanDispatch(a, "m") != bound || p.Acquire(a.UID) != bound {
			t.Fatal("member access mismatch", a.UID)
		}
		if bound {
			p.Release(a.UID)
		}
	}
}

func TestActiveAccountPartialNoExpansionOnFailure(t *testing.T) {
	for _, tc := range []struct {
		name   string
		block  func(p *Pool, uid string)
		reason string
	}{
		{"limited", func(p *Pool, uid string) {
			p.CooldownSoftRate(uid, time.Minute, time.Now().Add(3*time.Hour), "429 rate limit")
		}, "cooling"},
		{"model", func(p *Pool, uid string) {
			p.CooldownSoftForModel(uid, time.Minute, time.Now().Add(3*time.Hour), "m", "6004")
		}, "model_cooling"},
		{"revoked", func(p *Pool, uid string) { p.Disable(uid, "401 token revoked") }, "reauth"},
		{"restricted", func(p *Pool, uid string) { p.Disable(uid, "account restricted by upstream (policy restriction)") }, "restricted"},
		{"auth_failure", func(p *Pool, uid string) { p.NoteAuthFailure(uid, "401 auth rejected") }, ""},
		{"breaker", func(p *Pool, uid string) { p.SetBreaker(1, time.Hour, time.Hour); p.NoteError(uid) }, "cooling"},
		{"paused", func(p *Pool, uid string) { p.PauseRefreshRateLimited(uid, time.Hour) }, "paused"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, all := activeFixture(t, "", 1, 2)
			p.SetSoftRateMax(time.Minute)
			a := p.Pick("m")
			if a != all[0] || p.ActiveStatus().CN != 1 {
				t.Fatal("initial pick")
			}
			tc.block(p, a.UID)
			p.Add(&auth.Auth{UID: "standby"})
			p.Add(&auth.Auth{UID: "world", Domain: "www.workbuddy.ai"})
			reason, wait := p.Unavailability("cn", "m")
			if reason != tc.reason {
				t.Fatalf("reason=%q want %q", reason, tc.reason)
			}
			if (tc.name == "model" || tc.name == "limited") && (wait < 2*time.Hour || p.RetryAfter("cn", "m") < 2*time.Hour) {
				t.Fatalf("service hold shortened %v", wait)
			}
			if got := p.Pick("m"); (got != nil && got != a) || (tc.reason != "" && got != nil) {
				t.Fatal("moved or sent while blocked")
			}
			if got := p.Pick("different"); got != nil && got != a {
				t.Fatal("unrelated model expanded roster")
			}
			if p.ActiveStatus().CN != 1 || p.PickByUIDForModel("standby", "m") != nil {
				t.Fatal("failure expanded roster")
			}
		})
	}
}

func TestActiveAccountBusyAndAdministrativeReplacement(t *testing.T) {
	for _, remove := range []bool{false, true} {
		p, accounts := activeFixture(t, "", 5, 2)
		p.SetMaxInFlight(1)
		a := p.Pick("m")
		leaseA := p.Lease(a)
		b := p.Pick("m")
		leaseB := p.Lease(b)
		if leaseA == nil || leaseB == nil || p.Pick("m") != nil || p.ServableNow() {
			t.Fatal("capacity mismatch")
		}
		requireWait(t, p, "m", "busy", time.Time{})
		leaseB()
		if remove {
			keep := slices.DeleteFunc(slices.Clone(accounts), func(other *auth.Auth) bool { return other == a })
			p.SyncToDir(keep)
		} else {
			p.SetManualDisabled(a.UID, true, "maintenance")
			if p.AuthByUID(a.UID) != a || !p.TaskCurrent(a) {
				t.Fatal("manual pause changed task eligibility")
			}
		}
		if p.Pick("m") != nil || p.CanDispatch(a, "m") || p.ActiveStatus().CN != 1 {
			t.Fatal("filled before old lease drained")
		}
		leaseA()
		if p.Pick("m") == nil {
			t.Fatal("no replacement")
		}
		current := p.AvailableUIDs()
		if len(current) != 2 || slices.Contains(current, a.UID) || !slices.Contains(current, b.UID) {
			t.Fatal(current)
		}
		if remove {
			p.Add(a)
		} else {
			p.SetManualDisabled(a.UID, false, "")
		}
		if p.PickByUIDForModel(a.UID, "m") != nil || !slices.Equal(current, p.AvailableUIDs()) {
			t.Fatal("restored member displaced replacement")
		}
	}
}

func TestActiveAccountPolicyHotChangeAndExpiry(t *testing.T) {
	p, a, b, _ := expiryPair(t)
	old := p.Lease(a)
	if old == nil || !p.SetAccountPolicy(false, 2) || p.Pick("m") != nil {
		t.Fatal("mode change did not drain")
	}
	old()
	if p.Pick("m") != b || p.ActiveStatus().CN != 2 {
		t.Fatal("first expiring member not chosen")
	}
	done := p.Lease(a)
	if done == nil || !p.SetAccountPolicy(false, 1) || p.Pick("m") != nil {
		t.Fatal("shrinking admitted new work before drain")
	}
	done()
	if p.Pick("m") != b || p.PickByUIDForModel(a.UID, "m") != nil {
		t.Fatal("shrink did not preserve first choice")
	}
	p.SetAccountPolicy(true, 2)
	if p.Pick("m") != b || p.ActiveStatus() != (ActiveAccountStatus{Limit: 2, CN: 1}) || p.SetAccountPolicy(true, 2) {
		t.Fatal("single precedence")
	}
	p.SetSingleAccount(false)
	if p.Pick("m") == nil || p.ActiveStatus().CN != 2 || p.SingleStatus().Enabled {
		t.Fatal("configured limit not restored")
	}
	p.SetAccountPolicy(false, 0)
	if p.FixedAccountsEnabled() || p.ActiveStatus() != (ActiveAccountStatus{}) || p.PickByUIDForModel(a.UID, "m") != a {
		t.Fatal("default scheduling not restored")
	}
}

func TestActiveAccountRestartAndQuarantine(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state.json")
	p, all := activeFixture(t, state, 4, 2)
	a := p.Pick("m")
	roster := p.AvailableUIDs()
	raw, err := os.ReadFile(state)
	if err != nil || strings.Contains(string(raw), "private-access-") || !strings.Contains(string(raw), "active_by_realm") {
		t.Fatalf("first dispatch not durably recorded, err=%v", err)
	}
	p.syncToDir(all, map[string]bool{authFileID(a.FilePath): true}, nil)
	if len(p.AvailableUIDs()) != 1 || p.ActiveStatus().CN != 2 || p.Pick("m") == nil {
		t.Fatal("broken file changed membership or blocked healthy member")
	}
	p.Close()
	q := New(state)
	defer q.Close()
	q.SetAccountPolicy(false, 2)
	q.syncToDir(all, map[string]bool{authFileID(a.FilePath): true}, nil)
	if len(q.AvailableUIDs()) != 1 || q.ActiveStatus().CN != 2 {
		t.Fatal("lost quarantine")
	}
	q.SyncToDir(all)
	if !slices.Equal(roster, q.AvailableUIDs()) {
		t.Fatal("restart replaced members")
	}
	for _, uid := range roster {
		q.CooldownSoftRate(uid, time.Minute, time.Now().Add(time.Hour), "429 rate limit")
	}
	q.Close()
	r, _ := activeFixture(t, state, 4, 2)
	if r.Pick("m") != nil || r.ActiveStatus().CN != 2 || r.RetryAfter("cn", "m") < 59*time.Minute {
		t.Fatal("restart bypassed held roster")
	}
}

func TestActiveAccountPendingAccessAndLeaseHoldVacancies(t *testing.T) {
	p, accounts := activeFixture(t, "", 1, 2)
	p.SetMaxInFlight(1)
	a := accounts[0]
	a.RefreshToken = "private-refresh"
	a.FilePath = ""
	if p.Pick("m") != a {
		t.Fatal("no first member")
	}
	done := p.Lease(a)
	if done == nil {
		t.Fatal("lease unavailable")
	}
	p.Add(&auth.Auth{UID: "standby"})
	if p.Pick("m") != nil || p.ActiveStatus().CN != 1 {
		t.Fatal("pending request expanded roster")
	}
	done()
	if !p.NoteAccessExpiry(a, func() bool { return true }, 0) {
		t.Fatal("expiry fixture did not register")
	}
	if p.Pick("m") != a || p.ActiveStatus().CN != 1 {
		t.Fatal("pending refresh expanded roster")
	}
}

func TestActiveAccountStoppedPrimaryOnModeChange(t *testing.T) {
	p, _ := activeFixture(t, "", 4, 2)
	p.SetSingleAccount(true)
	a := p.Pick("m")
	done := p.Lease(a)
	if done == nil {
		t.Fatal("lease unavailable")
	}
	p.SetManualDisabled(a.UID, true, "manual stop")
	p.SetSingleAccount(false)
	if p.Pick("m") != nil || p.ActiveStatus().CN != 0 {
		t.Fatal("retired primary admitted work during drain")
	}
	done()
	if p.Pick("m") == nil || p.ActiveStatus().CN != 2 || slices.Contains(p.AvailableUIDs(), a.UID) {
		t.Fatal("retired primary blocked new independent dispatch")
	}
}

func TestActiveAccountInitialBatchEligibility(t *testing.T) {
	p, a := activeFixture(t, "", 6, 6)
	p.SetManualDisabled(a[0].UID, true, "manual stop")
	p.Disable(a[1].UID, "401 token revoked")
	p.PauseRefreshRateLimited(a[2].UID, time.Hour)
	p.CooldownSoftForModel(a[3].UID, time.Hour, time.Now().Add(time.Hour), "m", "6004")
	p.CooldownSoftRate(a[4].UID, time.Hour, time.Now().Add(time.Hour), "429")
	if p.Pick("m") != a[5] || p.ActiveStatus().CN != 1 {
		t.Fatal("first batch included protected accounts")
	}
}

func TestActiveAccountStickyRefillChecksRealmAndExistingGuards(t *testing.T) {
	p, accounts := activeFixture(t, "", 4, 1)
	a := p.Pick("m")
	other := slices.DeleteFunc(slices.Clone(accounts), func(e *auth.Auth) bool { return e == a })
	p.SetCreditFloor(20)
	p.SetCredits(other[0].UID, 5)
	p.CooldownSoftForModel(other[1].UID, time.Hour, time.Now().Add(time.Hour), "m", "6004")
	p.Add(&auth.Auth{UID: "global", Domain: "www.workbuddy.ai"})
	p.SetAccountPolicy(false, 3)
	if p.PickByUIDForModel(a.UID, "m") != a || p.PickStickyForRealm(a.UID, "m", "global") != nil ||
		p.PickStickyForRealm(other[2].UID, "m", "cn") != nil || p.ActiveStatus().CN != 1 {
		t.Fatal("stale session or direct UID changed membership")
	}
	if p.PickStickyForRealm(a.UID, "m", "cn") != a || p.ActiveStatus() != (ActiveAccountStatus{Limit: 3, CN: 2}) ||
		p.PickByUIDForModel(other[2].UID, "m") != other[2] {
		t.Fatal("valid session did not fill eligible seat")
	}
	p.Disable(a.UID, "401 auth rejected")
	p.SetCredits(other[0].UID, 50)
	if p.PickStickyForRealm(other[2].UID, "m", "cn") == nil || p.ActiveStatus().CN != 2 {
		t.Fatal("rejection expanded roster through sticky dispatch")
	}
}

func TestActiveAccountLateMountAndSnapshot(t *testing.T) {
	for _, redis := range []bool{false, true} {
		root := t.TempDir()
		state, dir := filepath.Join(root, "state.json"), filepath.Join(root, "auths")
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		for i := range 4 {
			writeAuthFile(t, dir, fmt.Sprintf("global-%d", i), "fixture")
		}
		store := &memStore{}
		p, stop, err := newWatched(state, dir, store, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		p.SetAccountPolicy(false, 2)
		if a := p.Pick("m"); a == nil || a.NativeRealm() != "global" {
			t.Fatal("expected global member")
		}
		want := p.AvailableUIDsForRealm("global")
		stop()
		p.Close()
		if redis {
			sf := readInitialState(t, state)
			store.loadData, err = json.Marshal(snapshot{stateFile: sf, SavedAt: time.Now().Add(time.Hour)})
			if err != nil {
				t.Fatal(err)
			}
			store.loadOK = true
			if err := os.Remove(state); err != nil {
				t.Fatal(err)
			}
		}
		q := New("")
		q.stateFp = state
		q.SetStore(store)
		q.SetAccountPolicy(false, 2)
		if _, ok := q.restoreAuthDir(dir); !ok || q.ActiveStatus() != (ActiveAccountStatus{Limit: 2, Global: 2}) || !slices.Equal(q.AvailableUIDsForRealm("global"), want) {
			t.Fatalf("lost roster after late mount (redis=%t)", redis)
		}
		q.Close()
	}
}
