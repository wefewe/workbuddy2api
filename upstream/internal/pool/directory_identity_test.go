package pool

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
)

func putDirectoryFixture(t *testing.T, path, uid, enterprise, realm, access string, expires int64) {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"account": map[string]string{"uid": uid, "enterpriseId": enterprise},
		"auth":    map[string]any{"accessToken": access, "realm": realm, "expiresAt": expires},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, body, 0600); err != nil {
		t.Fatal(err)
	}
}

func startDirectoryFixture(t *testing.T, dir string) *Pool {
	t.Helper()
	p, stop, err := NewWatched(filepath.Join(dir, "state.json"), dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	stop()
	t.Cleanup(p.Close)
	p.SetSingleAccount(true)
	return p
}

func readDirectoryFixture(t *testing.T, p *Pool, dir string) {
	t.Helper()
	if _, ok := p.reloadAuthDir(dir); !ok {
		t.Fatal("directory read failed")
	}
}

func TestSingleAccountDirectoryIgnoresLateCopy(t *testing.T) {
	dir := t.TempDir()
	main := filepath.Join(dir, "workbuddy-main.json")
	copyPath := filepath.Join(dir, "workbuddy-z.json")
	now := time.Now().Unix()
	putDirectoryFixture(t, main, "u1", "org", "cn", "current", now+3600)
	p := startDirectoryFixture(t, dir)
	first := p.Pick("m")
	if first == nil || first.FilePath != main {
		t.Fatal("fixture not bound")
	}
	done := p.Lease(first)
	if done == nil {
		t.Fatal("fixture not leased")
	}
	defer done()
	putDirectoryFixture(t, copyPath, "u1", "org", "cn", "old", now-500)
	readDirectoryFixture(t, p, dir)
	if p.AuthByUID("u1") != first || !p.CanDispatch(first, "m") || p.SingleStatus().CN.State != "ready" {
		t.Fatal("new stale copy displaced the leased owner")
	}
	done()
	p.Flush()
	p.Close()
	p = startDirectoryFixture(t, dir)
	current := p.Pick("new-model")
	if current == nil || current.FilePath != main || current.ExpiresAtValue() <= now {
		t.Fatal("restart selected stale copy")
	}
	putDirectoryFixture(t, copyPath, "u1", "org", "cn", "different", now+7200)
	putDirectoryFixture(t, main, "u1", "org", "cn", "relogin", now+5400)
	readDirectoryFixture(t, p, dir)
	next := p.Pick("m")
	if next == nil || next.FilePath != main || next.AccessTokenValue() != "relogin" || p.CanDispatch(current, "m") {
		t.Fatal("actual replacement at original path was ignored")
	}
	p.DisableFor(next, "401 token revoked")
	putDirectoryFixture(t, main, "u1", "org", "cn", "newer", now+9000)
	readDirectoryFixture(t, p, dir)
	if p.Pick("m") != nil || p.SingleStatus().CN.State != "reauth" {
		t.Fatal("file changes erased revocation")
	}
	p.Flush()
	p.Close()
	p = startDirectoryFixture(t, dir)
	if p.Pick("m") != nil || p.SingleStatus().CN.State != "reauth" {
		t.Fatal("restart erased revocation")
	}
	if changed, ok := p.ReviveSession("u1"); !changed || !ok {
		t.Fatal("confirmed login was not applied")
	}
	if a := p.Pick("m"); a == nil || a.FilePath != main || a.AccessTokenValue() != "newer" {
		t.Fatal("login chose a different file")
	}
}

func TestSingleAccountColdDuplicateIsUnambiguous(t *testing.T) {
	now := time.Now().Unix()
	for _, c := range []struct {
		name, realm, org string
		otherExpiry      int64
		want             bool
	}{
		{"expired", "cn", "org", now - 300, true},
		{"two-live", "cn", "org", now + 7200, false},
		{"unknown", "cn", "org", 0, false},
		{"other-realm", "global", "org", now - 300, false},
		{"other-enterprise", "cn", "different", now - 300, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			main := filepath.Join(dir, "workbuddy-main.json")
			copyPath := filepath.Join(dir, "workbuddy-z.json")
			putDirectoryFixture(t, main, "u1", "org", "cn", "current", now+3600)
			putDirectoryFixture(t, copyPath, "u1", c.org, c.realm, "unknown", c.otherExpiry)
			p := startDirectoryFixture(t, dir)
			if c.want {
				if a := p.Pick("m"); a == nil || a.FilePath != main {
					t.Fatal("did not retain the only live credential")
				}
				return
			}
			if p.AuthByUID("u1") != nil || p.Pick("m") != nil {
				t.Fatal("picked based on filename order alone")
			}
			if err := os.Remove(copyPath); err != nil {
				t.Fatal(err)
			}
			readDirectoryFixture(t, p, dir)
			if a := p.Pick("m"); a == nil || a.FilePath != main {
				t.Fatal("failed to recover after conflict removed")
			}
		})
	}
}

func TestSingleAccountDuplicatePreservesDamagedPin(t *testing.T) {
	now := time.Now().Unix()
	for _, mode := range []string{"broken", "different-uid", "different-org", "different-realm", "ambiguous-rename"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			main := filepath.Join(dir, "workbuddy-main.json")
			alias := filepath.Join(dir, "workbuddy-z.json")
			putDirectoryFixture(t, main, "u1", "org", "cn", "original", now+3600)
			p := startDirectoryFixture(t, dir)
			if p.Pick("m") == nil {
				t.Fatal("fixture not bound")
			}
			putDirectoryFixture(t, alias, "u1", "org", "cn", "copy", now+7200)
			putDirectoryFixture(t, filepath.Join(dir, "workbuddy-other.json"), "u2", "org", "cn", "second", now+2000)
			switch mode {
			case "broken":
				if err := os.WriteFile(main, []byte("{"), 0600); err != nil {
					t.Fatal(err)
				}
			case "different-uid":
				putDirectoryFixture(t, main, "u3", "org", "cn", "changed", now+7200)
			case "different-org":
				putDirectoryFixture(t, main, "u1", "new-org", "cn", "changed", now+7200)
			case "different-realm":
				putDirectoryFixture(t, main, "u1", "org", "global", "changed", now+7200)
			case "ambiguous-rename":
				if err := os.Rename(main, filepath.Join(dir, "workbuddy-copy.json")); err != nil {
					t.Fatal(err)
				}
			}
			readDirectoryFixture(t, p, dir)
			if p.AuthByUID("u1") != nil || p.Pick("m") != nil || p.SingleStatus().CN.State != "unavailable" {
				t.Fatal("ambiguous original silently handed off")
			}
			if p.AuthByUID("u2") == nil {
				t.Fatal("unrelated account dropped")
			}
			p.Flush()
			p.Close()
			p = startDirectoryFixture(t, dir)
			if p.AuthByUID("u1") != nil || p.Pick("m") != nil {
				t.Fatal("restart lost original file identity")
			}
			putDirectoryFixture(t, main, "u1", "org", "cn", "repaired", now+3700)
			readDirectoryFixture(t, p, dir)
			if a := p.Pick("m"); a == nil || a.FilePath != main || a.AccessTokenValue() != "repaired" {
				t.Fatal("repair did not restore original")
			}
		})
	}
}

func TestSingleAccountDirectoryRenameKeepsWaitAndReserve(t *testing.T) {
	dir := t.TempDir()
	main := filepath.Join(dir, "workbuddy-main.json")
	moved := filepath.Join(dir, "workbuddy-moved.json")
	now := time.Now()
	putDirectoryFixture(t, main, "u1", "org", "cn", "original", now.Unix()+3600)
	p := startDirectoryFixture(t, dir)
	if p.Pick("m") == nil {
		t.Fatal("missing original")
	}
	p.CooldownSoftRate("u1", time.Minute, now.Add(10*time.Minute), "429 rate limit")
	if err := os.Rename(main, moved); err != nil {
		t.Fatal(err)
	}
	readDirectoryFixture(t, p, dir)
	current := p.AuthByUID("u1")
	if current == nil || current.FilePath != moved || p.Pick("m") != nil || p.RetryAfter("cn", "m") < 9*time.Minute {
		t.Fatal("renaming the sole file did not preserve the actual wait")
	}
	protected := &auth.Auth{
		UID: "u1", EnterpriseID: "org", FilePath: main, AccessToken: "duplicate",
		ExpiresAt: now.Unix() + 7200, CreditReserve: 25,
	}
	p.SyncToDir([]*auth.Auth{protected, current})
	if p.AuthByUID("u1") != nil || p.SingleStatus().CN.State != "unavailable" {
		t.Fatal("active duplicate negated a credit reserve")
	}
	readDirectoryFixture(t, p, dir)
	if p.RetryAfter("cn", "m") < 9*time.Minute || p.Pick("m") != nil {
		t.Fatal("temporary file conflict discarded the server wait")
	}
}

func TestSingleAccountDuplicateNeverResumesPausedFile(t *testing.T) {
	dir := t.TempDir()
	main := filepath.Join(dir, "workbuddy-main.json")
	now := time.Now().Unix()
	putDirectoryFixture(t, main, "u1", "org", "cn", "original", now+3600)
	p := startDirectoryFixture(t, dir)
	if p.Pick("m") == nil {
		t.Fatal("missing original")
	}
	if err := os.Rename(main, main+".disabled"); err != nil {
		t.Fatal(err)
	}
	putDirectoryFixture(t, filepath.Join(dir, "workbuddy-z.json"), "u1", "org", "cn", "spare", now+4000)
	readDirectoryFixture(t, p, dir)
	if p.AuthByUID("u1") != nil || p.Pick("m") != nil {
		t.Fatal("secondary file displaced an explicit pause")
	}
	p.Close()
	p = startDirectoryFixture(t, dir)
	if p.AuthByUID("u1") != nil || p.Pick("m") != nil {
		t.Fatal("restart forgot the pause")
	}
}
