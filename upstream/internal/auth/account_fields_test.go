package auth

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAccountIdentityFieldsAreUnambiguous(t *testing.T) {
	for _, raw := range []string{
		`{"uid":"u","uid":"other","accessToken":"private"}`,
		`{"uid":"u","UID":"other","accessToken":"private"}`,
		`{"uid":"u","accessToken":"private","accessToken":"private"}`,
		`{"uid":"u","accessToken":"private","access\u0054oken":"other"}`,
		`{"uid":"u","accessToken":"private","acce\u017fsToken":"other"}`,
		`{"uid":"u","accessToken":"private","RefreshToken":"other"}`,
		`{"uid":"u","accessToken":"private","proxy":"a","Proxy":"b"}`,
		`{"uid":"u","accessToken":"private","device_token":"one","device_token":"two"}`,
		`{"uid":"u","accessToken":"private","refresh_succeeded_at":1,"refresh_succeeded_at":2}`,
		`{"account":{"uid":"u","UID":"other"},"auth":{"accessToken":"private"}}`,
		`{"account":{"uid":"u"},"auth":{"accessToken":"private","expiresIn":100,"expiresIn":200}}`,
		`{"account":{"uid":"u"},"auth":{"accessToken":"private"},"auth":{"refreshToken":"other"}}`,
		`{"account":{"uid":"u"},"account":{"enterpriseId":"other"},"auth":{"accessToken":"private"}}`,
		`{"account":{"uid":"u"},"auth":{"accessToken":"private"},"Auth":{"refreshToken":"other"}}`,
		`{"account":{"uid":"u"},"auth":{"accessToken":"private","refreshToken":"rt","REFRESHTOKEN":"other"}}`,
	} {
		a, err := Parse([]byte(raw))
		if a != nil || !errors.Is(err, errAmbiguousAccount) || strings.Contains(err.Error(), "private") {
			t.Fatalf("ambiguous account accepted or echoed: %v", err)
		}
	}
}

func TestAccountAliasConflictsAreRejected(t *testing.T) {
	for _, extra := range []string{
		`"uid":"other"`, `"user_id":"other"`, `"enterprise_id":"team2"`, `"access_token":"other"`,
		`"accessToken":"other"`, `"refresh_token":"other"`, `"refreshToken":"other"`, `"expires_at":"2400000000"`,
		`"expires_in":120,"expiresIn":"121"`, `"refresh_succeeded_at":1700000000,"refreshSucceededAt":"1700000001"`,
	} {
		raw := `{"account":{"uid":"u","enterpriseId":"team"},"auth":{"accessToken":"private","refreshToken":"private-r","expiresAt":1800000000},` + extra + "}"
		if a, err := Parse([]byte(raw)); a != nil || !errors.Is(err, errAccountConflict) || strings.Contains(err.Error(), "private") {
			t.Fatalf("conflicting credentials accepted or echoed: %v", err)
		}
	}
	// The check must not authorize a new input format or combine unrelated fields.
	if a, err := Parse([]byte(`{"uid":"u","access_token":"unsupported"}`)); a != nil || err == nil {
		t.Fatal("unsupported alias became a new credential source")
	}
}

func TestAccountAliasesSurviveRotation(t *testing.T) {
	for _, nested := range []bool{true, false} {
		t.Run(fmt.Sprintf("nested=%v", nested), func(t *testing.T) {
			root := `"access_token":"old-at","refresh_token":"old-rt","expires_at":"1800000000000","expires_in":86400,
				"refresh_succeeded_at":1700000000000,"refreshSucceededAt":"1700000000","user_id":17,"enterprise_id":"19","skip_tasks":true,
				"extension":{"uid":"x","uid":"y","UID":"plugin-value","accessToken":"extension-token"}`
			cred := `"accessToken":"old-at","refreshToken":"old-rt","expiresAt":1800000000,"expiresIn":"86400","realm":"cn"`
			owner := `"uid":"17","enterpriseId":"19","nickname":"fixture"`
			raw := "{" + root + "," + cred + "," + owner + "}"
			if nested {
				raw = "{" + root + `,"auth":{` + cred + `,"access_token":"old-at","refresh_token":"old-rt","expires_at":1800000000000},"account":{` + owner + `,"refreshSucceededAt":1700000000}}`
			}
			dir := t.TempDir()
			path := filepath.Join(dir, "workbuddy-entry.json")
			putReserveFile(t, path, raw)
			a := loadReserveAccount(t, dir)
			if a.UID != "17" || a.RefreshSucceededAt != 1700000000 || a.ExpiresAt != 1800000000 || a.EnterpriseID != "19" || !a.SkipTasks || a.RefreshToken != "old-rt" {
				t.Fatal("legacy fields changed during load")
			}
			end := time.Now().Unix() + 7200
			a.Lock()
			err := a.CommitRefreshLocked("new-at", "new-rt", "", end)
			a.Unlock()
			if err != nil {
				t.Fatal(err)
			}
			after := mustRead(t, path)
			if bytes.Contains(after, []byte("old-")) || !bytes.Contains(after, []byte("extension-token")) {
				t.Fatal("rotation left old credentials or discarded unrelated metadata")
			}
			b, err := Parse(after)
			if err != nil || b.AccessToken != "new-at" || b.RefreshToken != "new-rt" || b.ExpiresAt != end || !b.SkipTasks {
				t.Fatalf("could not reload rotation: %v", err)
			}
			var values map[string]any
			if err = json.Unmarshal(after, &values); err != nil {
				t.Fatal(err)
			}
			if values["expires_in"] != float64(end-b.RefreshSucceededAt) || values["refreshSucceededAt"] != float64(b.RefreshSucceededAt) {
				t.Fatal("stale time aliases")
			}
			if !nested {
				if _, found := values["access_token"]; found {
					t.Fatal("flat migration retained extra access token")
				}
			}
		})
	}
}

func TestAccountOlderLoginMirrorNeedsEvidence(t *testing.T) {
	// Already expired ATs must still load so that the current RT can be renewed.
	for _, tc := range []struct {
		name, extra string
		ok          bool
	}{
		{"olderStamp", `"refreshSucceededAt":1599000000000`, true},
		{"olderExpiry", `"expires_at":"1599000000"`, true},
		{"sameSecond", `"refreshSucceededAt":1600000000999`, false},
		{"noEvidence", `"expires_at":0`, false},
		{"mixed", `"refreshSucceededAt":1599000000,"expires_at":1650000000`, false},
		{"newer", `"refreshSucceededAt":1610000000,"expires_at":1599000000`, false},
		{"differentUID", `"refreshSucceededAt":1599000000,"uid":"different"`, false},
		{"differentTeam", `"expires_at":1599000000,"enterprise_id":"different"`, false},
		{"otherRealm", `"expires_at":1599000000,"realm":"global"`, false},
		{"repeat", `"expires_at":1599000000,"access_token":"third"`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := `{"account":{"uid":"u","enterpriseId":"team"},"auth":{"accessToken":"current-at","refreshToken":"current-rt","realm":"cn","expiresAt":1600003600000},"access_token":"old-at","refresh_token":"old-rt","refresh_succeeded_at":1600000000,` + tc.extra + "}"
			a, err := Parse([]byte(raw))
			if !tc.ok {
				if err == nil || a != nil {
					t.Fatal("ambiguous aliases admitted")
				}
				return
			}
			if err != nil || a.AccessToken != "current-at" || a.RefreshToken != "current-rt" || a.ExpiresAt != 1600003600 {
				t.Fatalf("lost older rotation: %v", err)
			}
		})
	}
}

func TestFlatLegacyLoginOnlyAcceptsEarlierRefreshStamp(t *testing.T) {
	raw := `{"uid":"fixture-identity","enterpriseId":"org","realm":"cn","accessToken":"current-at","refreshToken":"current-rt","expiresAt":1600003600,"refresh_succeeded_at":1600000000,"refreshSucceededAt":"1599999700000"}`
	for _, other := range []string{
		`"access_token":"different"`, `"refresh_token":"different"`, `"user_id":"other"`,
		`"enterprise_id":"other"`, `"expires_at":1599000000`, `"expiresIn":50,"expires_in":60`,
		`"account":{}`, `"auth":null`,
	} {
		if _, err := Parse([]byte(raw[:len(raw)-1] + "," + other + "}")); !errors.Is(err, errAccountConflict) {
			t.Fatalf("accepted a separate conflict or nested file: %v", err)
		}
	}
	for _, altered := range []string{
		strings.Replace(raw, "1599999700000", "1600000100000", 1),
		strings.Replace(raw, "1600003600", "1600000000", 1),
		strings.Replace(raw, "current-rt", "", 1),
		strings.Replace(raw, "fixture-identity", " ", 1),
	} {
		if _, err := Parse([]byte(altered)); !errors.Is(err, errAccountConflict) {
			t.Fatalf("accepted ambiguous login time or incomplete credentials: %v", err)
		}
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "workbuddy-entry.json")
	putReserveFile(t, path, raw)
	a := loadReserveAccount(t, dir)
	if a.RefreshSucceededAt != 1600000000 || a.AccessToken != "current-at" || a.RefreshToken != "current-rt" {
		t.Fatal("newest login did not survive loading")
	}
	a.Lock()
	err := a.CommitRefreshLocked("new-at", "", "", time.Now().Unix()+7200)
	a.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	data := mustRead(t, path)
	b, err := Parse(data)
	if err != nil || b.RefreshToken != "current-rt" || b.AccessToken != "new-at" ||
		bytes.Contains(data, []byte("1599999700")) || b.RefreshSucceededAt <= 1600000000 {
		t.Fatalf("old timestamp remained after renewal: %v", err)
	}
}

func TestOlderLoginMirrorRepairedWhenRefreshTokenUnchanged(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "workbuddy-entry.json")
	putReserveFile(t, path, `{
		"account":{"uid":"u","enterpriseId":"team","refresh_token":"old-rt","domain":"old.invalid"},
		"auth":{"accessToken":"current-at","refreshToken":"current-rt","realm":"cn","expiresAt":1600003600000,
		        "refresh_token":"old-rt","domain":"old.invalid"},
		"access_token":"old-at","refresh_token":"old-rt","domain":"old.invalid","expires_at":1599000000,
		"refresh_succeeded_at":"1600000000000","refreshSucceededAt":1598000000,"expiresIn":6300
	}`)
	a := loadReserveAccount(t, dir)
	if a.AccessToken != "current-at" || a.RefreshToken != "current-rt" || a.RefreshSucceededAt != 1600000000 {
		t.Fatal("legacy mirror took precedence over the latest login")
	}
	end := time.Now().Unix() + 7200
	a.Lock()
	err := a.CommitRefreshLocked("new-at", "", "new.invalid", end)
	a.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	raw := mustRead(t, path)
	b, err := Parse(raw)
	if err != nil || b.AccessToken != "new-at" || b.RefreshToken != "current-rt" ||
		b.Domain != "new.invalid" || b.ExpiresAt != end || bytes.Contains(raw, []byte("old")) ||
		bytes.Count(raw, []byte("current-rt")) != 4 || bytes.Count(raw, []byte("new.invalid")) != 3 {
		t.Fatalf("stale mirrors survived renewal or existing RT was lost: %v", err)
	}
}

func TestAccountConflictIsolatedOnLoad(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "workbuddy-bad.json")
	raw := `{"account":{"uid":"bad"},"auth":{"accessToken":"private"},"auth":{"refreshToken":"unrelated"}}`
	putReserveFile(t, bad, raw)
	putReserveFile(t, filepath.Join(dir, "workbuddy-ok.json"), `{"uid":"good","accessToken":"good-at","foo":{"auth":1,"auth":2}}`)
	buffer := new(bytes.Buffer)
	old := log.Writer()
	log.SetOutput(buffer)
	defer log.SetOutput(old)
	got, err := LoadDir(dir)
	if err != nil || len(got) != 1 || got[0].UID != "good" {
		t.Fatalf("conflict affected other accounts: %v", err)
	}
	if data, err := os.ReadFile(bad); err != nil || string(data) != raw {
		t.Fatal("failed load changed the original")
	}
	if !strings.Contains(buffer.String(), "字段重复") || strings.Contains(buffer.String(), "private") || strings.Contains(buffer.String(), "unrelated") {
		t.Fatal("missing diagnostic or exposed credential")
	}
}
