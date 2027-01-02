package auth

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestParsePriorityNestedFlatAndDefault(t *testing.T) {
	nested := []byte(`{"auth":{"accessToken":"at","refreshToken":"rt","expiresAt":1,"domain":"d","realm":"cn"},"account":{"uid":"u1"},"priority":-20}`)
	a, err := Parse(nested)
	if err != nil || a.Priority != -20 || a.PickPriority() != -20 {
		t.Fatalf("nested priority: %+v err=%v", a, err)
	}
	flat := []byte(`{"accessToken":"at","expiresAt":1,"uid":"u2","priority":10}`)
	b, err := Parse(flat)
	if err != nil || b.Priority != 10 {
		t.Fatalf("flat priority: %+v err=%v", b, err)
	}
	none := []byte(`{"accessToken":"at","expiresAt":1,"uid":"u3"}`)
	c, err := Parse(none)
	if err != nil || c.Priority != 0 || c.PickPriority() != 0 {
		t.Fatalf("default priority: %+v err=%v", c, err)
	}
}

func TestPriorityInvalidFallsBackToZeroAndClamps(t *testing.T) {
	bad := []byte(`{"accessToken":"at","expiresAt":1,"uid":"u","priority":"oops"}`)
	a, err := Parse(bad)
	if err != nil || a.Priority != 0 {
		t.Fatalf("invalid priority should default 0: %+v err=%v", a, err)
	}
	for _, tc := range []struct {
		raw  string
		want int
	}{
		{`{"accessToken":"at","expiresAt":1,"uid":"u","priority":" 10 "}`, 10},
		{`{"accessToken":"at","expiresAt":1,"uid":"u","priority":"-20"}`, -20},
	} {
		got, parseErr := Parse([]byte(tc.raw))
		if parseErr != nil || got.Priority != tc.want {
			t.Fatalf("numeric string priority=%d err=%v want %d", got.Priority, parseErr, tc.want)
		}
	}
	if (&Auth{Priority: 9999}).PickPriority() != MaxPriority ||
		(&Auth{Priority: -9999}).PickPriority() != MinPriority {
		t.Fatal("PickPriority must clamp")
	}
}

func TestSaveAtomicPreservesPriorityAndWeight(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "workbuddy-u1.json")
	raw := `{"accessToken":"old","expiresAt":1,"uid":"u1","weight":4,"priority":-30}`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := Parse(mustRead(t, path))
	if err != nil {
		t.Fatal(err)
	}
	a.FilePath = path
	a.AccessToken = "new"
	if err := a.SaveAtomic(); err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(mustRead(t, path), &doc); err != nil {
		t.Fatal(err)
	}
	if got, ok := doc["weight"].(float64); !ok || got != 4 {
		t.Fatalf("weight lost: %v", doc["weight"])
	}
	if got, ok := doc["priority"].(float64); !ok || got != -30 {
		t.Fatalf("priority lost: %v", doc["priority"])
	}
}

func TestSaveAtomicOmitsDefaultPriority(t *testing.T) {
	path := filepath.Join(t.TempDir(), "workbuddy-u2.json")
	if err := os.WriteFile(path, []byte(`{"accessToken":"old","expiresAt":1,"uid":"u2"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := Parse(mustRead(t, path))
	if err != nil {
		t.Fatal(err)
	}
	a.FilePath = path
	if err := a.SaveAtomic(); err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(mustRead(t, path), &doc); err != nil {
		t.Fatal(err)
	}
	if _, ok := doc["priority"]; ok {
		t.Fatalf("default priority should not be written: %v", doc["priority"])
	}
}
