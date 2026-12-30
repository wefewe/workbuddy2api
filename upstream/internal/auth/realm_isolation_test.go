package auth

import "testing"

func TestRoutingRejectsInvalidAccountRegion(t *testing.T) {
	for _, raw := range []string{
		`{"accessToken":"fixture","realm":"other"}`,
		`{"realm":"other","auth":{"accessToken":"fixture"}}`,
		`{"domain":"www.workbuddy.ai","auth":{"domain":"workbuddy.cn","accessToken":"fixture"}}`,
		`{"domain":"workbuddy.cn","auth":{"domain":"workbuddy.ai","accessToken":"fixture"}}`,
	} {
		if a, err := Parse([]byte(raw)); err == nil && a.RealmAllowed() {
			t.Error("ambiguous region was routable")
		}
	}
	for _, domain := range []string{"https://test.invalid", "workbuddy.ai/path", "workbuddy.ai:1234"} {
		if (&Auth{Domain: domain}).RealmAllowed() {
			t.Error("account domain cannot supply a request address")
		}
	}
}
