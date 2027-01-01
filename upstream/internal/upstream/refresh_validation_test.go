package upstream

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"strings"
	"testing"

	"workbuddy2api/internal/auth"
)

func TestRefreshRejectsUnsafeRotation(t *testing.T) {
	for _, field := range []string{"accessToken", "refreshToken", "domain"} {
		invalid := []any{"new\r\nX-Injected: private-marker", "x\nprivate-marker", "x\x00private-marker"}
		if field != "domain" {
			invalid = append(invalid, "", " ", " \t", "token invalid", nil, true)
		}
		for i, value := range invalid {
			t.Run(fmt.Sprintf("%s-%d", field, i), func(t *testing.T) {
				payload := map[string]any{"accessToken": "new-at", "refreshToken": "new-rt", "expiresIn": 3600, "domain": "new.example"}
				payload[field] = value
				raw, _ := json.Marshal(map[string]any{"code": 0, "data": payload})
				c := testClient(func(*http.Request) (*http.Response, error) { return jsonResp(200, string(raw)), nil })
				a := &auth.Auth{UID: "user", AccessToken: "old-at", RefreshToken: "old-rt", ExpiresAt: 100, Domain: "old.example"}
				err := c.RefreshToken(a)
				if err == nil || strings.Contains(err.Error(), "private-marker") {
					t.Fatal("invalid or unsafe refresh error")
				}
				if a.AccessToken != "old-at" || a.RefreshToken != "old-rt" || a.ExpiresAt != 100 || a.Domain != "old.example" {
					t.Fatal("bad response partially overwrote the old credentials")
				}
			})
		}
	}
	for _, rt := range []string{"", " ", "test\r\ninjected", "test\x00"} {
		c := testClient(func(*http.Request) (*http.Response, error) {
			t.Fatal("sent invalid refresh credential")
			return nil, nil
		})
		if c.RefreshToken(&auth.Auth{UID: "user", AccessToken: "old-at", RefreshToken: rt}) == nil {
			t.Fatal("accepted invalid input credential")
		}
	}
}

func TestRefreshExpiryOverflowLeavesRotatedTokenExpiryUnknown(t *testing.T) {
	for _, expiry := range []int64{math.MaxInt64, 18446744074, 9223372037, 0, -1, 315360000} {
		t.Run(fmt.Sprint(expiry), func(t *testing.T) {
			c := testClient(func(*http.Request) (*http.Response, error) {
				return jsonResp(200, fmt.Sprintf(`{"code":0,"data":{"accessToken":"new-at","expiresIn":%d}}`, expiry)), nil
			})
			a := &auth.Auth{UID: "user", AccessToken: "old-at", RefreshToken: "old-rt", ExpiresAt: 100}
			if err := c.RefreshToken(a); err != nil {
				t.Fatal(err)
			}
			if a.ExpiresAt != 0 || a.AccessToken != "new-at" || a.RefreshToken != "old-rt" {
				t.Fatal("invalid expiry propagated stale lifetime or lost valid rotation")
			}
		})
	}
}
