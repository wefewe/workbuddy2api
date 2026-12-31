package upstream

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"workbuddy2api/internal/auth"
)

func testTravel(c *Client) *TravelSession {
	return c.NewTravelSession(&auth.Auth{AccessToken: "at", UID: "u1"}, nil)
}

// 旅行只走国内活动域，不回退到对话域。
func travelPath(r *http.Request, want string) error {
	if r.URL.Host != "billing.example" {
		return errors.New("wrong activity host")
	}
	if r.URL.Path != want {
		return errors.New("wrong path: " + r.URL.Path)
	}
	if r.Header.Get("Authorization") != "Bearer at" {
		return errors.New("missing Authorization")
	}
	if r.Header.Get("X-User-Id") != "u1" {
		return errors.New("missing X-User-Id")
	}
	return nil
}

func TestTravelStatusParsesFields(t *testing.T) {
	c := testClient(func(r *http.Request) (*http.Response, error) {
		if r.Method != http.MethodGet {
			return nil, errors.New("want GET")
		}
		if err := travelPath(r, "/activity/growth/buddy/travel/status"); err != nil {
			return nil, err
		}
		return jsonResp(200, `{"code":0,"msg":"ok","data":{"state":"arrived","daily_limit_reached":true,"record_id":42,"reward_credit":7}}`), nil
	})
	st, err := testTravel(c).Status(context.Background())
	if err != nil {
		t.Fatalf("travel status: %v", err)
	}
	if st.State != "arrived" || st.DailyLimitReached == nil || !*st.DailyLimitReached || st.RecordID != 42 || st.RewardCredit != 7 {
		t.Errorf("state=%+v", st)
	}
}

// TestTravelStatusBusinessError 上游 400 且 body 仍是 {code,msg,data} 信封时，
// 应归一为 *Error（带 HTTP 状态码），不暴露响应正文。
func TestTravelStatusBusinessError(t *testing.T) {
	c := testClient(func(r *http.Request) (*http.Response, error) {
		return jsonResp(400, `{"code":400,"msg":"no active buddy","data":null}`), nil
	})
	_, err := testTravel(c).Status(context.Background())
	var ue *Error
	if !errors.As(err, &ue) {
		t.Fatalf("want *Error, got %T %v", err, err)
	}
	if ue.Status != 400 || ue.Kind != ErrClient {
		t.Errorf("status=%d kind=%v", ue.Status, ue.Kind)
	}
}

func TestTravelDepartSendsLocationID(t *testing.T) {
	var got []byte
	c := testClient(func(r *http.Request) (*http.Response, error) {
		if r.Method != http.MethodPost {
			return nil, errors.New("want POST")
		}
		if err := travelPath(r, "/activity/growth/buddy/travel/depart"); err != nil {
			return nil, err
		}
		got, _ = io.ReadAll(r.Body)
		return jsonResp(200, `{"code":0,"msg":"ok","data":{}}`), nil
	})
	if err := testTravel(c).Depart(context.Background(), 4); err != nil {
		t.Fatalf("depart: %v", err)
	}
	var body map[string]any
	if err := json.Unmarshal(got, &body); err != nil {
		t.Fatalf("depart body: %v (%s)", err, got)
	}
	if n, _ := body["location_id"].(float64); int(n) != 4 {
		t.Errorf("location_id=%v want 4 (body=%s)", body["location_id"], got)
	}
}

func TestTravelClaimReturnsReward(t *testing.T) {
	var got []byte
	c := testClient(func(r *http.Request) (*http.Response, error) {
		if r.Method != http.MethodPost {
			return nil, errors.New("want POST")
		}
		if err := travelPath(r, "/activity/growth/buddy/travel/claim"); err != nil {
			return nil, err
		}
		got, _ = io.ReadAll(r.Body)
		return jsonResp(200, `{"code":0,"msg":"ok","data":{"reward_credit":9}}`), nil
	})
	reward, err := testTravel(c).Claim(context.Background(), 42)
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	if reward != 9 {
		t.Errorf("reward=%d want 9", reward)
	}
	if !bytes.Contains(got, []byte(`"record_id":42`)) {
		t.Errorf("claim body missing record_id: %s", got)
	}
}

// TestBuddyInfoNullMeansNoBuddy data.buddy 为 null → 返回 nil 表示无猫。
func TestBuddyInfoNullMeansNoBuddy(t *testing.T) {
	c := testClient(func(r *http.Request) (*http.Response, error) {
		if r.Method != http.MethodGet {
			return nil, errors.New("want GET")
		}
		if err := travelPath(r, "/activity/growth/buddy/info"); err != nil {
			return nil, err
		}
		return jsonResp(200, `{"code":0,"msg":"ok","data":{"buddy":null}}`), nil
	})
	b, err := testTravel(c).BuddyInfo(context.Background())
	if err != nil {
		t.Fatalf("buddy info: %v", err)
	}
	if b != nil {
		t.Errorf("buddy=%+v want nil (无猫)", b)
	}
}

func TestBuddyInfoPresent(t *testing.T) {
	c := testClient(func(r *http.Request) (*http.Response, error) {
		return jsonResp(200, `{"code":0,"data":{"buddy":{"id":7,"name":"档案喵 R"}}}`), nil
	})
	b, err := testTravel(c).BuddyInfo(context.Background())
	if err != nil || b == nil {
		t.Fatalf("buddy=%+v err=%v", b, err)
	}
	if b.Name != "档案喵 R" || b.ID != 7 {
		t.Errorf("buddy=%+v", b)
	}
}

func TestTravelStatusChecksServerState(t *testing.T) {
	for _, tc := range []struct {
		data string
		want string
	}{
		{`{"state":" Arrived ","record_id":5,"arrive_at":1788964568000,"server_now":1788964568}`, "arrived"},
		{`{"state":"TRAVELING","arrive_at":1788964568,"server_now":1788964569000}`, "traveling"},
		{`{"state":"idle","daily_limit_reached":false}`, "idle"},
		{`{"state":"arrived","record_id":5,"arrive_at":1788964568000,"server_now":1788964567}`, ""},
		{`{"state":"arrived","record_id":5,"arrive_at":1788964568999,"server_now":1788964568001}`, ""},
		{`{"state":"idle","daily_limit_reached":true,"daily_limit_reached":false}`, ""},
		{`{"state":"idle","dailyLimitReached":true,"daily_limit_reached":false}`, ""},
		{`{"state":"idle","buddy_id":0,"daily_limit_reached":false}`, ""},
		{`{"state":"arrived","record_id":-5}`, ""},
		{`{"state":"unknown-private-fixture"}`, ""},
		{`{"state":"idle","daily_limit_reached":null}`, ""},
		{`{"state":"idle","daily_limit_reached":"false"}`, ""},
		{`{"state":"idle"}`, ""},
		{`{}`, ""},
		{`null`, ""},
	} {
		c := testClient(func(r *http.Request) (*http.Response, error) {
			return jsonResp(200, `{"code":"200","data":`+tc.data+`}`), nil
		})
		status, err := testTravel(c).Status(context.Background())
		if tc.want == "" {
			if err == nil || strings.Contains(err.Error(), "private-fixture") {
				t.Errorf("invalid status %s: %v", tc.data, err)
			}
		} else if err != nil || status.State != tc.want {
			t.Errorf("data=%s got %v, %v", tc.data, status, err)
		} else if tc.want != "idle" && status.ArriveAt != 1788964568000 {
			t.Errorf("arrived_at=%d", status.ArriveAt)
		}
	}
}

func TestTravelBuddySetupAndInvalidReplies(t *testing.T) {
	for _, body := range []string{
		`{"code":0,"data":null}`,
		`{"code":0,"data":{}}`,
		`{"code":0,"data":{"buddy":{}}}`,
		`{"code":0,"data":{"buddy":{"id":-1}}}`,
		`{"code":0,"data":{"buddy":{"id":1,"agreed":false}}}`,
		`{"code":0,"data":{"buddy":{"id":1},"agreed":false}}`,
		`{"code":0,"data":{"buddy":{"id":1},"active":false}}`,
		`{"data":{"buddy":{"id":1}}}`,
		`{"code":0,"success":false,"data":{"buddy":{"id":1}}}`,
		`{"code":401,"message":"private-fixture"}`,
		`{"code":401,"code":0,"data":{"buddy":{"id":1}}}`,
		`{"code":0,"agreed":false,"data":{"buddy":{"id":1}}}`,
		`<html>private-fixture</html>`,
		`{"code":0,"data":{"buddy":{"id":1}}}` + strings.Repeat(" ", 1<<20),
	} {
		c := testClient(func(r *http.Request) (*http.Response, error) {
			return jsonResp(200, body), nil
		})
		if b, err := testTravel(c).BuddyInfo(context.Background()); b != nil || err == nil || strings.Contains(err.Error(), "private-fixture") {
			t.Errorf("invalid buddy reply returned %v, %v", b, err)
		}
	}
}

func TestTravelNoRedirectNoRetry(t *testing.T) {
	for _, status := range []int{302, 307, 401, 403, 404, 405, 429, 500} {
		calls := 0
		c := testClient(func(r *http.Request) (*http.Response, error) {
			calls++
			resp := jsonResp(status, `{"code":0,"msg":"private-fixture","data":{"buddy":{"id":1}}}`)
			resp.Header = http.Header{"Location": []string{"https://other.invalid/leak"}}
			return resp, nil
		})
		_, err := testTravel(c).BuddyInfo(context.Background())
		if calls != 1 || err == nil || strings.Contains(err.Error(), "private-fixture") {
			t.Errorf("HTTP=%d calls=%d err=%v", status, calls, err)
		}
	}
}

func TestTravelRejectsInvalidTargetsLocally(t *testing.T) {
	c := testClient(func(r *http.Request) (*http.Response, error) { t.Fatal("unexpected request"); return nil, nil })
	if _, err := testTravel(c).Claim(context.Background(), -4); err == nil {
		t.Fatal("negative record")
	}
	if err := testTravel(c).Depart(context.Background(), 0); err == nil {
		t.Fatal("empty target")
	}
	for _, a := range []*auth.Auth{nil, {UID: "u", AccessToken: "at", Domain: "www.workbuddy.ai"}, {UID: "u", AccessToken: "at", EnterpriseID: "e"}, {UID: "u", AccessToken: "at", SkipTasks: true}, {UID: "u"}} {
		if _, err := c.NewTravelSession(a, nil).BuddyInfo(context.Background()); err == nil {
			t.Fatal("invalid account accepted")
		}
	}
}

// TestTravel401ClassifiedSessionDead 401 交由调用方跳过本轮（巡检不强刷 token）。
func TestTravel401ClassifiedSessionDead(t *testing.T) {
	c := testClient(func(r *http.Request) (*http.Response, error) {
		return jsonResp(401, `{"code":12153,"msg":"Offline user session not found"}`), nil
	})
	_, err := testTravel(c).Status(context.Background())
	var ue *Error
	if !errors.As(err, &ue) || ue.Kind != ErrSessionDead {
		t.Fatalf("err=%v want ErrSessionDead", err)
	}
}
