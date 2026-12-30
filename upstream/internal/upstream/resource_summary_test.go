package upstream

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
)

const (
	fixturePaid = "TCACA_code_038_OhvqZtiPKr"
	fixtureFree = "TCACA_code_007_nzdH5h4Nl0"
)

func TestResourceEnterpriseUsage(t *testing.T) {
	for _, tc := range []struct {
		domain, host string
	}{
		{"www.codebuddy.cn", "domestic.invalid"},
		{"www.workbuddy.ai", "international.invalid"},
	} {
		a := &auth.Auth{UID: "owner", Domain: tc.domain, AccessToken: "fixture", EnterpriseID: "team"}
		calls := 0
		c := testClient(func(r *http.Request) (*http.Response, error) {
			calls++
			body, _ := io.ReadAll(r.Body)
			if r.Method != "POST" || r.URL.Host != tc.host || r.URL.Path != "/v2/billing/meter/get-enterprise-user-usage" ||
				string(body) != "{}" || r.Header.Get("X-User-Id") != "owner" ||
				r.Header.Get("X-Enterprise-Id") != "team" || r.Header.Get("X-Tenant-Id") != "team" {
				t.Fatalf("unexpected enterprise request %v %v %s", r.Method, r.URL, body)
			}
			if calls == 1 {
				return jsonResp(200, `{"code":0,"data":{"limitNum":"300.9","credit":"50.6","userId":"owner","enterpriseId":"team"}}`), nil
			}
			return jsonResp(200, fmt.Sprintf(`{"code":0,"data":{"data":{"limit_num":300,"used_num":50,"cycleResetTime":%d}}}`, time.Now().Add(time.Minute).UnixMilli())), nil
		})
		c.BillingBaseCN = "https://domestic.invalid"
		c.BillingBaseGlobal = "https://international.invalid"
		c.GlobalEnabled = true
		remain, used, size, packs, err := c.ResourceSummary(a)
		if err != nil || remain != 250 || used != 50 || size != 300 || packs != 0 || calls != 1 {
			t.Fatalf("enterprise summary got %d/%d/%d packs=%d calls=%d err=%v", remain, used, size, packs, calls, err)
		}
		remain, buckets, err := c.UserResourceDetailed(a, time.Hour)
		if err != nil || remain != 250 || buckets.Expiring != 250 || buckets.Stable != 0 || calls != 2 {
			t.Fatalf("enterprise buckets got %d %+v calls=%d err=%v", remain, buckets, calls, err)
		}
	}
}

func TestResourceEnterpriseInvalidUnlimitedAndExhausted(t *testing.T) {
	for _, tc := range []struct {
		bill string
		want error
	}{
		{`{"limitNum":-1,"credit":0}`, ErrUnlimitedEnterprise},
		{`{"limitNum":45,"credit":54}`, nil},
		{`{"limitNum":-2,"credit":0}`, errResourceUnknown},
		{`{"limitNum":-1}`, errResourceUnknown},
		{`{"limitNum":200}`, errResourceUnknown},
		{`{"credit":0}`, errResourceUnknown},
		{`{"limitNum":200,"credit":false}`, errResourceUnknown},
		{`{"limitNum":200,"credit":"NaN"}`, errResourceUnknown},
		{`{"limitNum":200,"credit":-10}`, errResourceUnknown},
		{`{"limitNum":200,"credit":50,"userId":"other"}`, errResourceUnknown},
		{`{"limitNum":200,"credit":50,"tenantId":"other"}`, errResourceUnknown},
		{`{"limitNum":200,"credit":50,"used_num":25}`, errResourceUnknown},
		{`{"limitNum":200,"credit":0,"Accounts":[]}`, errResourceUnknown},
		{`{"Packages":[]}`, errResourceUnknown},
	} {
		calls := 0
		c := testClient(func(r *http.Request) (*http.Response, error) {
			calls++
			if r.URL.Path != reserveEnterprisePath {
				t.Fatalf("unexpected requery %s", r.URL.Path)
			}
			return jsonResp(200, `{"code":0,"data":`+tc.bill+`}`), nil
		})
		remain, err := c.UserResource(&auth.Auth{UID: "owner", AccessToken: "fixture", EnterpriseID: "team"})
		if !errors.Is(err, tc.want) || remain != 0 || calls != 1 {
			t.Fatalf("bill=%s remain=%d err=%v expected=%v calls=%d", tc.bill, remain, err, tc.want, calls)
		}
	}
}

func TestResourceGlobalDisabledNoBillingRequest(t *testing.T) {
	for _, enterprise := range []string{"", "team"} {
		c := testClient(func(r *http.Request) (*http.Response, error) {
			t.Fatalf("disabled international billing must never send a request: %s", r.URL)
			return nil, nil
		})
		c.GlobalEnabled = false
		_, err := c.UserResource(&auth.Auth{UID: "owner", AccessToken: "fixture", EnterpriseID: enterprise, Domain: "www.workbuddy.ai"})
		var ue *Error
		if !errors.As(err, &ue) || ue.Kind != ErrAuthRealm {
			t.Fatalf("unexpected error %v", err)
		}
	}
}

func TestSummaryExactBeforeAggregation(t *testing.T) {
	for _, code := range []int{0, 200} {
		calls := 0
		c := testClient(func(r *http.Request) (*http.Response, error) {
			calls++
			body, _ := io.ReadAll(r.Body)
			if r.Method != "POST" || r.URL.Path != "/billing/meter/get-user-resource-summary" || string(body) != "{}" || r.Header.Get("X-User-Id") != "owner" {
				t.Fatalf("unexpected summary %v %v %s", r.Method, r.URL.Path, body)
			}
			return jsonResp(200, fmt.Sprintf(`{"code":%d,"data":{"UserId":"owner","Packages":[
                {"PackageCode":"%s","CycleTotalCapacity":"100","CycleUsedCapacity":"20.12345678","CycleRemainCapacity":"79.87654322","CapacityUnit":"credits"},
                {"PackageCode":"other","CycleTotalCapacity":"5","CycleUsedCapacity":"2.87654322","CycleRemainCapacity":"2.12345678","CapacityUnit":"credit"},
                {"PackageCode":"slice-points","SlicePeriodUsageDetails":[{"CapacityUnit":"point","CycleRemainCapacity":8000}]},
                {"PackageCode":"points","CycleRemainCapacity":8000,"CapacityUnit":"point"}
            ]}}`, code, fixturePaid)), nil
		})
		remain, used, size, count, err := c.ResourceSummary(&auth.Auth{UID: "owner", AccessToken: "fixture"})
		if err != nil || calls != 1 || remain != 82 || used != 23 || size != 105 || count != 2 {
			t.Fatalf("code=%d calls=%d summary=%d/%d/%d count=%d error=%v", code, calls, remain, used, size, count, err)
		}
	}
}

func TestSummaryExpiryBatchesNeverAddToBalance(t *testing.T) {
	now := time.Now()
	for _, mismatch := range []bool{false, true} {
		calls := 0
		c := testClient(func(r *http.Request) (*http.Response, error) {
			calls++
			var body struct {
				PageNumber, PageSize                     int
				Status                                   []int
				PackageCodes                             []string
				NeedRenewInfo                            bool
				SlicePeriodStartTime, SlicePeriodEndTime string
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			if calls > 1 && (body.PageNumber != 1 || body.PageSize != 200 || len(body.PackageCodes) != 1 || fmt.Sprint(body.Status) != "[0 3]") {
				t.Fatalf("detail filters %+v", body)
			}
			switch r.URL.Path {
			case resourceSummaryPath:
				return jsonResp(200, fmt.Sprintf(`{"code":0,"data":{"Packages":[
                    {"PackageCode":"%s","CycleRemainCapacity":80},
                    {"PackageCode":"%s","CycleRemainCapacity":25},
                    {"PackageCode":"future-product","CycleRemainCapacity":5,"CycleEndTime":%d}
                ]}}`, fixturePaid, fixtureFree, now.Add(time.Hour).Unix())), nil
			case "/billing/meter/get-user-resource-paid-packages":
				if body.PackageCodes[0] != fixturePaid || !body.NeedRenewInfo {
					t.Fatalf("paid %+v", body)
				}
				amount := 30
				if mismatch {
					amount++
				}
				return jsonResp(200, fmt.Sprintf(`{"code":0,"data":{"Response":{"Data":{"Accounts":[
                    {"PackageCode":"%s","CycleCapacityRemainPrecise":"%d","DeductionEndTime":%d},
                    {"PackageCode":"%s","CycleCapacityRemainPrecise":"50","ExpiredTime":%d},
                    {"PackageCode":"unrelated","CapacityRemain":500}
                ]}}}}`, fixturePaid, amount, now.Add(2*time.Hour).UnixMilli(), fixturePaid, now.Add(48*time.Hour).Unix())), nil
			case "/billing/meter/get-user-resource-free-packages":
				if body.PackageCodes[0] != fixtureFree || !strings.HasSuffix(body.SlicePeriodStartTime, " 00:00:00") || !strings.HasSuffix(body.SlicePeriodEndTime, " 23:59:59") {
					t.Fatalf("free %+v", body)
				}
				return jsonResp(200, fmt.Sprintf(`{"code":0,"data":{"data":{"accounts":[
                    {"packageCode":"%s","SlicePeriodUsageDetails":[{"SlicePeriodCapacityRemainPrecise":"25"}],"expiredTime":%d}
                ]}}}`, fixtureFree, now.Add(time.Hour).Unix())), nil
			default:
				t.Fatalf("wrong path: %s", r.URL.Path)
				return nil, nil
			}
		})
		remain, buckets, err := c.UserResourceDetailed(&auth.Auth{UID: "u", AccessToken: "fixture"}, 24*time.Hour)
		expected := int64(60)
		if mismatch {
			expected = 30
		}
		if err != nil || calls != 3 || remain != 110 || buckets.Total() != 110 || buckets.Expiring != expected {
			t.Fatalf("mismatch=%v calls=%d remain=%d buckets=%+v error=%v", mismatch, calls, remain, buckets, err)
		}
	}
}

func TestSummaryRejectionStopsBeforeAnotherRequest(t *testing.T) {
	for _, status := range []int{401, 403, 404, 405, 429, 503} {
		for _, failAt := range []int{1, 2} {
			calls := 0
			c := testClient(func(r *http.Request) (*http.Response, error) {
				calls++
				if calls == failAt {
					return jsonResp(status, `{"code":12153,"message":"账号访问受限 private-fixture"}`), nil
				}
				return jsonResp(200, fmt.Sprintf(`{"code":0,"data":{"Packages":[{"PackageCode":"%s","CycleRemainCapacity":10},{"PackageCode":"%s","CycleRemainCapacity":20}]}}`, fixturePaid, fixtureFree)), nil
			})
			_, _, err := c.UserResourceDetailed(&auth.Auth{UID: "u", AccessToken: "fixture"}, time.Hour)
			if err == nil || calls != failAt {
				t.Fatalf("status=%d calls=%d error=%v", status, calls, err)
			}
			if status == 401 && (strings.Contains(err.Error(), "private-fixture") || !strings.Contains(err.Error(), "account_restricted")) {
				t.Fatalf("unsafe refusal: %v", err)
			}
		}
	}
}

func TestSummaryTransportErrorDoesNotExposeSecrets(t *testing.T) {
	for _, id := range []string{"", "team"} {
		c := testClient(func(r *http.Request) (*http.Response, error) {
			return nil, fmt.Errorf("invalid Authorization: %s", r.Header.Get("Authorization"))
		})
		_, err := c.UserResource(&auth.Auth{UID: "owner", EnterpriseID: id, AccessToken: "private-fixture"})
		if err == nil || strings.Contains(err.Error(), "private-fixture") {
			t.Errorf("unexpected transport failure: %v", err)
		}
	}
}

func TestLegacyAccountsExcludeConflictingUnits(t *testing.T) {
	for _, fields := range []string{
		`"CapacityUnit":"credits","OriginUnit":"point"`,
		`"CapacityUnit":"point","OriginUnit":"credits"`,
		`"capacityunit":"credits","originunit":" POINTS "`,
		`"CapacityUnit":"credit","SlicePeriodUsageDetails":[{"OriginUnit":"point"}]`,
		`"SlicePeriodUsageDetails":[{"CapacityUnit":"point"}]`,
	} {
		calls := 0
		c := testClient(func(r *http.Request) (*http.Response, error) {
			calls++
			if r.URL.Path != resourceSummaryPath {
				t.Fatalf("unexpected lookup: %s", r.URL.Path)
			}
			return jsonResp(200, `{"code":0,"data":{"Accounts":[{"CapacityRemain":2},
				{"CapacityRemain":15000,"CapacitySize":15000,`+fields+`}]}}`), nil
		})
		a := &auth.Auth{UID: "u", AccessToken: "fixture"}
		remain, used, size, count, err := c.ResourceSummary(a)
		if err != nil || remain != 2 || used != 0 || size != 0 || count != 1 {
			t.Errorf("%s summary=%d/%d/%d count=%d err=%v", fields, remain, used, size, count, err)
		}
		remain, buckets, err := c.UserResourceDetailed(a, 24*time.Hour)
		if err != nil || calls != 2 || remain != 2 || buckets != (CreditBuckets{Stable: 2}) {
			t.Errorf("%s remain=%d buckets=%+v calls=%d err=%v", fields, remain, buckets, calls, err)
		}
	}
}

func TestSummaryUnknownIsNotZero(t *testing.T) {
	for _, data := range []string{
		`{"Accounts":[{"CapacityRemain":2,"SlicePeriodUsageDetails":[{"UID":"different"}]}]}`,
		`{"Accounts":[{"CapacityRemain":2,"SlicePeriodUsageDetails":[null]}]}`,
		`{}`, `{"Accounts":[{}]}`, `{"Packages":null}`, `{"Packages":[{}]}`, `{"Packages":[],"Accounts":[]}`,
		`{"Packages":[],"packages":[]}`, `{"Packages":[],"TotalCount":4}`, `{"Packages":[],"HasMore":true}`,
		`{"Packages":[],"PageNumber":1,"PageSize":100}`,
		`{"Packages":[{"PackageCode":"p","CycleTotalCapacity":50,"CapacityRemain":45}]}`,
		`{"Packages":[{"PackageCode":"p","CycleRemainCapacity":4},{"PackageCode":"P","CycleRemainCapacity":4}]}`,
		`{"Packages":[{"PackageCode":"p","CycleRemainCapacity":-1}]}`, `{"Packages":[{"PackageCode":"p","CycleRemainCapacity":null}]}`,
		`{"Packages":[{"PackageCode":"p","CycleRemainCapacity":10,"UserId":"not-owner"}]}`,
		`{"Packages":[{"PackageCode":"p","UserId":"owner","SlicePeriodUsageDetails":[{"UserId":"other","CycleRemainCapacity":10}]}]}`,
		`{"Packages":[{"PackageCode":"p","CapacityUnit":"credit","SlicePeriodUsageDetails":[{"OriginUnit":"point","CycleRemainCapacity":10}]}]}`,
		`{"Packages":[{"PackageCode":"p","SlicePeriodUsageDetails":[{"TenantId":"unknown","CycleRemainCapacity":10}]}]}`,
		`{"Packages":[{"PackageCode":"p","CycleRemainCapacity":10,"CycleFrozenCapacity":1}]}`,
		`{"Packages":[{"PackageCode":"p","CapacityRemain":10,"CapacityUsed":5,"CapacitySize":15,"CycleFrozenCapacity":1}]}`,
		`{"Packages":[{"PackageCode":"p","CycleRemainCapacity":10,"CycleTotalCapacity":5}]}`,
		`{"Packages":[{"PackageCode":"p","CycleRemainCapacity":"92233720368.54775808"}]}`,
		`{"Packages":[{"PackageCode":"p","CycleRemainCapacity":4},{"PackageCode":"p","CycleRemainCapacity":4}]}`,
		`{"Packages":[{"PackageCode":"p","CapacityUnit":"credit","OriginUnit":"point","CycleRemainCapacity":40}]}`,
	} {
		calls := 0
		c := testClient(func(r *http.Request) (*http.Response, error) {
			calls++
			return jsonResp(200, `{"code":0,"data":`+data+`}`), nil
		})
		if _, err := c.UserResource(&auth.Auth{UID: "owner", AccessToken: "fixture"}); err == nil || calls != 1 {
			t.Errorf("unexpected success or retry for %s, calls=%d error=%v", data, calls, err)
		}
	}
}
