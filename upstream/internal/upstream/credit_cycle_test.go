package upstream

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
)

const (
	cnMonthly     = "TCACA_code_008_cfWoLwvjU4"
	globalMonthly = "TCACA_code_035_ArVxJcGDsm"
	globalReward  = "TCACA_code_037_WxOD3MpI2o"
	globalCheckin = "TCACA_code_053_E7ena9i4Ov"
)

// 使用固定回包和模拟时刻，不依赖测试运行当天是否临近月底。
func TestCreditCycleEndAndResourceValidity(t *testing.T) {
	const early = 1798732799 // 2026-12-31 23:59:59 +08:00
	const late = 2033562418
	for _, tc := range []struct {
		code            string
		cycle, resource int64
		want            int64
	}{
		{cnMonthly, early, late, early},
		{globalMonthly, early, late, early},
		{globalReward, early, late, early},
		{"TCACA_code_003_FAnt7lcmRT", late, early, early},
		{cnMonthly, 0, late, 0},
		{globalMonthly, 0, late, 0},
		// 一次性奖励和加油包的计量周期早于可用期，不能提前作废。
		{globalCheckin, early, late, late},
		{fixtureFree, early, late, late},
		{"TCACA_code_036_lupO5WgNdG", early, late, late},
		{"unknown", early, late, late},
	} {
		for _, kind := range []string{"packages", "accounts"} {
			row := json.RawMessage(fmt.Sprintf(`{"PackageCode":%q,"CycleCapacityRemainPrecise":"236.79","CycleEndTime":%d,"DeductionEndTime":%d,"ExpiredTime":%d}`, tc.code, tc.cycle, tc.resource*1000, early-200))
			items, err := resourceItems(resourcePage{kind: kind, rows: []json.RawMessage{row}}, "u")
			if err != nil || len(items) != 1 {
				t.Fatalf("%s %s: %v", kind, tc.code, err)
			}
			got := items[0].expiry
			if tc.want == 0 && !got.IsZero() || tc.want != 0 && got.Unix() != tc.want {
				t.Errorf("%s %+v got %v", kind, tc, got)
			}
		}
	}
}

func TestCreditRecurringDatesSkipPlaceholders(t *testing.T) {
	const early = 1798732799 // 2026-12-31 23:59:59 +08:00
	const late = 2033562418
	for _, tc := range []struct {
		code, outer, inner string
		want               int64
	}{
		{cnMonthly, `"CycleEndTime":"1","DeductionEndTime":2033562418000`, `"CycleEndTime":12345678901`, 0},
		{globalMonthly, `"CycleEndTime":"0000000001"`, `"CycleEndTime":"2026-12-31 23:59:59"`, early},
		{globalReward, `"CycleEndTime":"12345678901","DeductionEndTime":2033562418`, `"CycleEndTime":"1798732799000"`, early},
		{cnMonthly, `"CycleEndTime":2033562418,"DeductionEndTime":"1","ExpiredTime":1609459200`, `"DeductionEndTime":"2026-12-31T15:59:59Z"`, early},
		{globalMonthly, `"CycleEndTime":2033562418,"ExpiredTime":"12345678901"`, `"DeductionEndTime":2,"ExpiredTime":1798732799`, early},
		{globalReward, `"CycleEndTime":2033562418,"DeductionEndTime":1`, `"CycleEndTime":1798732799,"ExpiredTime":2`, late},
		{globalReward, `"CycleEndTime":1,"DeductionEndTime":1798732799`, `"CycleEndTime":"2026-02-29"`, early},
	} {
		f, err := decodeResource(json.RawMessage(fmt.Sprintf(`{"PackageCode":%q,%s,"SlicePeriodUsageDetails":[{%s}]}`, tc.code, tc.outer, tc.inner)))
		if err != nil {
			t.Fatal(err)
		}
		period, err := f.singlePeriod("u")
		if err != nil {
			t.Fatal(err)
		}
		for source, at := range map[string]time.Time{
			"summary": f.packageExpiry(tc.code, period, true),
			"detail":  f.packageExpiry(tc.code, period, false),
			"legacy":  f.accountExpiry(period),
		} {
			if tc.want == 0 && !at.IsZero() || tc.want != 0 && at.Unix() != tc.want {
				t.Errorf("%s %+v got %v", source, tc, at)
			}
		}
	}
}

func TestCreditYearBoundaryByVerifiedBatches(t *testing.T) {
	for _, tc := range []struct {
		code, domain, host, count string
		monthly                   int64
		mismatch                  bool
	}{
		{cnMonthly, "www.codebuddy.cn", "cn.invalid", "2", 500, false},
		{globalMonthly, "www.workbuddy.ai", "global.invalid", `"2"`, 100, false},
		{globalMonthly, "www.workbuddy.ai", "global.invalid", `"2"`, 100, true},
	} {
		calls := 0
		c := testClient(func(r *http.Request) (*http.Response, error) {
			calls++
			if r.URL.Host != tc.host || r.Header.Get("X-User-Id") != "u" {
				t.Fatalf("unexpected billing request %s", r.URL)
			}
			switch r.URL.Path {
			case resourceSummaryPath:
				return jsonResp(200, fmt.Sprintf(`{"code":0,"data":{"Packages":[
					{"PackageCode":%q,"CycleRemainCapacity":%d,"CycleEndTime":"1","DeductionEndTime":2033562418000},
					{"PackageCode":%q,"CycleRemainCapacity":60,"CycleEndTime":"2027-01-01 08:00:00","TotalCount":%s}
				]}}`, tc.code, tc.monthly, fixtureFree, tc.count)), nil
			case "/billing/meter/get-user-resource-free-packages":
				var body struct{ PackageCodes []string }
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil || !slices.Equal(body.PackageCodes, []string{fixtureFree, tc.code}) {
					t.Fatalf("wrong detail codes %+v", body)
				}
				next := "30"
				if tc.mismatch {
					next = "30.00000001"
				}
				return jsonResp(200, fmt.Sprintf(`{"code":0,"data":{"PageNumber":"1","PageSize":"200","TotalPages":"1","TotalCount":"4","HasMore":false,"Accounts":[
					{"PackageCode":%q,"CycleCapacityRemainPrecise":"%d","CycleEndTime":"2026-12-31 23:59:59","DeductionEndTime":2033562418000},
					{"PackageCode":%q,"CycleCapacityRemain":30,"CycleEndTime":"2026-12-31T12:00:00Z"},
					{"PackageCode":%q,"CycleCapacityRemainPrecise":%q,"CycleEndTime":"2027-01-01 08:00:00"},
					{"PackageCode":"unlisted","CycleCapacityRemain":500,"CycleEndTime":"2026-12-31 22:59:59"}
				]}}`, tc.code, tc.monthly, fixtureFree, fixtureFree, next)), nil
			}
			t.Fatalf("unexpected lookup: %s", r.URL.Path)
			return nil, nil
		})
		c.BillingBaseCN = "https://cn.invalid"
		c.BillingBaseGlobal = "https://global.invalid"
		c.GlobalEnabled = true
		a := &auth.Auth{UID: "u", AccessToken: "fixture", Domain: tc.domain}
		remain, err := c.UserResource(a)
		if remain != tc.monthly+60 || err != nil || calls != 1 {
			t.Fatalf("summary changed: %d %d %v", remain, calls, err)
		}
		resp, err := c.personalResources(a, 72*time.Hour)
		if err != nil || calls != 3 || resp.summary.remain != (tc.monthly+60)*reserveSummaryScale {
			t.Fatalf("case %+v: got %v calls=%d err=%v", tc, resp, calls, err)
		}
		now := time.Date(2026, 12, 29, 20, 0, 0, 0, softRateResetLoc)
		var buckets CreditBuckets
		for _, p := range resp.summary.dated {
			buckets.addExpiry(now, now.Add(72*time.Hour), p.expiry, p.remain/reserveSummaryScale)
		}
		expected := CreditBuckets{Expiring: tc.monthly + 60, FirstDayAmount: tc.monthly + 30, FirstExpiryAt: 1798718400}
		if tc.mismatch {
			expected = CreditBuckets{Expiring: tc.monthly, FirstDayAmount: tc.monthly, FirstExpiryAt: 1798732799}
		}
		if buckets != expected {
			t.Errorf("%+v got %+v want %+v", tc, buckets, expected)
		}
	}
}

func TestCreditPackageDetailsStayInCategory(t *testing.T) {
	free := []string{"TCACA_code_001_PqouKr6QWV", "TCACA_code_006_DbXS0lrypC", globalMonthly, globalReward, "TCACA_code_039_KRcQj7wUat", "TCACA_code_040_mi9rCYg46x", globalCheckin}
	paid := []string{"TCACA_code_003_FAnt7lcmRT", "TCACA_code_005_maRGyrHhw1", "TCACA_code_036_lupO5WgNdG", "TCACA_code_043_6oIkxT7Z0S"}
	calls := 0
	c := testClient(func(r *http.Request) (*http.Response, error) {
		calls++
		var packages []map[string]any
		key := "Accounts"
		var codes []string
		switch r.URL.Path {
		case resourceSummaryPath:
			codes = append(slices.Clone(paid), free...)
			key = "Packages"
		case "/billing/meter/get-user-resource-paid-packages":
			codes = paid
		case "/billing/meter/get-user-resource-free-packages":
			codes = free
		default:
			t.Fatalf("unexpected lookup %s", r.URL.Path)
		}
		if key == "Accounts" {
			var body struct {
				PackageCodes  []string
				NeedRenewInfo bool
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || !slices.Equal(body.PackageCodes, codes) || body.NeedRenewInfo != (calls == 2) {
				t.Fatalf("call %d: %+v", calls, body)
			}
			// 明细可能包含汇总里没有的国内月包，不能据此增加可用余额。
			packages = append(packages, map[string]any{"PackageCode": cnMonthly, "CycleCapacityRemain": 500, "CycleEndTime": "2026-12-31 23:59:59"})
		}
		for _, code := range codes {
			p := map[string]any{"PackageCode": code, "CycleRemainCapacity": 20}
			if key == "Accounts" {
				p["CycleEndTime"] = "2026-12-31 23:59:59"
			}
			packages = append(packages, p)
		}
		payload, err := json.Marshal(map[string]any{key: packages})
		if err != nil {
			t.Fatal(err)
		}
		return jsonResp(200, `{"code":0,"data":`+string(payload)+`}`), nil
	})
	resp, err := c.personalResources(&auth.Auth{UID: "u", AccessToken: "fixture"}, time.Hour)
	if err != nil || calls != 3 || len(resp.summary.dated) != 11 || resp.summary.remain != 220*reserveSummaryScale {
		t.Fatalf("unverified category: calls=%d result=%+v err=%v", calls, resp, err)
	}
}

func TestCreditOneOffPositivePrecisionRequiresEmptyCycle(t *testing.T) {
	for _, tc := range []struct {
		kind          string
		cycle, fields string
		want          int64
	}{
		{"accounts", `"CycleCapacitySize":0`, `"CapacitySizePrecise":"100","CapacityRemainPrecise":"60","CapacityUsedPrecise":"40"`, 60},
		{"packages", `"CycleCapacitySize":0`, `"CapacitySizePrecise":"100","CapacityRemainPrecise":"60"`, 0},
		{"accounts", `"CycleCapacitySize":100`, `"CapacitySizePrecise":"100","CapacityRemainPrecise":"60"`, 0},
		{"accounts", `"CycleCapacitySize":0,"CycleCapacityRemain":5`, `"CapacitySizePrecise":"100","CapacityRemainPrecise":"60"`, 0},
		{"accounts", `"CycleCapacitySize":0`, `"CapacitySize":100,"CapacityRemainPrecise":"60"`, 0},
		{"accounts", `"CycleCapacitySize":0`, `"CapacitySizePrecise":100,"CapacityRemain":60`, 0},
	} {
		row := json.RawMessage(fmt.Sprintf(`{"PackageCode":%q,"CycleCapacityRemainPrecise":"0",%s,%s}`, globalCheckin, tc.cycle, tc.fields))
		r, err := resourceItems(resourcePage{kind: tc.kind, rows: []json.RawMessage{row}}, "u")
		if err != nil || len(r) != 1 || r[0].remain != tc.want*reserveSummaryScale {
			t.Errorf("%+v got %+v %v", tc, r, err)
		}
	}
	for _, bad := range []string{
		`"CapacitySizePrecise":"100","CapacityRemainPrecise":"oops"`,
		`"CapacitySizePrecise":"100","CapacityRemainPrecise":"101"`,
		`"CapacitySizePrecise":"100","CapacityRemainPrecise":"60","CapacityUsedPrecise":"41"`,
		`"CapacitySizePrecise":"100","CapacityRemainPrecise":"60","CycleCapacityUsed":false`,
	} {
		row := json.RawMessage(fmt.Sprintf(`{"PackageCode":%q,"CycleCapacityRemainPrecise":"0",%s}`, globalCheckin, bad))
		if _, err := resourceItems(resourcePage{kind: "accounts", rows: []json.RawMessage{row}}, "u"); err == nil {
			t.Errorf("accepted invalid one-off detail %s", bad)
		}
	}
}

func TestCreditStringPageOnlyForCompleteDetail(t *testing.T) {
	for _, fields := range []string{
		`"TotalCount":"2"`, `"TotalCount":"01","HasMore":true`, `"PageNumber":"1"`,
		`"PageNumber":"2","PageSize":"1","TotalCount":"1"`, `"TotalCount":"1","PageSize":"0"`,
		`"TotalPages":"2"`, `"TotalCount":true`, `"TotalCount":"00000000001"`,
		`"TotalCount":"1.0"`, `"TotalCount":"1e0"`, `"TotalCount":"+1"`, `"TotalCount":" 1"`,
	} {
		raw := json.RawMessage(`{"Accounts":[{}],` + fields + `}`)
		if _, err := resourceList(raw, "u", "", true); err == nil {
			t.Errorf("accepted partial or invalid detail %s", fields)
		}
	}
	for _, key := range []string{"Packages", "Accounts"} {
		raw := json.RawMessage(fmt.Sprintf(`{%q:[{}],"TotalCount":"1"}`, key))
		if _, err := resourceList(raw, "u", "", false); err == nil {
			t.Errorf("accepted string page in summary %s", key)
		}
	}
}

func TestLegacyCreditCycleAndResourceExpiry(t *testing.T) {
	for _, tc := range []struct {
		code                  string
		cycle, resource, want int64
	}{
		{cnMonthly, 1798732799, 2033562418, 1798732799},
		{globalMonthly, 2033562418, 1798732799, 1798732799},
		{globalMonthly, 0, 2033562418, 0},
		{fixtureFree, 2033562418, 1798732799, 2033562418},
		{"new-code", 2033562418, 1798732799, 2033562418},
	} {
		raw := json.RawMessage(fmt.Sprintf(`{"PackageCode":%q,"CycleEndTime":%d,"DeductionEndTime":%d}`, tc.code, tc.cycle, tc.resource))
		f, err := decodeResource(raw)
		if err != nil {
			t.Fatal(err)
		}
		at := f.accountExpiry(nil)
		if tc.want == 0 && !at.IsZero() || tc.want != 0 && at.Unix() != tc.want {
			t.Errorf("%+v got %v", tc, at)
		}
	}
}
