package upstream

import (
	"fmt"
	"net/http"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
)

func TestExpiryWindowUsesEarliestUTC8Day(t *testing.T) {
	// 这三个截止都在同一 UTC 日期，但最后一个属于东八区的次日。
	now := time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)
	first := now.Add(5 * time.Hour)
	end := now.Add(6 * time.Hour)
	var got CreditBuckets
	for _, row := range []struct {
		at     time.Time
		amount int64
	}{
		{end, 7}, {first.Add(30 * time.Minute), 3}, {first, 5}, {first, 4},
		{time.Time{}, 99}, {now, 99}, {now.Add(-time.Second), 99},
		{end.Add(time.Second), 99}, {now.Add(time.Hour), 0},
	} {
		got.addExpiry(now, end, row.at, row.amount)
	}
	want := CreditBuckets{Expiring: 19, FirstExpiryAt: first.Unix(), FirstDayAmount: 12}
	if got != want {
		t.Fatalf("got %+v want %+v", got, want)
	}
}

func TestExpirySummaryKeepsUnverifiedAmountsOutOfPriority(t *testing.T) {
	day := time.Now().In(softRateResetLoc).AddDate(0, 0, 1)
	first := time.Date(day.Year(), day.Month(), day.Day(), 23, 0, 0, 0, softRateResetLoc)
	calls := 0
	c := testClient(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.Path != resourceSummaryPath {
			t.Fatalf("unexpected lookup: %s", r.URL.Path)
		}
		return jsonResp(200, fmt.Sprintf(`{"code":0,"data":{"packages":[
            {"PackageCode":"next","CycleRemainCapacity":"2.7","CycleEndTime":%d},
            {"PackageCode":"late","CycleRemainCapacity":"0.7","ExpiredTime":"%s"},
            {"PackageCode":"early","CycleRemainCapacity":"0.9","DeductionEndTime":%d},
            {"PackageCode":"expired","CycleRemainCapacity":5,"ExpiredTime":1609459200000},
            {"PackageCode":"invalid","CycleRemainCapacity":4,"CycleEndTime":"invalid"},
            {"PackageCode":"empty","CycleRemainCapacity":0,"CycleEndTime":%d}
        ]}}`, first.Add(time.Hour).Unix(), first.Add(10*time.Minute).UTC().Format(time.RFC3339), first.UnixMilli(), first.Add(-time.Hour).Unix())), nil
	})
	remain, buckets, err := c.UserResourceDetailed(&auth.Auth{UID: "u", AccessToken: "fixture"}, 72*time.Hour)
	// 先汇总后换算成整积分；到期信息只决定排序，不得更改官方总量。
	want := CreditBuckets{Expiring: 4, Stable: 9, FirstExpiryAt: first.Unix(), FirstDayAmount: 1}
	if err != nil || calls != 1 || remain != 13 || buckets != want {
		t.Fatalf("remain=%d buckets=%+v calls=%d err=%v", remain, buckets, calls, err)
	}
}

func TestFreeSlicePeriodUsesBillingDay(t *testing.T) {
	midnight := time.Date(2026, 12, 31, 16, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		now  time.Time
		date string
	}{
		{midnight.Add(-time.Second), "2026-12-31"},
		{midnight, "2027-01-01"},
	} {
		start, end := freeSlicePeriod(tc.now)
		if start != tc.date+" 00:00:00" || end != tc.date+" 23:59:59" {
			t.Errorf("%v produced %q to %q", tc.now, start, end)
		}
	}
}

func TestExpiryIgnoresInvalidPlaceholderBeforeNewYear(t *testing.T) {
	first := time.Date(2026, 12, 31, 16, 0, 0, 0, time.UTC)
	for _, input := range []string{`" 2027-01-01 "`, `"2027-01-01 00:00:00+08:00"`, `"2026-12-31T16:00:00Z"`} {
		f := resourceFields{"deductionendtime": []byte("10000000000000"), "expiredtime": []byte(input)}
		if got := f.expiry(nil, "deductionendtime", "expiredtime"); !got.Equal(first) {
			t.Errorf("%s got %v want %v", input, got, first)
		}
	}
}

func TestExpiryFallbackKeepsFirstValidSource(t *testing.T) {
	first := time.Now().In(softRateResetLoc).AddDate(0, 0, 1)
	first = time.Date(first.Year(), first.Month(), first.Day(), 23, 0, 0, 0, softRateResetLoc)
	for _, domain := range []string{"www.codebuddy.cn", "www.workbuddy.ai"} {
		calls := 0
		c := testClient(func(r *http.Request) (*http.Response, error) {
			calls++
			if r.URL.Path != resourceSummaryPath {
				t.Fatalf("unexpected lookup: %s", r.URL.Path)
			}
			return jsonResp(200, fmt.Sprintf(`{"code":0,"data":{"Packages":[
				{"PackageCode":"first","CycleRemainCapacity":2,"DeductionEndTime":"0","ExpiredTime":%[1]d,"CycleEndTime":null},
				{"PackageCode":"same-day","CycleRemainCapacity":3,"DeductionEndTime":"invalid","ExpiredTime":%[3]d,
					"SlicePeriodUsageDetails":[{"UserID":"u","DeductionEndTime":%[2]d}]},
				{"PackageCode":"next-day","CycleRemainCapacity":5,"DeductionEndTime":%[3]d,"ExpiredTime":null,"CycleEndTime":%[1]d},
				{"PackageCode":"already-expired","CycleRemainCapacity":7,"DeductionEndTime":1609459200,"ExpiredTime":%[1]d},
				{"PackageCode":"ambiguous","CycleRemainCapacity":11,"SlicePeriodUsageDetails":[{"ExpiredTime":%[1]d},{"ExpiredTime":%[2]d}]}
			]}}`, first.Unix(), first.Add(30*time.Minute).UnixMilli(), first.Add(time.Hour).Unix())), nil
		})
		c.GlobalEnabled = true
		remain, buckets, err := c.UserResourceDetailed(&auth.Auth{UID: "u", Domain: domain, AccessToken: "fixture"}, 72*time.Hour)
		want := CreditBuckets{Expiring: 10, Stable: 18, FirstExpiryAt: first.Unix(), FirstDayAmount: 5}
		if err != nil || calls != 1 || remain != 28 || buckets != want {
			t.Fatalf("domain=%s remain=%d buckets=%+v calls=%d err=%v", domain, remain, buckets, calls, err)
		}
	}
}

func TestExpiryDetailsRequireReconciledPositiveBatches(t *testing.T) {
	first := time.Now().Add(24 * time.Hour).Truncate(time.Second)
	for _, tc := range []struct {
		soon     time.Duration
		reported int
		calls    int
		want     CreditBuckets
	}{
		{48 * time.Hour, 9, 2, CreditBuckets{Expiring: 3, Stable: 6, FirstExpiryAt: first.Unix(), FirstDayAmount: 3}},
		{48 * time.Hour, 10, 2, CreditBuckets{Stable: 10}},
		{0, 9, 1, CreditBuckets{Stable: 9}},
	} {
		calls := 0
		c := testClient(func(r *http.Request) (*http.Response, error) {
			calls++
			switch r.URL.Path {
			case resourceSummaryPath:
				return jsonResp(200, fmt.Sprintf(`{"code":0,"data":{"packages":[{"PackageCode":"%s","CycleRemainCapacity":%d}]}}`, fixturePaid, tc.reported)), nil
			case "/billing/meter/get-user-resource-paid-packages":
				return jsonResp(200, fmt.Sprintf(`{"code":0,"data":{"accounts":[
                    {"PackageCode":"%[1]s","CapacityRemain":3,"ExpiredTime":"2000-01-01 00:00:00"},
                    {"PackageCode":"%[1]s","CapacityRemain":2,"ExpiredTime":"not-a-date"},
                    {"PackageCode":"%[1]s","CapacityRemain":1},
                    {"PackageCode":"%[1]s","CapacityRemain":3,"ExpiredTime":%[2]d}
                ]}}`, fixturePaid, first.Unix())), nil
			}
			t.Fatalf("unexpected lookup: %s", r.URL.Path)
			return nil, nil
		})
		remain, buckets, err := c.UserResourceDetailed(&auth.Auth{UID: "u", AccessToken: "fixture"}, tc.soon)
		if err != nil || calls != tc.calls || remain != int64(tc.reported) || buckets != tc.want {
			t.Fatalf("case %+v: remain=%d buckets=%+v calls=%d err=%v", tc, remain, buckets, calls, err)
		}
	}
}

func TestExpiryLegacyAccountFallback(t *testing.T) {
	first := time.Now().In(softRateResetLoc).Add(2 * time.Hour).Truncate(time.Second)
	later := first.Add(48 * time.Hour)
	for _, tc := range []struct {
		name, fields string
		expires      bool
	}{
		{"deduction fallback", fmt.Sprintf(`"CycleEndTime":"0","DeductionEndTime":%d`, first.UnixMilli()), true},
		{"case insensitive", fmt.Sprintf(`"cycleendtime":"invalid","expiredtime":%d`, first.Unix()), true},
		{"single period", fmt.Sprintf(`"SlicePeriodUsageDetails":[{"UID":"u","CycleEndTime":%d}]`, first.Unix()), true},
		{"inner fallback", fmt.Sprintf(`"ExpiredTime":0,"SlicePeriodUsageDetails":[{"ExpiredTime":%d}]`, first.Unix()), true},
		{"outer cycle first", fmt.Sprintf(`"CycleEndTime":"%s","DeductionEndTime":%d`, first.Format(packageEndLayout), later.Unix()), true},
		{"outer cycle expired", fmt.Sprintf(`"CycleEndTime":"2020-01-01 00:00:00","ExpiredTime":%d`, first.Unix()), false},
		// #622：旧 Accounts 也会返回秒、毫秒或带时区的周期截止，不能丢掉跨年前的批次。
		{"cycle seconds", fmt.Sprintf(`"CycleEndTime":%d`, first.Unix()), true},
		{"cycle millis", fmt.Sprintf(`"CycleEndTime":"%d"`, first.UnixMilli()), true},
		{"cycle ISO", fmt.Sprintf(`"CycleEndTime":"%s"`, first.UTC().Format(time.RFC3339)), true},
		{"short placeholder", fmt.Sprintf(`"CycleEndTime":1,"ExpiredTime":%d`, first.Unix()), true},
		{"padded placeholder", fmt.Sprintf(`"CycleEndTime":"0000000001","ExpiredTime":%d`, first.Unix()), true},
		{"ambiguous units", fmt.Sprintf(`"CycleEndTime":"12345678901","ExpiredTime":%d`, first.Unix()), true},
		{"multiple periods", fmt.Sprintf(`"SlicePeriodUsageDetails":[{"ExpiredTime":%d},{"ExpiredTime":%d}]`, first.Unix(), later.Unix()), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			c := testClient(func(r *http.Request) (*http.Response, error) {
				calls++
				return mkDetailedResp(`{"CapacityRemain":2,` + tc.fields + `}`), nil
			})
			c.GlobalEnabled = true
			want := CreditBuckets{Stable: 2}
			if tc.expires {
				want = CreditBuckets{Expiring: 2, FirstExpiryAt: first.Unix(), FirstDayAmount: 2}
			}
			for i, domain := range []string{"www.codebuddy.cn", "www.workbuddy.ai"} {
				remain, buckets, err := c.UserResourceDetailed(&auth.Auth{UID: "u", Domain: domain, AccessToken: "fixture"}, 24*time.Hour)
				if err != nil || calls != i+1 || remain != 2 || buckets != want {
					t.Fatalf("domain=%s remain=%d buckets=%+v calls=%d err=%v", domain, remain, buckets, calls, err)
				}
			}
		})
	}
}

func TestExpiryEnterpriseAndLegacy(t *testing.T) {
	first := time.Now().In(softRateResetLoc).Add(2 * time.Hour).Truncate(time.Second)
	for _, tc := range []struct {
		at   string
		want CreditBuckets
	}{
		{"2001-02-03 04:05:06", CreditBuckets{Stable: 12}},
		{"garbage", CreditBuckets{Stable: 12}},
		{"", CreditBuckets{Stable: 12}},
		{first.Format(packageEndLayout), CreditBuckets{Expiring: 12, FirstExpiryAt: first.Unix(), FirstDayAmount: 12}},
	} {
		for _, team := range []string{"", "org"} {
			calls := 0
			c := testClient(func(r *http.Request) (*http.Response, error) {
				calls++
				if team != "" {
					return jsonResp(200, fmt.Sprintf(`{"code":0,"data":{"limitNum":17,"credit":5,"cycleResetTime":"%s"}}`, tc.at)), nil
				}
				return mkDetailedResp(fmt.Sprintf(`{"CycleCapacitySize":17,"CycleCapacityRemain":12,"CycleEndTime":"%s"}`, tc.at)), nil
			})
			remain, buckets, err := c.UserResourceDetailed(&auth.Auth{UID: "u", AccessToken: "fixture", EnterpriseID: team}, 24*time.Hour)
			if err != nil || calls != 1 || remain != 12 || buckets != tc.want {
				t.Fatalf("team=%q case %+v: remain=%d buckets=%+v calls=%d err=%v", team, tc, remain, buckets, calls, err)
			}
		}
	}
}
