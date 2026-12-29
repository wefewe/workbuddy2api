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
