package upstream

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"workbuddy2api/internal/auth"
)

// The summary and each source group describe the same allocation. Neither
// their totals nor their counts can be treated as additional credit.
func TestReserveSourceBreakdown(t *testing.T) {
	const metadata = `"SubscriptionPackageCode":"","SubscriptionPackageName":"体验版","IsPaidUser":false,"IsProtectedPriceUser":false,`
	const plan = `{"PackageCode":"base","CapacityUnit":"credits","CycleTotalCapacity":"500","CycleUsedCapacity":"0","CycleRemainCapacity":"500","CycleFrozenCapacity":"0","TotalCount":1}`
	const reward = `{"PackageCode":"bonus","CapacityUnit":"credits","CycleTotalCapacity":"2385","CycleUsedCapacity":"211.77999968","CycleRemainCapacity":"2173.22000032","CycleFrozenCapacity":"0","TotalCount":23}`
	const planGroup = `{"Kind":"plan_base","Name":"套餐","CapacityUnit":"credits","CycleTotalCapacity":"500","CycleUsedCapacity":0,"CycleRemainCapacity":"500","TotalCount":1}`
	const rewardGroup = `{"Kind":"benefit","Name":"奖励","CapacityUnit":"credits","CycleTotalCapacity":"2385","CycleUsedCapacity":"211.77999968","CycleRemainCapacity":"2173.22000032","CycleFrozenCapacity":0,"TotalCount":23}`
	empty := func(kind string) string {
		return fmt.Sprintf(`{"Kind":%q,"CapacityUnit":"credits","CycleTotalCapacity":0,"CycleUsedCapacity":0,"CycleRemainCapacity":0,"CycleFrozenCapacity":0,"TotalCount":0}`, kind)
	}
	const partial = `"TotalCredits":"2673.22000032","Packages":[` + plan + "," + reward + `]`
	groups := `"CreditGroups":[` + strings.Join([]string{planGroup, empty("plan_bonus"), empty("addon"), rewardGroup, empty("model_exclusive")}, ",") + "]"
	intl := `{` + metadata + `"ProTrialStatus":1,"TotalCredits":"99.81",
           "Packages":[{"PackageCode":"free","CapacityUnit":"credits","CycleTotalCapacity":"100","CycleRemainCapacity":"99.81","CycleUsedCapacity":"0.19","CycleFrozenCapacity":"0","TotalCount":1}],
           "CreditGroups":[{"Kind":"plan_base","Name":"Free","CycleTotalCapacity":100,"CycleUsedCapacity":0.19,"CycleRemainCapacity":"99.81","CapacityUnit":"credits","TotalCount":1},` +
		empty("plan_bonus") + "," + empty("addon") + "," + empty("benefit") + "]}"
	for _, tc := range []struct {
		name, domain, data string
		want               int64
	}{
		{"domestic", "www.codebuddy.cn", "{" + metadata + partial + "," + groups + "}", 267322000032},
		{"groups only", "www.codebuddy.cn", "{" + partial + "," + groups + "}", 267322000032},
		{"subscriptions only", "www.codebuddy.cn", "{" + metadata + partial + "}", 267322000032},
		{"paid", "www.codebuddy.cn", `{"SubscriptionPackageCode":"vip_01","SubscriptionPackageName":"","IsPaidUser":true,"IsProtectedPriceUser":true,"ProTrialStatus":0,` + partial + "}", 267322000032},
		{"trial only", "www.workbuddy.ai", `{"ProTrialStatus":1,` + partial + "}", 267322000032},
		{"international", "www.workbuddy.ai", intl, 9981000000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			c := reserveTestClient(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.URL.Hostname() != tc.domain || r.URL.Path != resourceSummaryPath {
					t.Fatalf("unexpected lookup: %s", r.URL.Path)
				}
				return jsonResp(200, `{"code":0,"data":`+tc.data+"}"), nil
			})
			ok, err := c.CheckCreditReserve(context.Background(), &auth.Auth{UID: "uid", AccessToken: "test", Domain: tc.domain}, 50, "paid")
			if !ok || err != nil || calls != 1 {
				t.Fatalf("allow=%v err=%v requests=%d", ok, err, calls)
			}
			if got, err := reserveSummaryBalance([]byte(tc.data), "uid"); err != nil || got != tc.want {
				t.Fatalf("got %d, %v; want %d", got, err, tc.want)
			}
		})
	}
}

func TestReserveCycleUsedResidual657(t *testing.T) {
	const data = `{"Packages":[{"PackageCode":"bonus","CapacityUnit":"credit",
		"CycleTotalCapacity":"775","CycleUsedCapacity":"745.37999994","CycleRemainCapacity":"29.62000006"}],
		"CreditGroups":[{"Kind":"benefit","CapacityUnit":"credit","TotalCount":24,
		"CycleTotalCapacity":"775","CycleUsedCapacity":%s,"CycleRemainCapacity":"29.62000006","CycleFrozenCapacity":"0"}]}`
	const tail = "745.379999939999999999999999999999999998"
	a := &auth.Auth{UID: "uid", AccessToken: "fixture", Domain: "www.workbuddy.ai"}
	for _, used := range []string{fmt.Sprintf("%q", tail), tail, "745.379999940000000000000000000000000002"} {
		body := fmt.Sprintf(data, used)
		c := reserveTestClient(func(r *http.Request) (*http.Response, error) {
			if r.URL.Hostname() != "www.workbuddy.ai" || r.URL.Path != resourceSummaryPath {
				t.Fatal("unexpected billing request")
			}
			return jsonResp(200, `{"code":0,"data":`+body+"}"), nil
		})
		for _, floor := range []int64{29, 30} {
			ok, err := c.CheckCreditReserve(context.Background(), a, floor, "")
			if err != nil || ok != (floor == 29) {
				t.Fatalf("floor=%d used=%s allow=%v err=%v", floor, used, ok, err)
			}
		}
		// A complete package can carry the same subtraction residue as its source.
		body = strings.Replace(body, `"745.37999994"`, used, 1)
		resp, err := c.personalResources(a, 0)
		if err != nil || resp.summary.remain != 2_962_000_006 || resp.summary.used != 74_537_999_994 {
			t.Fatalf("display mismatch for used=%s err=%v", used, err)
		}
	}
}

func TestReserveExclusiveCreditsAndFrozen(t *testing.T) {
	// 120 total, 10 used, 5 frozen, 105 available. The model-specific portion
	// also has frozen funds. Compare net amounts, preserving all 8 decimals.
	const account = `{"Packages":[{"PackageCode":"A","CapacityUnit":"credits",
        "CycleTotalCapacity":"120","CycleUsedCapacity":10,"CycleRemainCapacity":110,"CycleFrozenCapacity":"5"}],
        "TotalCredits":"105","CreditGroups":[`
	for _, tc := range []struct {
		general, exclusive string
		allow              bool
		want               int64
	}{
		{"49.99999999", "55.00000001", false, 4999999999},
		{"50", "55", false, 5000000000},
		{"50.00000001", "54.99999999", true, 5000000001},
		{"0", "105", false, 0},
	} {
		t.Run(tc.general, func(t *testing.T) {
			capacity := func(n int64) string { return fmt.Sprintf("%d.%08d", n/reserveSummaryScale, n%reserveSummaryScale) }
			bonus := fmt.Sprintf(`{"Kind":"plan_bonus","CapacityUnit":"credit","CycleTotalCapacity":"%s","CycleUsedCapacity":0,"CycleRemainCapacity":"%s"}`, tc.general, tc.general)
			other := fmt.Sprintf(`{"Kind":"model_exclusive","CapacityUnit":"credits","OriginUnit":"CREDITS","CycleTotalCapacity":"%s","CycleUsedCapacity":10,"CycleRemainCapacity":"%s","CycleFrozenCapacity":5}`, capacity(120*reserveSummaryScale-tc.want), tc.exclusive)
			data := account + bonus + "," + other + "]}"
			for _, raw := range []string{data, strings.Replace(data, `"CycleRemainCapacity":110`, `"CycleRemainCapacity":105`, 1)} {
				if got, err := reserveSummaryBalance([]byte(raw), "uid"); err != nil || got != tc.want {
					t.Fatalf("got %d %v want %d", got, err, tc.want)
				}
				calls := 0
				c := reserveTestClient(func(r *http.Request) (*http.Response, error) {
					calls++
					return jsonResp(200, `{"code":0,"data":`+raw+"}"), nil
				})
				ok, err := c.CheckCreditReserve(context.Background(), &auth.Auth{UID: "uid", AccessToken: "test"}, 50, "")
				if ok != tc.allow || err != nil || calls != 1 {
					t.Fatalf("allowed %v err %v requests %d", ok, err, calls)
				}
			}
		})
	}
}

func TestReserveUnverifiedSources(t *testing.T) {
	const unit = `"CapacityUnit":"credits","CycleTotalCapacity":100,"CycleUsedCapacity":10,"CycleRemainCapacity":85,"CycleFrozenCapacity":5`
	const pkg = `"Packages":[{"PackageCode":"plan",` + unit + "}]"
	const group = `{"Kind":"benefit",` + unit + "}"
	const zero = `{"Kind":"benefit","CapacityUnit":"credits","CycleTotalCapacity":0,"CycleUsedCapacity":0,"CycleRemainCapacity":0}`
	fields := func(extra string) string { return "{" + pkg + "," + extra + "}" }
	grouped := func(items string) string { return fields(`"CreditGroups":[` + items + "]") }
	add := func(extra string) string { return grouped(strings.TrimSuffix(group, "}") + "," + extra + "}") }
	for _, tc := range []struct{ name, data, reason string }{
		{"trial type", fields(`"ProTrialStatus":"1"`), "schema"},
		{"trial overflow", fields(`"ProTrialStatus":9223372036854775808`), "schema"},
		{"negative zero", fields(`"ProTrialStatus":-0`), "schema"},
		{"negative", fields(`"ProTrialStatus":-1`), "schema"},
		{"protection type", fields(`"IsProtectedPriceUser":0`), "schema"},
		{"paid type", fields(`"IsPaidUser":"false"`), "schema"},
		{"null", fields(`"IsPaidUser":null`), "schema"},
		{"duplicate", fields(`"IsPaidUser":true,"ispaiduser":true`), "schema"},
		{"untrusted code", fields(`"SubscriptionPackageCode":"bad package"`), "schema"},
		{"subscription type", fields(`"SubscriptionPackageName":{"uid":"uid"}`), "schema"},
		{"control", fields(`"SubscriptionPackageName":"a\u0000b"`), "schema"},
		{"surrogate", fields(`"SubscriptionPackageName":"\ud800"`), "schema"},
		{"oversize", fields(`"SubscriptionPackageName":"` + strings.Repeat("额", 257) + `"`), "schema"},
		{"unicode key", grouped(strings.Replace(group, "Kind", "Kind", 1)), "schema"},
		{"unicode package unit", "{" + strings.Replace(pkg, "credits", "credİts", 1) + "}", "schema"},
		{"unicode source unit", grouped(strings.Replace(group, "credits", "credİts", 1)), "group_mismatch"},
		{"null user", fields(`"UID":null`), "identity"},
		{"null group user", add(`"UserId":null`), "identity"},
		{"null group unit", add(`"OriginUnit":null`), "group_mismatch"},
		{"all points", "{" + strings.Replace(pkg, "credits", "points", 1) + `,"TotalCredits":85}`, "incomplete"},
		{"wrong unit", grouped(strings.Replace(group, `"credits"`, `"points"`, 1)), "group_mismatch"},
		{"wrong origin", add(`"OriginUnit":"point"`), "group_mismatch"},
		{"wrong owner", add(`"UserId":"another-user"`), "identity"},
		{"tenant", add(`"TenantId":"another-tenant"`), "identity"},
		{"misplaced", add(`"IsPaidUser":true`), "group_mismatch"},
		{"mismatched balance", grouped(strings.Replace(group, ":85", ":84", 1)), "amount"},
		{"same net, different size", grouped(strings.Replace(strings.Replace(group, ":100", ":110", 1), ":10,", ":20,", 1)), "group_mismatch"},
		{"same net, missing frozen", grouped(strings.Replace(strings.Replace(group, ":100", ":95", 1), ":5}", ":0}", 1)), "group_mismatch"},
		{"missing amount", grouped(strings.Replace(group, `,"CycleUsedCapacity":10`, "", 1)), "amount"},
		{"bad count", add(`"TotalCount":false`), "group_mismatch"},
		{"blank name", add(`"Name":" "`), "group_mismatch"},
		{"status", add(`"Status":1`), "group_mismatch"},
		{"unconfirmed", add(`"Success":false`), "group_mismatch"},
		{"unsupported", grouped(strings.Replace(group, "benefit", "other", 1)), "group_mismatch"},
		{"repeated", grouped(group + "," + zero), "group_mismatch"},
		{"mixed references", add(`"PackageCode":"plan"`), "group_mismatch"},
		{"mixed legacy", grouped(group + `,{"GroupName":"old"}`), "group_mismatch"},
		{"legacy first", grouped(`{"GroupName":"old"},` + group), "group_mismatch"},
		{"cannot double", grouped(group + "," + strings.Replace(group, "benefit", "addon", 1)), "group_mismatch"},
		{"partial", fields(`"HasMore":true`), "incomplete"},
		{"amount", fields(`"TotalCredits":"85.01"`), "amount"},
		{"undeclared", fields(`"FutureBalance":123`), "schema"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			c := reserveTestClient(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.URL.Path != resourceSummaryPath {
					t.Fatal("unverified bill must not probe prices")
				}
				return jsonResp(200, `{"code":0,"data":`+tc.data+"}"), nil
			})
			ok, err := c.CheckCreditReserve(context.Background(), &auth.Auth{UID: "uid", AccessToken: "test"}, 50, "paid")
			if ok || !errors.Is(err, errReserveUnknown) || calls != 1 || ReserveFailureReason(err) != tc.reason {
				t.Fatalf("allow %v err %v calls %d reason %s want %s", ok, err, calls, ReserveFailureReason(err), tc.reason)
			}
			if err.Error() != errReserveUnknown.Error() {
				t.Fatal("unredacted billing error")
			}
		})
	}
}

func TestReserveFailureReasonRedacted(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{context.DeadlineExceeded, "timeout"},
		{fmt.Errorf("sensitive: %w", reserveBadGroup), "group_mismatch"},
		{reserveFailure("raw service response"), "unverified"},
		{errors.New("sensitive"), "unverified"},
		{errReserveUnknown, "unverified"},
		{nil, "unverified"},
	} {
		if got := ReserveFailureReason(tc.err); got != tc.want {
			t.Fatalf("got %s want %s", got, tc.want)
		}
	}
	c := reserveTestClient(func(r *http.Request) (*http.Response, error) {
		return nil, fmt.Errorf("sensitive: %w", context.DeadlineExceeded)
	})
	allow, err := c.CheckCreditReserve(context.Background(), &auth.Auth{UID: "uid", AccessToken: "test"}, 50, "")
	if allow || !errors.Is(err, errReserveUnknown) || ReserveFailureReason(err) != "timeout" || strings.Contains(err.Error(), "sensitive") {
		t.Fatalf("allow=%v reason=%s", allow, ReserveFailureReason(err))
	}
}

func TestReserveEnterpriseEvidence(t *testing.T) {
	const valid = `"limitNum":200,"credit":45`
	for _, tc := range []struct {
		name, envelope, fields, reason string
		allow                          bool
	}{
		{"legacy", "", valid, "", true},
		{"explicit ownership", `"uid":"sample","tenant_id":"team","success":true,`, valid + `,"UserId":"sample","EnterpriseId":"team","ok":true`, "", true},
		{"metadata", `"TraceId":"trace",`, valid + `,"EnterpriseName":"示例","CycleEndTime":""`, "", true},
		{"time", "", valid + `,"cycleEndTime":"2035-01-01 12:00:00"`, "", true},
		{"milliseconds", "", valid + `,"cycleEndTime":"2035-01-01T12:00:00.000"`, "", true},
		{"microseconds", "", valid + `,"cycleEndTime":"2035-01-01T12:00:00.123456"`, "", true},
		{"envelope owner", `"user_id":"other",`, valid, "identity", false},
		{"envelope enterprise", `"tenantId":"other",`, valid, "identity", false},
		{"owner", "", valid + `,"uid":"other"`, "identity", false},
		{"enterprise", "", valid + `,"enterprise_id":"other"`, "identity", false},
		{"tenant", "", valid + `,"enterpriseId":"team","tenant_id":"other"`, "identity", false},
		{"null owner", "", valid + `,"uid":null`, "identity", false},
		{"empty enterprise", "", valid + `,"enterpriseId":""`, "identity", false},
		{"failure", "", valid + `,"success":false`, "unverified", false},
		{"envelope failure", `"success":false,`, valid, "unverified", false},
		{"failure code", "", valid + `,"code":1`, "unverified", false},
		{"failure flag", "", valid + `,"ok":0`, "unverified", false},
		{"error", "", valid + `,"error":"redact this"`, "unverified", false},
		{"two measures", "", valid + `,"used_num":190`, "amount", false},
		{"two quotas", "", valid + `,"limit_num":30`, "amount", false},
		{"two payloads", "", valid + `,"data":{}`, "amount", false},
		{"envelope quota", `"credit":149,`, valid, "amount", false},
		{"personal mix", "", valid + `,"packages":[]`, "amount", false},
		{"past", "", valid + `,"cycleEndTime":"2000-01-01 12:00:00"`, "incomplete", false},
		{"envelope past", `"cycleEndTime":"2000-01-01 12:00:00",`, valid, "incomplete", false},
		{"null expiry", "", valid + `,"cycleEndTime":null`, "incomplete", false},
		{"timestamp", "", valid + `,"cycleEndTime":2192909064`, "incomplete", false},
		{"over limit", "", `"limitNum":200,"credit":201`, "amount", false},
		{"negative zero", "", `"limitNum":200,"credit":-0`, "amount", false},
		{"confusable", "", `"limitNum":200,"credİt":1`, "amount", false},
		{"eight digits", "", `"limitNum":200,"credit":149.99999999`, "amount", false},
		{"six digits", "", `"limitNum":200,"credit":149.999999`, "", true},
		{"at floor", "", `"limitNum":200,"credit":150`, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			c := reserveTestClient(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.URL.Path != reserveEnterprisePath || r.Header.Get("X-User-Id") != "sample" ||
					r.Header.Get("X-Enterprise-Id") != "team" || r.Header.Get("X-Tenant-Id") != "team" {
					t.Fatal("unexpected enterprise lookup")
				}
				return jsonResp(200, `{"code":0,`+tc.envelope+`"data":{`+tc.fields+`}}`), nil
			})
			ok, err := c.CheckCreditReserve(context.Background(), &auth.Auth{UID: "sample", AccessToken: "test", EnterpriseID: "team"}, 50, "")
			if ok != tc.allow || calls != 1 || (err == nil) != (tc.reason == "") {
				t.Fatalf("allow=%v err=%v calls=%d", ok, err, calls)
			}
			if err != nil && (!errors.Is(err, errReserveUnknown) || ReserveFailureReason(err) != tc.reason || err.Error() != errReserveUnknown.Error()) {
				t.Fatalf("unexpected failure %s, want %s", ReserveFailureReason(err), tc.reason)
			}
		})
	}
}
