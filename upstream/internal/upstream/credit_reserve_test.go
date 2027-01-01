package upstream

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"workbuddy2api/internal/auth"
)

// All checks use an in-memory RoundTripper, including tests for the official
// host allowlist. An accidental redirect or an extra lookup fails the test.
func reserveTestClient(rt rtFunc) *Client {
	c := New()
	c.GlobalEnabled = true
	c.HTTP.Transport = rt
	return c
}

func reservePackages(rows string) string {
	return `{"code":0,"data":{"Packages":[` + rows + `]}}`
}

func reservePackage(code, remain string) string {
	return fmt.Sprintf(`{"PackageCode":%q,"CapacityUnit":"credits","CycleTotalCapacity":%[2]s,"CycleUsedCapacity":0,"CycleRemainCapacity":%[2]s}`, code, remain)
}

func reserveModels(rows string) string {
	return `{"code":0,"data":{"models":[` + rows + `]}}`
}

func TestCreditReserveDisabledAndUntrusted(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c := reserveTestClient(func(*http.Request) (*http.Response, error) {
		t.Fatal("disabled, canceled or untrusted check sent a request")
		return nil, nil
	})
	for _, floor := range []int64{0, -1} {
		if ok, err := c.CheckCreditReserve(ctx, nil, floor, ""); !ok || err != nil {
			t.Errorf("floor %d got %t %v", floor, ok, err)
		}
	}
	a := &auth.Auth{AccessToken: "test-token", UID: "test-account"}
	if ok, err := c.CheckCreditReserve(ctx, a, 1, "m"); ok || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled got %t %v", ok, err)
	}
	for _, account := range []*auth.Auth{
		nil, {}, {AccessToken: " "}, {AccessToken: "test"}, {AccessToken: "test", UID: " uid "}, {AccessToken: "test", EnterpriseID: " "},
		{AccessToken: "test", EnterpriseID: "team", Domain: "www.workbuddy.ai"},
		{AccessToken: "test", Domain: "https://elsewhere.invalid"},
		{AccessToken: "test", ProxyName: "missing-proxy-for-reserve-test"},
	} {
		if ok, err := c.CheckCreditReserve(context.Background(), account, 1, "m"); ok || err == nil {
			t.Error("accepted missing credential, mismatched realm or route")
		}
	}
	c.BillingBaseCN = "https://www.codebuddy.cn@elsewhere.invalid"
	if ok, err := c.CheckCreditReserve(context.Background(), a, 1, ""); ok || err == nil {
		t.Error("untrusted billing base accepted")
	}
	a.Domain = "www.workbuddy.ai"
	c.ChatBaseGlobal = "https://www.workbuddy.ai.elsewhere.invalid"
	if ok, err := c.CheckCreditReserve(context.Background(), a, 1, "m"); ok || err == nil {
		t.Error("untrusted catalog base accepted")
	}
}

func TestCreditReservePersonal(t *testing.T) {
	const floor int64 = 50
	high := reservePackage("activity", "100")
	with := func(fields string) string { return strings.TrimSuffix(high, "}") + "," + fields + "}" }
	replace := func(old, value string) string { return strings.Replace(high, old, value, 1) }
	point := strings.Replace(reservePackage("point", "15000"), "credits", "point", 1)
	for _, tt := range []struct {
		name, rows     string
		allow, unknown bool
	}{
		{"strictly above", reservePackage("p", "50.00000001"), true, false},
		{"precise strings", `{"PackageCode":"summary","CycleTotalCapacity":"4485","CycleUsedCapacity":"2156.70999737","CycleRemainCapacity":"2328.29000263","CapacityUnit":"credits"}`, true, false},
		{"equal", reservePackage("p", "50"), false, false},
		{"explicit zero", reservePackage("p", "0"), false, false},
		{"sum exactly", reservePackage("a", "49.7") + "," + reservePackage("b", "0.1") + "," + reservePackage("c", "0.2"), false, false},
		{"sum", reservePackage("a", "49.7") + "," + reservePackage("b", "0.30000001"), true, false},
		{"credits only", point + "," + reservePackage("p", "10"), false, false},
		{"known user", with(`"UserID":"uid","Status":0,"DeductionEndTime":4099766400000`), true, false},
		{"empty", "", false, true},
		{"null row", high + ",null", false, true},
		{"null identity", with(`"uid":null`), false, true},
		{"wrong identity", with(`"uid":"someone-else"`), false, true},
		{"enterprise", with(`"EnterpriseId":"other"`), false, true},
		{"unverified status", with(`"Status":1`), false, true},
		{"ambiguous status", with(`"Status":null`), false, true},
		{"unit conflict", with(`"OriginUnit":"point"`), false, true},
		{"null unit", replace(`"credits"`, "null"), false, true},
		{"unknown unit", replace(`"credits"`, `"unknown"`), false, true},
		{"point only", point, false, true},
		{"missing code", replace(`"PackageCode":"activity",`, ""), false, true},
		{"blank code", replace(`"activity"`, `" "`), false, true},
		{"duplicate package", high + "," + reservePackage("ACTIVITY", "1"), false, true},
		{"duplicate instance", with(`"PackageId":"id"`) + "," + strings.Replace(with(`"PackageId":"id"`), "activity", "second", 1), false, true},
		{"missing one", high + ",{}", false, true},
		{"missing used", replace(`"CycleUsedCapacity":0,`, ""), false, true},
		{"missing total", replace(`"CycleTotalCapacity":100,`, ""), false, true},
		{"missing remain", replace(`,"CycleRemainCapacity":100`, ""), false, true},
		{"null size", replace("100", "null"), false, true},
		{"inconsistent", replace("100", "99"), false, true},
		{"ambiguous amount", with(`"CycleCapacityRemainPrecise":0`), false, true},
		{"negative", reservePackage("p", "-1"), false, true},
		{"negative zero", reservePackage("p", "-0"), false, true},
		{"bad type", reservePackage("p", "true"), false, true},
		{"nonfinite string", reservePackage("p", `"Infinity"`), false, true},
		{"NaN", reservePackage("p", `"NaN"`), false, true},
		{"blank string", reservePackage("p", `""`), false, true},
		{"spaced string", reservePackage("p", `"100 "`), false, true},
		{"exponent", reservePackage("p", "1e5"), false, true},
		{"excess precision", reservePackage("p", "50.000000001"), false, true},
		{"sum overflow", reservePackage("a", "92233720368") + "," + reservePackage("b", "1"), false, true},
		{"value overflow", reservePackage("p", "92233720368.54775808"), false, true},
		{"duplicate key", with(`"cycleRemainCapacity":0`), false, true},
		{"expired", with(`"CycleEndTime":"2001-01-02 15:04:05"`), false, true},
		{"expired milliseconds", with(`"DeductionEndTime":1609459200000`), false, true},
		{"blank expiration", with(`"CycleEndTime":""`), false, true},
		{"invalid expiration", with(`"ExpiredTime":"bad"`), false, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			calls := 0
			c := reserveTestClient(func(r *http.Request) (*http.Response, error) {
				calls++
				payload, err := io.ReadAll(r.Body)
				if r.Method != http.MethodPost || r.URL.String() != defaultBillingBaseCN+"/billing/meter/get-user-resource-summary" ||
					r.Header.Get("Authorization") != "Bearer test-token" || r.Header.Get("X-User-Id") != "uid" ||
					err != nil || string(payload) != "{}" || r.Header.Get("Cache-Control") != "no-cache, no-store" {
					t.Fatal("wrong billing identity, path or payload")
				}
				return jsonResp(200, reservePackages(tt.rows)), nil
			})
			model := ""
			if tt.allow || tt.unknown {
				model = "m" // neither a positive balance nor a lookup error may probe a catalog
			}
			ok, err := c.CheckCreditReserve(context.Background(), &auth.Auth{AccessToken: "test-token", UID: "uid"}, floor, model)
			if ok != tt.allow || (err != nil) != tt.unknown || calls != 1 {
				t.Fatalf("got %t %v (%d calls)", ok, err, calls)
			}
		})
	}
}

func TestCreditReserveCurrentSummary(t *testing.T) {
	// Synthetic personal bill. Row TotalCount is metadata, not page size.
	const pkg = `{"PackageCode":"p","PackageId":"p1","CapacityUnit":"credits","TotalCount":8,
		"CycleTotalCapacity":"3000","CycleUsedCapacity":"25.74","CycleRemainCapacity":"2974.26","CycleFrozenCapacity":"0"}`
	const point = `{"PackageCode":"point","CapacityUnit":"points","CycleTotalCapacity":5000,"CycleUsedCapacity":0,"CycleRemainCapacity":5000}`
	const data = `{"UID":"uid","TotalCredits":"2974.26","CreditGroups":[],"PageNumber":1,"PageSize":5,"TotalCount":2,"Packages":[` + pkg + "," + point + "]}"
	change := func(part, replacement string) string {
		if !strings.Contains(data, part) {
			t.Fatalf("bad test input: %s", part)
		}
		return strings.Replace(data, part, replacement, 1)
	}
	group := func(items string) string { return change("[]", "["+items+"]") }
	linked := func(first, second string) string {
		bill := group(`{"PackageId":"p1","Credits":` + first + `},{"PackageCode":"other","Credits":` + second + `}`)
		return strings.Replace(bill, point, reservePackage("other", "0"), 1)
	}
	for _, tc := range []struct {
		name, data string
		allow      bool
	}{
		{"empty groups", data, true},
		{"aggregate capacity", change(`"2974.26"`, "3000"), true},
		{"groups", group(`{"UserID":"uid","GroupId":1,"TotalCredits":"1000","RemainingCredits":1000},
			{"GroupName":"fixture","TotalCredits":"2000","RemainingCredits":"1974.26"}`), true},
		{"display group", group(`{"CreditType":"fixture","GroupID":0}`), true},
		{"same package", group(`{"Credits":2974.26,"Packages":[` + pkg + `]}`), true},
		{"same reference", group(`{"PackageCode":"p","PackageID":"p1"}`), true},
		{"two references", linked("2974.26", "0"), true},
		{"swapped references", linked("0", "2974.26"), false},
		{"row count zero", change(`"TotalCount":8`, `"TotalCount":0`), true},
		{"row count max", change(`"TotalCount":8`, `"TotalCount":9223372036854775807`), true},
		{"wrong account", change(`"uid"`, `"other"`), false},
		{"wrong layer", change(`"TotalCredits":"2974.26"`, `"CycleFrozenCapacity":0`), false},
		{"wrong package layer", change(`"TotalCount":8`, `"CreditGroups":[]`), false},
		{"page count", change(`"TotalCount":2`, `"TotalCount":8`), false},
		{"no page completion", change(`"TotalCount":2,`, ""), false},
		{"negative count", change(`"TotalCount":8`, `"TotalCount":-1`), false},
		{"negative zero count", change(`"TotalCount":8`, `"TotalCount":-0`), false},
		{"bad count", change(`"TotalCount":8`, `"TotalCount":"8"`), false},
		{"overflowing count", change(`"TotalCount":8`, `"TotalCount":9223372036854775808`), false},
		{"conflicting total", change(`"2974.26"`, "2974.26000001"), false},
		{"rounded total", change(`"2974.26"`, "2974.260000001"), false},
		{"duplicate total", change(`"2974.26"`, `2974.26,"totalcredits":1`), false},
		{"groups alone", `{"Packages":[],"CreditGroups":[{"TotalCredits":"2974.26"}]}`, false},
		{"capacity overflow", change(point, `{"PackageCode":"big","CapacityUnit":"credits","CycleTotalCapacity":92233720368,"CycleUsedCapacity":92233720368,"CycleRemainCapacity":0}`), false},
		{"null expiry", change(`"TotalCount":8`, `"CycleEndTime":null`), false},
		{"bad group type", change("[]", "{}"), false},
		{"empty group", group("{}"), false},
		{"missing identity", group(`{"ok":true,"UID":"uid"}`), false},
		{"wrong group account", group(`{"GroupName":"x","user_id":"other"}`), false},
		{"wrong group tenant", group(`{"GroupName":"x","TenantID":"other"}`), false},
		{"unknown amount", group(`{"Credits":2974.26,"Balance":0}`), false},
		{"group pagination", group(`{"GroupName":"x","HasMore":true}`), false},
		{"group error", group(`{"GroupName":"x","Success":false}`), false},
		{"duplicate group total", group(`{"Credits":3000,"TotalCredits":3000}`), false},
		{"duplicate group remain", group(`{"RemainCredits":2974.26,"AvailableCredits":2974.26}`), false},
		{"wrong group units", group(`{"Name":"fixture","OriginUnit":"point"}`), false},
		{"group amount mismatch", group(`{"UsedCredits":25.74,"FrozenCredits":1}`), false},
		{"group fields mismatch", group(`{"Credits":1000},{"TotalCredits":2000}`), false},
		{"partial group total", group(`{"Credits":3000},{"Type":"missing"}`), false},
		{"wrong group total", group(`{"TotalCredits":"2974.25"}`), false},
		{"wrong group availability", group(`{"AvailableCredits":3000}`), false},
		{"group overflow", group(`{"Credits":92233720368},{"Credits":1}`), false},
		{"wrong group package", group(`{"Packages":[` + strings.Replace(pkg, "25.74", "0", 1) + `]}`), false},
		{"duplicate group package", group(`{"Packages":[` + pkg + `]}, {"PackageCode":"p"}`), false},
		{"wrong package ID", group(`{"PackageCode":"p","PackageId":"other"}`), false},
		{"point package", group(`{"Packages":[` + point + `]}`), false},
		{"combined references", group(`{"Packages":[` + pkg + `],"PackageCode":"p"}`), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			c := reserveTestClient(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.URL.Path != resourceSummaryPath {
					t.Fatalf("unexpected lookup: %s", r.URL.Path)
				}
				return jsonResp(200, `{"code":0,"data":`+tc.data+"}"), nil
			})
			ok, err := c.CheckCreditReserve(context.Background(), &auth.Auth{AccessToken: "test", UID: "uid"}, 50, "deepseek-v4.1-flash")
			if calls != 1 || ok != tc.allow || (tc.allow && err != nil) || (!tc.allow && !errors.Is(err, errReserveUnknown)) {
				t.Fatalf("calls=%d allow=%t err=%v", calls, ok, err)
			}
			if tc.allow {
				if got, err := reserveSummaryBalance([]byte(tc.data), "uid"); err != nil || got != 297426000000 {
					t.Fatalf("unexpected fixed-point balance %d, err=%v", got, err)
				}
			}
		})
	}
}

func TestSummaryFrozenCapacity(t *testing.T) {
	for _, tc := range []struct {
		size, used, remain, frozen string
		want                       int64
	}{
		{"100", "40", "50", "10", 50 * reserveSummaryScale},
		{"100", "40", "60", "10", 50 * reserveSummaryScale},
		{"100", "40", "60", `"9.99999999"`, 50*reserveSummaryScale + 1},
		{"100", "40", "60", "60", 0},
		{"100", "40", "60", "60.00000001", -1},
		{"100", "40", "50", "11", -1},
		{"100", "40", "60", "false", -1},
		{"100", "40", "60", "-1", -1},
		{"100", "40", "60", "0.000000001", -1},
		{"0", "92233720368", "92233720368", "2", -1},
	} {
		data := fmt.Sprintf(`{"Packages":[{"PackageCode":"p","CapacityUnit":"credits","CycleTotalCapacity":%s,
			"CycleUsedCapacity":%s,"CycleRemainCapacity":%s,"CycleFrozenCapacity":%s}]}`, tc.size, tc.used, tc.remain, tc.frozen)
		got, err := reserveSummaryBalance([]byte(data), "uid")
		c := reserveTestClient(func(r *http.Request) (*http.Response, error) {
			return jsonResp(200, `{"code":0,"data":`+data+"}"), nil
		})
		a := &auth.Auth{UID: "uid", AccessToken: "fixture"}
		resp, displayErr := c.personalResources(a, 0)
		ok, checkErr := c.CheckCreditReserve(context.Background(), a, 50, "")
		if ok != (tc.want > 50*reserveSummaryScale) || (checkErr != nil) != (tc.want < 0) {
			t.Errorf("unexpected admission for %+v: ok=%v err=%v", tc, ok, checkErr)
		}
		if tc.want < 0 {
			if !errors.Is(err, errReserveUnknown) || !errors.Is(displayErr, errResourceUnknown) {
				t.Errorf("invalid bill %+v accepted: reserve=%v display=%v", tc, err, displayErr)
			}
		} else if err != nil || got != tc.want || displayErr != nil || resp.summary.remain != tc.want || resp.summary.used != 40*reserveSummaryScale {
			t.Errorf("bill %+v reserve=%d err=%v display=%+v err=%v", tc, got, err, resp, displayErr)
		}
	}
}

func TestCreditReserveFreeRequiresFreshExactChatID(t *testing.T) {
	for _, tt := range []struct {
		name, rows string
		allow      bool
	}{
		{"zero", `{"id":"m","credits":"x0"}`, true},
		{"zero decimal", `{"id":"m","credits":"x0.00"}`, true},
		{"paid", `{"id":"m","credits":"x0.0001"}`, false},
		{"tag", `{"id":"m","tags":["badge:限时免费"]}`, false},
		{"bare number", `{"id":"m","credits":0}`, false},
		{"bare string", `{"id":"m","credits":"0"}`, false},
		{"padding", `{"id":"m","credits":"x0 "}`, false},
		{"suffix", `{"id":"m","credits":"x0.00 credits"}`, false},
		{"case", `{"id":"M","credits":"x0"}`, false},
		{"name", `{"name":"m","credits":"x0"}`, false},
		{"missing state", `{"id":"m","credits":"x0","disabled":null}`, false},
		{"disabled", `{"id":"m","credits":"x0","disabled":true}`, false},
		{"media", `{"id":"m","credits":"x0","tags":["text-to-image"]}`, false},
		{"tiny output", `{"id":"m","credits":"x0","maxOutputTokens":128}`, false},
		{"duplicate model", `{"id":"m","credits":"x0"},{"id":"m","credits":"x0"}`, false},
		{"mixed", `{"id":"m","credits":"x0"},{"id":"m","credits":"x5"}`, false},
		{"duplicate price", `{"id":"m","credits":"x3","credits":"x0"}`, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			calls := 0
			c := reserveTestClient(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.Header.Get("Authorization") != "Bearer test" || r.Header.Get("Cache-Control") == "" {
					t.Fatal("missing identity or freshness requirement")
				}
				switch calls {
				case 1:
					return jsonResp(200, reservePackages(reservePackage("p", "0"))), nil
				case 2:
					if r.Method != http.MethodGet || r.URL.String() != defaultChatBaseCN+v3ConfigPath {
						t.Fatalf("unexpected catalog destination %q", r.URL.Host)
					}
					return jsonResp(200, reserveModels(tt.rows)), nil
				}
				t.Fatal("unexpected extra request")
				return nil, nil
			})
			ok, err := c.CheckCreditReserve(context.Background(), &auth.Auth{AccessToken: "test", UID: "uid"}, math.MaxInt64, "m")
			if ok != tt.allow || (ok && err != nil) || calls != 2 {
				t.Fatalf("got %t %v (%d calls)", ok, err, calls)
			}
		})
	}
}

func TestCreditReserveEnterprise(t *testing.T) {
	for _, tt := range []struct {
		fields         string
		allow, unknown bool
	}{
		{`"limitNum":100,"credit":39.999999`, true, false},
		{`"limitNum":100,"credit":40`, false, false},
		{`"limitNum":100,"credit":90`, false, false},
		{`"limitNum":-1,"credit":0`, false, true},
		{`"limitNum":100,"credit":101`, false, true},
		{`"limitNum":100,"credit":null`, false, true},
		{`"limitNum":100`, false, true},
		{`"limitNum":100,"credit":0,"cycleEndTime":"2001-01-02T15:04:05"`, false, true},
		{`"limitNum":100,"credit":0,"cycleEndTime":null`, false, true},
	} {
		c := reserveTestClient(func(r *http.Request) (*http.Response, error) {
			b, err := io.ReadAll(r.Body)
			if err != nil || string(b) != "{}" || r.URL.String() != defaultBillingBaseCN+reserveEnterprisePath ||
				r.Header.Get("X-Enterprise-Id") != "team" || r.Header.Get("X-Tenant-Id") != "team" {
				t.Fatal("bad enterprise request")
			}
			return jsonResp(200, `{"code":0,"data":{`+tt.fields+`}}`), nil
		})
		ok, err := c.CheckCreditReserve(context.Background(), &auth.Auth{AccessToken: "test", EnterpriseID: "team"}, 60, "")
		if ok != tt.allow || (err != nil) != tt.unknown {
			t.Errorf("%s got %t %v", tt.fields, ok, err)
		}
	}
}

func TestCreditReserveGlobalSummaryAndFreshPrices(t *testing.T) {
	var calls int
	c := reserveTestClient(func(r *http.Request) (*http.Response, error) {
		want := []string{resourceSummaryPath, v3ConfigPath}[calls%2]
		calls++
		if r.URL.String() != defaultGlobalBase+want || r.Header.Get("Authorization") != "Bearer test" {
			t.Fatal("wrong global route or token")
		}
		if want == resourceSummaryPath {
			return jsonResp(200, reservePackages(reservePackage("p", "5"))), nil
		}
		if calls == 2 {
			return jsonResp(200, v3Fixture), nil
		}
		return jsonResp(200, reserveModels(`{"id":"deepseek-v4.1-flash","credits":"x1"}`)), nil
	})
	for _, want := range []bool{true, false} {
		ok, err := c.CheckCreditReserve(context.Background(), &auth.Auth{AccessToken: "test", UID: "uid", Domain: "www.workbuddy.ai"}, 5, "deepseek-v4.1-flash")
		if ok != want || err != nil {
			t.Fatalf("want %t got %t %v", want, ok, err)
		}
	}
	if calls != 4 {
		t.Fatalf("calls %d", calls)
	}
}

func TestCreditReserveRejectsUntrustedResponses(t *testing.T) {
	const secret = "private-response"
	valid := reservePackages(reservePackage("p", "100"))
	for _, tt := range []struct {
		status int
		body   string
	}{
		{0, ""},
		{307, valid},
		{404, valid},
		{429, valid},
		{500, valid},
		{200, `{"code":0,"data":null}`},
		{200, `{"code":7,"msg":"private-response"}`},
		{200, strings.Replace(valid, `"code":0,`, "", 1)},
		{200, strings.Replace(valid, `"code":0`, `"code":7,"code":0`, 1)},
		{200, `{"code":0,"data":{"Response":{"Data":{"Accounts":[{"CapacityRemain":999}]}}}}`},
		{200, strings.Replace(valid, `"code":`, `"UserId":"other","code":`, 1)},
		{200, strings.Replace(valid, `"Packages":`, `"Accounts":[],"Packages":`, 1)},
		{200, strings.Replace(valid, `"Packages":`, `"Uid":"other","Packages":`, 1)},
		{200, strings.Replace(valid, `"Packages":`, `"TotalCount":2,"Packages":`, 1)},
		{200, strings.Replace(valid, `"Packages":`, `"HasMore":true,"Packages":`, 1)},
		{200, strings.Replace(valid, `"Packages":`, `"PageNumber":2,"Packages":`, 1)},
		{200, strings.Replace(valid, `"Packages":`, `"PageSize":0,"Packages":`, 1)},
		{200, strings.Replace(valid, `"Packages":`, `"NextToken":"more","Packages":`, 1)},
		{200, strings.Replace(valid, `"Packages":`, `"PageNumber":1,"PageSize":1,"Packages":`, 1)},
		{200, strings.Replace(valid, `"Packages":`, `"Ok":1,"Packages":`, 1)},
		{200, strings.Replace(valid, `"code":`, `"success":false,"code":`, 1)},
		{200, valid + strings.Repeat(" ", reserveMaxBody)},
		{200, valid + secret},
	} {
		calls := 0
		c := reserveTestClient(func(r *http.Request) (*http.Response, error) {
			calls++
			if tt.status == 0 {
				return nil, errors.New(secret)
			}
			resp := jsonResp(tt.status, tt.body)
			resp.Header.Set("Location", "https://elsewhere.invalid/"+secret)
			return resp, nil
		})
		ok, err := c.CheckCreditReserve(context.Background(), &auth.Auth{AccessToken: secret, UID: "uid", Domain: "workbuddy.ai"}, 50, "m")
		if ok || err == nil || strings.Contains(err.Error(), secret) || calls != 1 {
			t.Fatalf("status %d got %t %v (%d calls)", tt.status, ok, err, calls)
		}
	}
}

func TestCreditReserveCancellationAndTokenChange(t *testing.T) {
	for _, stage := range []string{"billing", "catalog", "changed", "account"} {
		t.Run(stage, func(t *testing.T) {
			a := &auth.Auth{AccessToken: "initial", UID: "uid"}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0
			c := reserveTestClient(func(r *http.Request) (*http.Response, error) {
				calls++
				if deadline, ok := r.Context().Deadline(); !ok || time.Until(deadline) > 5*time.Second {
					t.Fatal("missing deadline")
				}
				if stage == "changed" {
					a.Lock()
					a.AccessToken = "different"
					a.Unlock()
				} else if stage == "account" {
					a.UID = "other"
					return jsonResp(200, reservePackages(reservePackage("p", "500"))), nil
				} else if stage == "billing" || r.URL.Path == v3ConfigPath {
					cancel()
					if r.Context().Err() == nil {
						t.Fatal("lost cancellation")
					}
					return nil, r.Context().Err()
				}
				return jsonResp(200, reservePackages(reservePackage("p", "0"))), nil
			})
			ok, err := c.CheckCreditReserve(ctx, a, 1, "m")
			if ok || err == nil || (stage == "billing" || stage == "catalog") && !errors.Is(err, context.Canceled) ||
				stage == "catalog" && calls != 2 || stage != "catalog" && calls != 1 {
				t.Fatalf("got %t %v (%d calls)", ok, err, calls)
			}
		})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	c := reserveTestClient(func(r *http.Request) (*http.Response, error) {
		<-r.Context().Done()
		return nil, r.Context().Err()
	})
	if ok, err := c.CheckCreditReserve(ctx, &auth.Auth{AccessToken: "test", UID: "uid"}, 1, "m"); ok || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("deadline got %t %v", ok, err)
	}
}

func TestCreditReserveConcurrentAccounts(t *testing.T) {
	c := reserveTestClient(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != v3ConfigPath {
			return jsonResp(200, reservePackages(reservePackage("p", "1"))), nil
		}
		price := "x1"
		if r.Header.Get("Authorization") == "Bearer free" && r.URL.Host == "copilot.tencent.com" {
			price = "x0"
		}
		return jsonResp(200, reserveModels(fmt.Sprintf(`{"id":"m","credits":%q}`, price))), nil
	})
	accounts := []*auth.Auth{{UID: "free", AccessToken: "free"}, {UID: "paid", AccessToken: "paid"}, {UID: "free", AccessToken: "free", Domain: "workbuddy.ai"}}
	var wg sync.WaitGroup
	for i := 0; i < 48; i++ {
		wg.Add(1)
		go func(a *auth.Auth) {
			defer wg.Done()
			ok, err := c.CheckCreditReserve(context.Background(), a, 1, "m")
			if ok != (a == accounts[0]) || err != nil {
				t.Errorf("cross-account decision got %t %v", ok, err)
			}
		}(accounts[i%len(accounts)])
	}
	wg.Wait()
}

func TestCreditReserveRejectsStaleAndFailedCatalog(t *testing.T) {
	for _, status := range []int{200, 302, 404, 500} {
		calls := 0
		c := reserveTestClient(func(r *http.Request) (*http.Response, error) {
			calls++
			if calls == 1 {
				return jsonResp(200, `{"code":0,"data":{"limitNum":200,"credit":200}}`), nil
			}
			if r.URL.Path != v3ConfigPath || r.Header.Get("X-Enterprise-Id") != "team" || r.Header.Get("X-Tenant-Id") != "team" {
				t.Fatal("wrong enterprise catalog")
			}
			resp := jsonResp(status, reserveModels(`{"id":"m","credits":"x0"}`))
			resp.Header.Set("Age", "10")
			resp.Header.Set("Location", "https://elsewhere.invalid")
			return resp, nil
		})
		ok, err := c.CheckCreditReserve(context.Background(), &auth.Auth{AccessToken: "test", EnterpriseID: "team"}, 50, "m")
		if ok || err == nil || calls != 2 {
			t.Errorf("catalog status %d got %t %v (%d calls)", status, ok, err, calls)
		}
	}
}
