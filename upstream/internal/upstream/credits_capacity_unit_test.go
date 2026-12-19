package upstream

import (
	"net/http"
	"testing"

	"workbuddy2api/internal/auth"
)

// issue #534：CapacityUnit=point 的资源点包不能计入对话积分。
func TestResourceIgnoresPointPackages(t *testing.T) {
	c := testClient(func(r *http.Request) (*http.Response, error) {
		return mkDetailedResp(
			`{"PackageName":"基础","CapacityUnit":"credits","OriginUnit":"credits","CycleCapacitySize":500,"CycleCapacityRemain":500},` +
				`{"PackageName":"Buddy AI体验版资源点包","CapacityUnit":"point","OriginUnit":"point","CycleCapacitySize":15000,"CycleCapacityRemain":15000},` +
				`{"PackageName":"奖励","CapacityUnit":"credits","OriginUnit":"credits","CycleCapacitySize":1500,"CycleCapacityRemain":1500},` +
				`{"PackageName":"赠送","CapacityUnit":"credits","OriginUnit":"credits","CycleCapacitySize":100,"CycleCapacityRemain":100}`), nil
	})
	a := &auth.Auth{AccessToken: "at", UID: "u1"}
	remain, used, size, packs, err := c.ResourceSummary(a)
	if err != nil {
		t.Fatalf("ResourceSummary: %v", err)
	}
	if remain != 2100 {
		t.Errorf("remain=%d want 2100 (point 包不计入)", remain)
	}
	if size != 2100 || used != 0 {
		t.Errorf("size/used=%d/%d want 2100/0", size, used)
	}
	if packs != 3 {
		t.Errorf("packs=%d want 3", packs)
	}
	r2, buckets, err := c.UserResourceDetailed(a, 0)
	if err != nil {
		t.Fatalf("UserResourceDetailed: %v", err)
	}
	if r2 != 2100 || buckets.Stable != 2100 {
		t.Errorf("detailed remain=%d stable=%d want 2100/2100", r2, buckets.Stable)
	}
}

// 字段缺失时按 credits 兼容旧响应。
func TestResourceMissingUnitStillCounted(t *testing.T) {
	c := testClient(func(r *http.Request) (*http.Response, error) {
		return mkDetailedResp(
			`{"PackageName":"旧包","CycleCapacitySize":100,"CycleCapacityRemain":42}`), nil
	})
	remain, _, _, packs, err := c.ResourceSummary(&auth.Auth{AccessToken: "at"})
	if err != nil {
		t.Fatalf("ResourceSummary: %v", err)
	}
	if remain != 42 || packs != 1 {
		t.Errorf("remain=%d packs=%d want 42/1", remain, packs)
	}
}

// 国际版 Bonus Pack 返回单数 "credit"，必须计入对话积分。
func TestResourceCountsSingularCreditPackages(t *testing.T) {
	c := testClient(func(r *http.Request) (*http.Response, error) {
		return mkDetailedResp(
			`{"PackageName":"Free Plan Subscription","CapacityUnit":"credits","OriginUnit":"credits","CycleCapacitySize":100,"CycleCapacityRemain":100},` +
				`{"PackageName":"Bonus Pack","CapacityUnit":"credit","OriginUnit":"credit","CycleCapacitySize":30,"CycleCapacityRemain":30}`), nil
	})
	a := &auth.Auth{AccessToken: "at", UID: "u1"}
	remain, _, _, packs, err := c.ResourceSummary(a)
	if err != nil {
		t.Fatalf("ResourceSummary: %v", err)
	}
	if remain != 130 || packs != 2 {
		t.Errorf("remain=%d packs=%d want 130/2", remain, packs)
	}
}
