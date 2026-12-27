package pool

import (
	"testing"

	"workbuddy2api/internal/auth"
)

func TestNoteMediaCostRecordsWithoutTextTokens(t *testing.T) {
	p := New("")
	p.Add(&auth.Auth{UID: "u1", AccessToken: "at", ExpiresAt: 9999999999})
	p.SetCredits("u1", 100)
	p.NoteMediaCost("u1", "hy-image-3.5", 0.27, 0)
	p.NoteMediaCost("u1", "hy-image-3.5", 0.27, 0)
	st, ok := p.Status("u1")
	if !ok || len(st.ModelCosts) != 1 {
		t.Fatalf("媒体实扣应进入 ModelCosts：%+v ok=%v", st.ModelCosts, ok)
	}
	mc := st.ModelCosts[0]
	if mc.Samples != 2 || mc.CostPerReq != 0.27 {
		t.Fatalf("媒体成本=%+v want samples=2 cost_per_req=0.27", mc)
	}
	if st.Credits != 100 { // 0.27 四舍五入为 0，不扣余额
		t.Fatalf("小额媒体扣费余额=%d want 100", st.Credits)
	}
	p.NoteMediaCost("u1", "minimax-video-h3", 57.14, 0)
	st2, _ := p.Status("u1")
	if len(st2.ModelCosts) != 2 || st2.Credits != 43 {
		t.Fatalf("视频实扣应记账并扣余额：%+v", st2)
	}
}
