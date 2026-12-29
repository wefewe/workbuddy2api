package upstream

import "testing"

func TestNonChatModelAndGenerationKind(t *testing.T) {
	cases := []struct {
		name     string
		id       string
		maxOut   int64
		tags     []string
		nonChat  bool
		kindWant string
	}{
		{"出图", "hunyuan-image-alpha", 0, []string{"text-to-image"}, true, "image"},
		{"改图", "hunyuan-image-alpha-edit", 0, []string{"image-to-image"}, true, "image"},
		{"出视频", "seedance-2.5", 0, []string{"text-to-video", "image-to-video"}, true, "video"},
		{"改视频（大写/空白容错）", "x", 0, []string{" Text-To-Video "}, true, "video"},
		{"普通对话模型", "glm-5.2", 32000, []string{"craft"}, false, ""},
		{"craft + 视频标签仍算出视频", "y", 32000, []string{"craft", "text-to-video"}, true, "video"},
		{"前缀过滤仍生效", "codewise-jump", 0, nil, true, ""},
		{"tiny 输出仍过滤", "z", 256, nil, true, ""},
	}
	for _, c := range cases {
		if got := nonChatModel(c.id, c.maxOut, c.tags); got != c.nonChat {
			t.Errorf("%s: nonChatModel=%v want %v", c.name, got, c.nonChat)
		}
		if got := generationKind(c.tags); got != c.kindWant {
			t.Errorf("%s: generationKind=%q want %q", c.name, got, c.kindWant)
		}
	}
}

func TestStashGenerationModelsMergesPerID(t *testing.T) {
	c := &Client{}
	c.stashGenerationModels("global", []ModelInfo{
		{ID: "hy-image-3.5", Tags: []string{"text-to-image"}},
	})
	c.stashGenerationModels("global", []ModelInfo{
		{ID: "hunyuan-image-alpha", Tags: []string{"text-to-image"}},
		{ID: "seedance-2.5", Tags: []string{"text-to-video", "image-to-video"}},
		{ID: "glm-5.2", Tags: []string{"craft"}},
	})
	got := c.GenerationModels("global")
	if len(got) != 2 {
		t.Fatalf("global 留存应合并成 2 条（窄目录不能顶掉宽目录；hunyuan 无本域路由须剔除），实际 %d：%+v", len(got), got)
	}
	kinds := map[string]string{}
	for _, m := range got {
		kinds[m.ID] = m.GenerationKind
	}
	if kinds["hy-image-3.5"] != "image" || kinds["seedance-2.5"] != "video" {
		t.Fatalf("kind 标记不对：%+v", kinds)
	}
	if _, bad := kinds["hunyuan-image-alpha"]; bad {
		t.Fatalf("国际侧无路由的 hunyuan-image-alpha 不得出现在 global 列表：%+v", got)
	}
	again := c.GenerationModels("global")
	for i := range got {
		if got[i].ID != again[i].ID {
			t.Fatalf("留存顺序不稳定：%v vs %v", got, again)
		}
	}
}

func TestGenerationModelsRouteFilter(t *testing.T) {
	c := &Client{}
	for _, realm := range []string{"cn", "global"} {
		c.stashGenerationModels(realm, []ModelInfo{
			{ID: "hunyuan-image-alpha", Tags: []string{"text-to-image"}},
			{ID: "hy-image-3.5", Tags: []string{"text-to-image"}},
			{ID: "gpt-image-2.5-sunburst", Tags: []string{"text-to-image"}},
			{ID: "brand-new-image-v9", Tags: []string{"text-to-image"}},
		})
	}
	ids := func(realm string) map[string]bool {
		out := map[string]bool{}
		for _, m := range c.GenerationModels(realm) {
			out[m.ID] = true
		}
		return out
	}
	cn, gl := ids("cn"), ids("global")
	if !cn["hunyuan-image-alpha"] || cn["hy-image-3.5"] || cn["gpt-image-2.5-sunburst"] {
		t.Fatalf("cn 列表应含 hunyuan、不含 hy-image-3.5 与已下架的 sunburst：%v", cn)
	}
	if !gl["hy-image-3.5"] || gl["hunyuan-image-alpha"] || gl["gpt-image-2.5-sunburst"] {
		t.Fatalf("global 列表应含 hy-image-3.5、不含 hunyuan 与 sunburst：%v", gl)
	}
	if !cn["brand-new-image-v9"] || !gl["brand-new-image-v9"] {
		t.Fatalf("未实测的模型应照旧列出：cn=%v global=%v", cn, gl)
	}
}
