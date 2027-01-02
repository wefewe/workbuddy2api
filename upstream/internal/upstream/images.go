// images.go 文生图 / 图生图：POST {chatBase}/v2/images/generations 与 /v2/images/edits。
//
// 上游回程已是 OpenAI 形状 {created,data:[{url}],usage{...,credit}}；网关只拆信封，
// 不转存字节。模型按 tags 从对话列表剔除，并通过 GenerationModels 单独暴露。
package upstream

import (
	"context"
	"encoding/json"
	"net/http"
	"sort"
	"time"

	"workbuddy2api/internal/auth"
)

const (
	imagesPath = "/v2/images/generations"
	editsPath  = "/v2/images/edits"
)

// ImageGenerations 文生图，返回上游 data 对象（OpenAI 形状，可直接透出）。
func (c *Client) ImageGenerations(a *auth.Auth, body any) (json.RawMessage, error) {
	return c.ImageGenerationsContext(context.Background(), a, body)
}

func (c *Client) ImageGenerationsContext(ctx context.Context, a *auth.Auth, body any) (json.RawMessage, error) {
	return c.growthJSONContextClass(ctx, a, trafficInference, http.MethodPost, imagesPath, body)
}

// ImageEdits 图生图（image 为 data URL 数组），同样返回 OpenAI 形状的 data。
func (c *Client) ImageEdits(a *auth.Auth, body any) (json.RawMessage, error) {
	return c.ImageEditsContext(context.Background(), a, body)
}

func (c *Client) ImageEditsContext(ctx context.Context, a *auth.Auth, body any) (json.RawMessage, error) {
	return c.growthJSONContextClass(ctx, a, trafficInference, http.MethodPost, editsPath, body)
}

// ImageChargeAgg 出图实扣按「尺寸 × 画质」分档的聚合。
// 不同模型/域的计费口径可能不同，不能用混算均值替代分档观测。
type ImageChargeAgg struct {
	Realm   string `json:"realm"`
	Model   string `json:"model"`
	Size    string `json:"size,omitempty"`
	Quality string `json:"quality,omitempty"`
	// Samples 该档累计次数；Credits 累计实扣；Avg 平均每次请求实扣。
	Samples int     `json:"samples"`
	Credits float64 `json:"credits"`
	Avg     float64 `json:"avg"`
	// Last 最近一次的实扣与输出图像 token（反推单价用）。
	Last       float64 `json:"last"`
	LastTokens int64   `json:"last_output_image_tokens,omitempty"`
	// LastCoefficient 上游给出的倍率值，仅展示，不用于重算价格。
	LastCoefficient float64 `json:"last_output_image_coefficient,omitempty"`
	LastAt          string  `json:"last_at,omitempty"`
}

func imageChargeKey(realm, model, size, quality string) string {
	if size == "" {
		size = "-"
	}
	if quality == "" {
		quality = "-"
	}
	return realm + ":" + model + "@" + size + "/" + quality
}

// RecordImageCharge 记录一次出图实扣。只在 credit > 0 时记录，不编造缺失用量。
func (c *Client) RecordImageCharge(realm, model, size, quality string, credit float64, tokens int64, coefficient float64) {
	if c == nil || model == "" || credit <= 0 {
		return
	}
	key := imageChargeKey(realm, model, size, quality)
	c.imageChargeMu.Lock()
	defer c.imageChargeMu.Unlock()
	if c.imageCharges == nil {
		c.imageCharges = make(map[string]ImageChargeAgg)
	}
	agg := c.imageCharges[key]
	agg.Realm, agg.Model = realm, model
	if size != "" {
		agg.Size = size
	}
	if quality != "" {
		agg.Quality = quality
	}
	agg.Samples++
	agg.Credits += credit
	agg.Avg = agg.Credits / float64(agg.Samples)
	agg.Last = credit
	if tokens > 0 {
		agg.LastTokens = tokens
	}
	if coefficient > 0 {
		agg.LastCoefficient = coefficient
	}
	agg.LastAt = time.Now().Format(time.RFC3339)
	c.imageCharges[key] = agg
}

// ImageCharges 返回某域某模型的全部分档（样本多的在前）。内存态，重启清零。
func (c *Client) ImageCharges(realm, model string) []ImageChargeAgg {
	if c == nil {
		return nil
	}
	c.imageChargeMu.Lock()
	defer c.imageChargeMu.Unlock()
	out := make([]ImageChargeAgg, 0, 4)
	for _, agg := range c.imageCharges {
		if agg.Realm == realm && agg.Model == model {
			out = append(out, agg)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Samples != out[j].Samples {
			return out[i].Samples > out[j].Samples
		}
		return out[i].Avg > out[j].Avg
	})
	return out
}

// stashGenerationModels 从目录解析结果里留存媒体生成模型。按 ID 合并而非覆盖，
// 避免多路目录探测的返回顺序决定最终名单。
func (c *Client) stashGenerationModels(realm string, entries []ModelInfo) {
	media := make([]ModelInfo, 0, len(entries))
	for _, m := range entries {
		if kind := generationKind(m.Tags); kind != "" {
			m.GenerationKind = kind
			media = append(media, m)
		}
	}
	if len(media) == 0 {
		return
	}
	c.imageMu.Lock()
	defer c.imageMu.Unlock()
	if c.imageModels == nil {
		c.imageModels = map[string][]ModelInfo{}
	}
	merged := map[string]ModelInfo{}
	for _, m := range c.imageModels[realm] {
		merged[m.ID] = m
	}
	for _, m := range media {
		merged[m.ID] = m
	}
	c.imageModels[realm] = sortedInfos(merged)
}

func sortedInfos(byID map[string]ModelInfo) []ModelInfo {
	ids := make([]string, 0, len(byID))
	for id := range byID {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]ModelInfo, 0, len(ids))
	for _, id := range ids {
		out = append(out, byID[id])
	}
	return out
}

// imageRouteRealm 只写实测过的「图像模型 → 有路由的域」。未知模型不猜，照常列出。
var imageRouteRealm = map[string]string{
	"hunyuan-image-alpha":      "cn",
	"hunyuan-image-alpha-edit": "cn",
	"hy-image-3.5":             "global",
}

// imageDeadModels 上游已下架、两域都没有路由的出图模型。
var imageDeadModels = map[string]bool{
	"gpt-image-2.5-sunburst": true,
}

// GenerationModels 返回最近一次目录解析留存的出图/出视频模型。
// 媒体模型已从对话列表剔除；这里按 image/video 类型单独供 /v1/models 使用。
func (c *Client) GenerationModels(realm string) []ModelInfo {
	if c == nil {
		return nil
	}
	c.imageMu.Lock()
	defer c.imageMu.Unlock()
	src := c.imageModels[realm]
	out := make([]ModelInfo, 0, len(src))
	for _, m := range src {
		if m.GenerationKind == "video" {
			if videoDeadModels[m.ID] {
				continue
			}
			if r, known := videoRouteRealm[m.ID]; known && r != realm {
				continue
			}
			out = append(out, m)
			continue
		}
		if imageDeadModels[m.ID] {
			continue
		}
		if r, known := imageRouteRealm[m.ID]; known && r != realm {
			continue
		}
		out = append(out, m)
	}
	return out
}
