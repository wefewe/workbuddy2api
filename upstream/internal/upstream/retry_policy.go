package upstream

import "encoding/json"

// RetryDisabled 判断上游错误体是否显式要求不得重试。只有显式 JSON false 才是
// 权威信号；字段缺失、JSON 畸形或类型不符时，保留调用方既有重试/轮转行为。
func RetryDisabled(body []byte) bool {
	var parsed struct {
		RetryPolicy struct {
			Retry *bool `json:"retry"`
		} `json:"retry_policy"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return false
	}
	return parsed.RetryPolicy.Retry != nil && !*parsed.RetryPolicy.Retry
}
