package upstream

import "testing"

func TestRetryDisabled(t *testing.T) {
	cases := []struct {
		name string
		body string
		want bool
	}{
		{"explicit false", `{"retry_policy":{"retry":false}}`, true},
		{"explicit true", `{"retry_policy":{"retry":true}}`, false},
		{"missing policy", `{"code":11101}`, false},
		{"missing retry field", `{"retry_policy":{}}`, false},
		{"malformed json", `{bad`, false},
		{"wrong type", `{"retry_policy":{"retry":"false"}}`, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := RetryDisabled([]byte(tc.body)); got != tc.want {
				t.Fatalf("RetryDisabled(%s)=%v, want %v", tc.body, got, tc.want)
			}
		})
	}
}
