package upstream

import (
	"encoding/json"
	"testing"
)

func TestChatToolChoiceNarrowing(t *testing.T) {
	const fields = `"tools":[{"type":"function","function":{"name":"write"}},
		{"type":"function","function":{"name":"read","parameters":{"enum":["A","B"]}}}],
		"functions":[{"name":"write"}],"function_call":{"name":"write"},"parallel_tool_calls":true`
	for _, test := range []struct {
		label, choice, mode string
		serial              bool
	}{
		{"nested", `{"type":"allowed_tools","allowed_tools":{"mode":"required","tools":[{"type":"function","function":{"name":"read"}}]}}`, "required", false},
		{"flat", `{"type":"allowed_tools","mode":"auto","tools":[{"type":"function","name":"read"}],"disable_parallel_tool_use":true}`, "auto", true},
		{"defaultMode", `{"type":"allowed_tools","tools":[{"type":"function","name":"read"}]}`, "auto", false},
		{"none", `{"type":"none"}`, "", false},
		{"string", `"none"`, "", false},
	} {
		t.Run(test.label, func(t *testing.T) {
			body := []byte(`{"tool_choice":` + test.choice + `,` + fields + `}`)
			out := PrepareBodyOpt(body, false)
			var got map[string]any
			if err := json.Unmarshal(out, &got); err != nil {
				t.Fatal(err)
			}
			for _, key := range []string{"functions", "function_call"} {
				if _, exists := got[key]; exists {
					t.Fatalf("legacy declaration %s survived: %s", key, out)
				}
			}
			if test.mode == "" {
				for _, key := range []string{"tools", "tool_choice"} {
					if _, exists := got[key]; exists {
						t.Fatalf("%s survived none: %s", key, out)
					}
				}
				return
			}
			if got["tool_choice"] != test.mode || got["parallel_tool_calls"] != !test.serial {
				t.Fatalf("wrong choice or concurrency: %s", out)
			}
			tools, _ := got["tools"].([]any)
			if len(tools) != 1 {
				t.Fatalf("wrong tools: %s", out)
			}
			fn := tools[0].(map[string]any)["function"].(map[string]any)
			if fn["name"] != "read" || fn["parameters"].(map[string]any)["type"] != "string" {
				t.Fatalf("allowed function or schema lost: %s", out)
			}
			if again := PrepareBodyOpt(out, false); string(again) != string(out) {
				t.Fatalf("second pass changed restricted tools: %s", again)
			}
		})
	}
}

func TestChatToolChoiceNamedAndRequired(t *testing.T) {
	for choice, want := range map[string]string{
		`{"type":"tool","name":"read","disable_parallel_tool_use":true}`: "read",
		`{"type":"function","name":"read"}`:                              "read",
		`{"type":"function","function":{"name":"read"}}`:                 "read",
		`{"type":"any"}`:      "required",
		`{"type":"required"}`: "required",
		`"read"`:              "read",
	} {
		body := []byte(`{"tool_choice":` + choice + `,"tools":[{"type":"function","function":{"name":"read"}}],"parallel_tool_calls":false}`)
		var out map[string]any
		if err := json.Unmarshal(PrepareBodyOpt(body, true), &out); err != nil || out["tool_choice"] != want || out["parallel_tool_calls"] != false {
			t.Errorf("choice %s: %v %v", choice, out, err)
		}
	}
}
