package auth

import (
	"encoding/json"
	"math"
	"strconv"
	"strings"
	"testing"
)

func TestPriorityStringOverflow(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want int
	}{
		{"  +10 ", 10}, {"-1000", MinPriority}, {"1000", MaxPriority},
		{strconv.Itoa(math.MaxInt), math.MaxInt}, {strconv.Itoa(math.MinInt), math.MinInt},
		{"9223372036854775808", 0}, {"-9223372036854775809", 0}, {"18446744073709551617", 0},
		{strings.Repeat("9", 4096), 0}, {strings.Repeat("0", 4096) + "1", 0},
		{"+", 0}, {"1.25", 0}, {"0x10", 0},
	} {
		p := authPriority(77)
		raw, _ := json.Marshal(tc.raw)
		if err := json.Unmarshal(raw, &p); err != nil || int(p) != tc.want {
			t.Errorf("priority length=%d: got %d want %d, err=%v", len(tc.raw), p, tc.want, err)
		}
	}
}
