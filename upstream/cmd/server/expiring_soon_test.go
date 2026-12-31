package main

import (
	"testing"
	"time"
)

func TestExpiringSoonExplicitEmptyDisables(t *testing.T) {
	t.Setenv("WB2A_EXPIRING_SOON", "")
	for _, tc := range []struct {
		raw  string
		want time.Duration
	}{
		{`{}`, 168 * time.Hour},
		{`{"pool":{}}`, 168 * time.Hour},
		{`{"pool":{"expiring_soon":""}}`, 0},
		{`{"pool":{"expiring_soon":"0"}}`, 0},
		{`{"pool":{"expiring_soon":"-1h"}}`, 0},
		{`{"pool":{"expiring_soon":"72h"}}`, 72 * time.Hour},
	} {
		cfg, err := decodeConfig([]byte(tc.raw))
		if err != nil {
			t.Fatalf("decode %s: %v", tc.raw, err)
		}
		if cfg.ExpiringSoonDur != tc.want {
			t.Errorf("decode %s: want %v, got %v", tc.raw, tc.want, cfg.ExpiringSoonDur)
		}
	}
	if _, err := decodeConfig([]byte(`{"pool":{"expiring_soon":"7d"}}`)); err == nil {
		t.Fatal("accepted invalid duration")
	}
	t.Setenv("WB2A_EXPIRING_SOON", "1h")
	cfg, err := decodeConfig([]byte(`{"pool":{"expiring_soon":""}}`))
	if err != nil || cfg.ExpiringSoonDur != time.Hour {
		t.Fatalf("environment override lost, err=%v", err)
	}
}

func TestExpiringFirstIsStrictlyOptIn(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want bool
	}{
		{`{}`, false},
		{`{"pool":{"single_account":true}}`, false},
		{`{"pool":{"single_account":false,"expiring_first":true}}`, true},
		{`{"pool":{"expiring_first":false}}`, false},
	} {
		cfg, err := decodeConfig([]byte(tc.raw))
		if err != nil || cfg.Pool.ExpiringFirst != tc.want {
			t.Errorf("decode %s, want expiring_first=%t, err=%v", tc.raw, tc.want, err)
		}
	}
	for _, raw := range []string{
		`{"pool":{"expiring_first":null}}`,
		`{"pool":{"expiring_first":0}}`,
		`{"pool":{"expiring_first":"true"}}`,
		`{"pool":{"expiring_first":false,"EXPIRING_FIRST":true}}`,
	} {
		if _, err := decodeConfig([]byte(raw)); err == nil {
			t.Errorf("accepted ambiguous config %s", raw)
		}
	}
}
