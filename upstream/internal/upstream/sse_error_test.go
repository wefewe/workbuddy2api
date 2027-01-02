package upstream

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

func requireSSEError(t *testing.T, err error) *Error {
	t.Helper()
	var ue *Error
	if !errors.As(err, &ue) || ue.Status != 200 || ue.Kind == ErrNone {
		t.Fatalf("expected a classified upstream error inside HTTP 200, got %v", err)
	}
	return ue
}

func TestSSESessionFailure(t *testing.T) {
	const frame = `{"error":{"code":12153,"message":"session expired","token":"private-value","requestId":"private-trace"}}`
	for name, wire := range map[string]string{
		"first":         "data: " + frame + "\n\n",
		"after partial": "data: {\"choices\":[{\"delta\":{\"content\":\"hello\"}}]}\n\ndata: " + frame + "\n\n",
		"no space":      ": ping\r\n\r\ndata:" + frame + "\r\n\r\n",
		"multiline":     "event: error\ndata: {\"error\":\ndata: {\"code\":\"12153\",\"message\":\"private-value\"}}\n\n",
		"bare envelope": "data: {\"code\":12153,\"msg\":\"private-value\"}\n\n",
		"raw 2xx":       frame + "\n",
		"typed error":   "data: {\"type\":\"error\",\"message\":\"offline user session not found private-value\"}\n\n",
		"error code":    "data: {\"errCode\":\"12153\",\"msg\":\"private-value\",\"choices\":[]}\n\n",
		"errorCode":     "data: {\"errorCode\":12153,\"msg\":\"private-value\",\"choices\":[]}\n\n",
		"named event":   "event: error\ndata: {\"code\":12153,\"message\":\"private-value\"}\n\n",
	} {
		t.Run(name, func(t *testing.T) {
			raw := wire + "data: {\"choices\":[{\"delta\":{\"content\":\"after-error\"}}]}\n\ndata: [DONE]\n\n"
			resp, err := Aggregate(strings.NewReader(raw))
			if ue := requireSSEError(t, err); ue.Kind != ErrSessionDead || resp != nil || strings.Contains(err.Error(), "private-") {
				t.Fatalf("aggregate returned %v, %v", resp, err)
			}

			rec := httptest.NewRecorder()
			var hintPayload string
			err = StreamHint(rec, strings.NewReader(raw), func(payload string) string {
				hintPayload = payload
				return "re-login required"
			})
			if ue := requireSSEError(t, err); ue.Kind != ErrSessionDead {
				t.Fatalf("kind = %s", ue.Kind)
			}
			body := rec.Body.String()
			if strings.Contains(body+hintPayload+err.Error(), "private-") || strings.Contains(body, "after-error") {
				t.Fatalf("leaked sensitive fields or forwarded frames after failure: %q %q %v", body, hintPayload, err)
			}
			if strings.Count(body, "data: [DONE]") != 1 || strings.Count(body, "\"error\":") != 1 ||
				!strings.HasSuffix(body, "data: [DONE]\n\n") || !strings.Contains(body, "\"code\":\"session_dead\"") ||
				!strings.Contains(body, "\"gateway_hint\":\"re-login required\"") {
				t.Fatalf("bad termination: %q", body)
			}
			if name == "after partial" && strings.Count(body, "hello") != 1 {
				t.Fatalf("content repeated or lost: %q", body)
			}
		})
	}
}

func TestSSENormalChoicesNeverClassified(t *testing.T) {
	const content = `{"error":{"code":12153,"message":"session expired"}}`
	obj := map[string]any{"error": nil, "code": 0, "choices": []any{map[string]any{
		"delta": map[string]any{"content": content, "tool_calls": []any{map[string]any{
			"function": map[string]any{"name": "echo", "arguments": content},
		}}},
		"finish_reason": "tool_calls",
	}}}
	b, _ := json.Marshal(obj)
	raw := "data:" + string(b) + "\r\n\r\ndata:[DONE]\r\n\r\n"
	wantContent(t, raw, content)
	rec := httptest.NewRecorder()
	err := StreamHint(rec, strings.NewReader(raw), func(string) string {
		t.Fatal("hint invoked for normal frame")
		return ""
	})
	if err != nil || strings.Count(rec.Body.String(), "12153") != 2 || strings.Contains(rec.Body.String(), "\"error\":") {
		t.Fatalf("normal choices altered: %q %v", rec.Body, err)
	}
}

func TestSSEExplicitErrorSignals(t *testing.T) {
	for _, tc := range []struct {
		input string
		kind  ErrKind
	}{
		{`{"error":{"code":"invalid_token","message":"Token revoked. Bearer private-value"}}`, ErrTokenRevoked},
		{`{"error":{"code":"token_expired","message":"private-value"}}`, ErrTokenExpired},
		{`{"error":{"message":"账号访问受限 private-value","code":11140}}`, ErrAccountRestricted},
		{`{"error":{"code":"invalid_token","message":"private-value"}}`, ErrAuthRejected},
		{`{"error":{"code":6004,"message":"rate limited","retry_after":301,"accessToken":"private-value"}}`, ErrSoftRate},
		{`{"error":{"code":"429","retry_after":301}}`, ErrSoftRate},
		{`{"error":{"code":"6020"}}`, ErrUpstreamQueue},
		{`{"error":{"code":14018}}`, ErrHardCredit},
		{`{"error":{"errCode":14018,"msg":"Credits exhausted"}}`, ErrHardCredit},
		{`{"errCode":6020,"msg":"queue.waiting.title"}`, ErrUpstreamQueue},
		{`{"errorCode":14018,"msg":"Credits exhausted"}`, ErrHardCredit},
		{`{"error":{"errorCode":6004,"message":"rate limited","retry_after":301}}`, ErrSoftRate},
	} {
		t.Run(tc.kind.String(), func(t *testing.T) {
			// 无换行、无 DONE，错误本身就是终止信号。
			raw := "data: " + tc.input
			rec := httptest.NewRecorder()
			err := Stream(rec, iotest.OneByteReader(strings.NewReader(raw)))
			_, aggErr := Aggregate(strings.NewReader(raw))
			for _, got := range []error{err, aggErr} {
				ue := requireSSEError(t, got)
				if ue.Kind != tc.kind || strings.Contains(got.Error()+rec.Body.String(), "private-value") {
					t.Fatalf("kind = %s / %v / %q", ue.Kind, got, rec.Body)
				}
				if tc.kind == ErrSoftRate && ue.RetryAfter != 301*time.Second {
					t.Fatalf("retry delay = %v", ue.RetryAfter)
				}
			}
			if strings.Count(rec.Body.String(), "[DONE]") != 1 || strings.Contains(rec.Body.String(), "upstream_truncated") {
				t.Fatalf("bad error termination: %q", rec.Body)
			}
			if tc.kind == ErrSoftRate && !strings.Contains(rec.Body.String(), "\"retry_after\":301") {
				t.Fatalf("redaction dropped retry_after: %q", rec.Body)
			}
		})
	}
}

func TestSSEFailureDiscardsPendingSuccess(t *testing.T) {
	withReasoningFallback(t, true)
	raw := sseFrame(t, map[string]any{"reasoning_content": "partial"}) + "\n\n" +
		"data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n" +
		"data: {\"error\":{\"code\":12153}}\n"
	rec := httptest.NewRecorder()
	// 错误帧读完不能等待下一帧或 EOF。
	r := io.MultiReader(strings.NewReader(raw), iotest.ErrReader(context.Canceled))
	requireSSEError(t, Stream(rec, r))
	if strings.Contains(rec.Body.String(), "\"stop\"") || strings.Count(rec.Body.String(), "partial") != 1 {
		t.Fatalf("success tail or duplicated reasoning after failure: %q", rec.Body)
	}
}

func TestSSEBoundedMalformedInput(t *testing.T) {
	for _, raw := range []string{
		"data: {\"error\":{\"message\":\"private-value\"\n\n",
		"data: " + strings.Repeat("x", maxSSEEvent),
	} {
		rec := httptest.NewRecorder()
		if err := Stream(rec, strings.NewReader(raw)); !IsTruncatedStreamError(err) {
			t.Fatalf("expected malformed stream, got %v", err)
		}
		if got := rec.Body.String(); !strings.Contains(got, "upstream_parse") || strings.Contains(got, "private-value") || len(got) > 512 || strings.Count(got, "[DONE]") != 1 {
			t.Fatalf("bad terminal error, len=%d", len(got))
		}
		if resp, err := Aggregate(strings.NewReader(raw)); err == nil || resp != nil {
			t.Fatalf("accepted malformed stream: %v, %v", resp, err)
		}
	}
}

func TestSSEOnlyHeartbeatIsEmpty(t *testing.T) {
	raw := "event: ping\ndata: {\"ping\":true}\n\ndata: [DONE]\n\n"
	if _, err := Aggregate(strings.NewReader(raw)); !IsEmptyStreamError(err) {
		t.Fatalf("metadata counted as success: %v", err)
	}
	rec := httptest.NewRecorder()
	if err := Stream(rec, strings.NewReader(raw)); !IsEmptyStreamError(err) {
		t.Fatalf("metadata counted as success: %v", err)
	}
}

func TestSSECancelDoesNotDelayFirstToken(t *testing.T) {
	first := sseFrame(t, map[string]any{"content": "first"}) + "\n"
	input := func() io.Reader { return io.MultiReader(strings.NewReader(first), iotest.ErrReader(context.Canceled)) }
	rec := httptest.NewRecorder()
	if err := Stream(rec, input()); !errors.Is(err, context.Canceled) || !rec.Flushed || !strings.Contains(rec.Body.String(), "first") {
		t.Fatalf("first token or cancellation lost: %v %q", err, rec.Body)
	}
	if _, err := Aggregate(input()); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation lost: %v", err)
	}
}

type disconnectedSSEWriter struct{ http.ResponseWriter }

func (disconnectedSSEWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestSSEWriteFailurePreservesUpstreamCause(t *testing.T) {
	w := disconnectedSSEWriter{httptest.NewRecorder()}
	err := Stream(w, strings.NewReader("data: {\"error\":{\"code\":12153}}\n"))
	ue := requireSSEError(t, err)
	if ue.Kind != ErrSessionDead || !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("lost upstream or write failure: %v", err)
	}
}
