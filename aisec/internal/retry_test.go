package internal

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/cdot65/prisma-airs-go/aisec"
)

func TestBackoffDelay_Bounds(t *testing.T) {
	for attempt := 0; attempt < 5; attempt++ {
		maxDelay := (1 << attempt) * 1000
		for i := 0; i < 100; i++ {
			d := BackoffDelay(attempt)
			if d < 0 || d > maxDelay {
				t.Errorf("attempt %d: delay %d out of bounds [0, %d]", attempt, d, maxDelay)
			}
		}
	}
}

func TestIsRetryableStatus(t *testing.T) {
	retryable := []int{429, 500, 502, 503, 504}
	for _, code := range retryable {
		if !IsRetryableStatus(code) {
			t.Errorf("expected %d to be retryable", code)
		}
	}
	nonRetryable := []int{200, 400, 401, 403, 404, 501}
	for _, code := range nonRetryable {
		if IsRetryableStatus(code) {
			t.Errorf("expected %d to not be retryable", code)
		}
	}
}

func TestClassifyErrorType(t *testing.T) {
	if ClassifyErrorType(500) != aisec.ServerSideError {
		t.Error("500 should be ServerSideError")
	}
	if ClassifyErrorType(502) != aisec.ServerSideError {
		t.Error("502 should be ServerSideError")
	}
	if ClassifyErrorType(400) != aisec.ClientSideError {
		t.Error("400 should be ClientSideError")
	}
	if ClassifyErrorType(404) != aisec.ClientSideError {
		t.Error("404 should be ClientSideError")
	}
}

func TestExtractErrorMessage(t *testing.T) {
	tests := []struct {
		body   string
		status int
		want   string
	}{
		{`{"error_message":"bad request"}`, 400, "bad request"},
		{`{"message":"not found"}`, 404, "not found"},
		{`{"error":{"message":"server error"}}`, 500, "server error"},
		{`{"title":"Bad Request","detail":"field name is required"}`, 400, "field name is required"},
		{`<html><body>CANARY_SECRET_999</body></html>`, 502, "API error 502 (non-JSON response)"},
		{"", 500, "API error 500"},
	}
	for _, tt := range tests {
		got := ExtractErrorMessage(tt.body, tt.status)
		if got != tt.want {
			t.Errorf("ExtractErrorMessage(%q, %d) = %q, want %q", tt.body, tt.status, got, tt.want)
		}
	}
}

func TestExtractErrorMessageWithContentType(t *testing.T) {
	const generic = "API error 400"
	tests := []struct {
		name, body, want string
	}{
		{"string", `" Invalid profile configuration "`, "Invalid profile configuration"},
		{"message", `[{"message":"missing field"}]`, "missing field"},
		{"validation", `[{"loc":["body","mode"],"msg":"required","input":"private"}]`, "required"},
		{"detail", `[null,{"input":"private"},{"detail":"invalid mode"}]`, "invalid mode"},
		{"SCM errors", `{"errors":[{"field":"name","message":"empty name"},{"message":"other"}]}`, "empty name"},
		{"PANW error", `{"errorCode":"bad_request","errorMessage":"bad field"}`, "bad field"},
		{"existing message wins", `{"message":"first","errors":[{"message":"other"}]}`, "first"},
		{"detail wins", `{"detail":"first","errorMessage":"other"}`, "first"},
		{"unknown array", `["private",{"loc":"private","input":"private"}]`, generic},
		{"empty string", `"  "`, generic},
		{"encoded HTML", `" <html><body>private</body></html>"`, generic},
		{"encoded trace", `"Error: private\n    at source.js:1"`, generic},
		{"skip unsafe message", `[{"message":"<html>private"},{"msg":"safe"}]`, "safe"},
		{"unsupported JSON", `true`, generic},
		{"malformed body", `{"message":"private`, "API error 400 (non-JSON response, content-type: application/json)"},
		{"text labeled JSON", "private", "API error 400 (non-JSON response, content-type: application/json)"},
		{"multibyte boundary", `"` + strings.Repeat("€", 180) + `"`, strings.Repeat("€", maxExtractedErrorMessageLen/3)},
		{"long string", `"` + strings.Repeat("x", 600) + `"`, strings.Repeat("x", maxExtractedErrorMessageLen)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ExtractErrorMessageWithContentType(tt.body, http.StatusBadRequest, "application/json; charset=utf-8")
			if got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestExecuteWithRetry_Success(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()

	resp, err := ExecuteWithRetry(RetryOptions{
		MaxRetries: 3,
		Execute: func(attempt int) (*http.Response, error) {
			return http.Get(server.URL)
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Errorf("status = %d", resp.StatusCode)
	}
}

func TestExecuteWithRetry_RetriesOn500(t *testing.T) {
	var attempts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		if n < 3 {
			w.WriteHeader(500)
			_, _ = w.Write([]byte(`{"message":"server error"}`))
			return
		}
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()

	resp, err := ExecuteWithRetry(RetryOptions{
		MaxRetries: 5,
		Execute: func(attempt int) (*http.Response, error) {
			return http.Get(server.URL)
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	_ = resp.Body.Close()
	if attempts.Load() != 3 {
		t.Errorf("attempts = %d, want 3", attempts.Load())
	}
}

func TestExecuteWithRetry_NonRetryable400(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(400)
		_, _ = w.Write([]byte(`{"message":"bad request"}`))
	}))
	defer server.Close()

	_, err := ExecuteWithRetry(RetryOptions{
		MaxRetries: 3,
		Execute: func(attempt int) (*http.Response, error) {
			return http.Get(server.URL)
		},
	})
	if err == nil {
		t.Fatal("expected error")
	}
	var sdkErr *aisec.AISecSDKError
	if !errors.As(err, &sdkErr) {
		t.Fatal("expected AISecSDKError")
	}
	if sdkErr.ErrorType != aisec.ClientSideError {
		t.Errorf("ErrorType = %v", sdkErr.ErrorType)
	}
}

func TestExecuteWithRetry_ExhaustsRetries(t *testing.T) {
	var attempts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		w.WriteHeader(500)
		_, _ = w.Write([]byte(`{"message":"always fails"}`))
	}))
	defer server.Close()

	_, err := ExecuteWithRetry(RetryOptions{
		MaxRetries: 2,
		Execute: func(attempt int) (*http.Response, error) {
			return http.Get(server.URL)
		},
	})
	if err == nil {
		t.Fatal("expected error after exhausting retries")
	}
	// 1 initial + 2 retries = 3 total
	if attempts.Load() != 3 {
		t.Errorf("attempts = %d, want 3", attempts.Load())
	}
}

func TestExecuteWithRetry_OnRetryableFailure(t *testing.T) {
	var attempts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		if n == 1 {
			w.WriteHeader(401)
			_, _ = w.Write([]byte(`{"message":"unauthorized"}`))
			return
		}
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()

	_, err := ExecuteWithRetry(RetryOptions{
		MaxRetries: 3,
		Execute: func(attempt int) (*http.Response, error) {
			return http.Get(server.URL)
		},
		OnRetryableFailure: func(resp *http.Response, attempt int) (bool, error) {
			if resp.StatusCode == 401 {
				return true, nil // handled, retry without budget cost
			}
			return false, nil
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if attempts.Load() != 2 {
		t.Errorf("attempts = %d, want 2", attempts.Load())
	}
}

func TestDoMgmtRaw_MutationRetryMatrix(t *testing.T) {
	methods := []struct {
		method    string
		wantRetry bool
	}{
		{http.MethodGet, true},
		{http.MethodHead, true},
		{http.MethodOptions, true},
		{http.MethodPost, false},
		{http.MethodPut, false},
		{http.MethodPatch, false},
		{http.MethodDelete, false},
	}
	statuses := []int{
		http.StatusTooManyRequests,
		http.StatusInternalServerError,
		http.StatusBadGateway,
		http.StatusServiceUnavailable,
		http.StatusGatewayTimeout,
	}

	for _, m := range methods {
		for _, status := range statuses {
			t.Run(m.method+"_"+http.StatusText(status), func(t *testing.T) {
				var hits atomic.Int32
				api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					hits.Add(1)
					w.Header().Set("Retry-After", "0")
					w.WriteHeader(status)
					_, _ = w.Write([]byte(`{"message":"transient"}`))
				}))
				defer api.Close()

				cfg, _ := newOAuthFixture(t, api.URL, 2)
				_, err := DoMgmtRaw(context.Background(), cfg, RawMgmtRequestOptions{
					Method: m.method,
					Path:   "/resource",
				})
				if err == nil {
					t.Fatal("expected error")
				}
				var sdkErr *aisec.AISecSDKError
				if !errors.As(err, &sdkErr) {
					t.Fatalf("expected *aisec.AISecSDKError, got %T", err)
				}
				if sdkErr.RemoteOutcome != aisec.RemoteOutcomeUnknown {
					t.Errorf("RemoteOutcome = %v, want Unknown", sdkErr.RemoteOutcome)
				}
				wantHits := int32(1)
				if m.wantRetry {
					wantHits = 3
				}
				if got := hits.Load(); got != wantHits {
					t.Errorf("%s %d: hits = %d, want %d", m.method, status, got, wantHits)
				}
			})
		}
	}

	t.Run("POST connection drop never retries", func(t *testing.T) {
		var hits atomic.Int32
		api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			hj, ok := w.(http.Hijacker)
			if !ok {
				t.Fatal("response writer does not support hijack")
			}
			conn, _, err := hj.Hijack()
			if err == nil {
				_ = conn.Close()
			}
		}))
		defer api.Close()

		cfg, _ := newOAuthFixture(t, api.URL, 3)
		_, err := DoMgmtRaw(context.Background(), cfg, RawMgmtRequestOptions{
			Method: http.MethodPost,
			Path:   "/create",
			Body:   []byte(`{"a":1}`),
		})
		if err == nil {
			t.Fatal("expected network error")
		}
		var sdkErr *aisec.AISecSDKError
		if !errors.As(err, &sdkErr) || sdkErr.RemoteOutcome != aisec.RemoteOutcomeUnknown {
			t.Fatalf("expected Unknown RemoteOutcome on connection drop, got %#v", err)
		}
		if hits.Load() != 1 {
			t.Fatalf("POST connection drop retried: hits=%d, want 1", hits.Load())
		}
	})

	t.Run("explicit Replayable POST retries on 503", func(t *testing.T) {
		var hits atomic.Int32
		api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if hits.Add(1) == 1 {
				w.Header().Set("Retry-After", "0")
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			_, _ = w.Write([]byte(`{"ok":true}`))
		}))
		defer api.Close()

		cfg, _ := newOAuthFixture(t, api.URL, 2)
		raw, err := DoMgmtRaw(context.Background(), cfg, RawMgmtRequestOptions{
			Method:     http.MethodPost,
			Path:       "/search",
			Body:       []byte(`{"q":"test"}`),
			Replayable: true,
		})
		if err != nil || raw.Status != 200 || hits.Load() != 2 {
			t.Fatalf("Replayable POST failed: raw=%v err=%v hits=%d", raw, err, hits.Load())
		}
	})
}

func TestDoMgmtRaw_AuthRefreshPolicy(t *testing.T) {
	cases := []struct {
		name      string
		method    string
		status    int
		opaHeader string
		wantHits  int32
	}{
		{"GET 401 retries once", http.MethodGet, http.StatusUnauthorized, "", 2},
		{"HEAD 401 retries once", http.MethodHead, http.StatusUnauthorized, "", 2},
		{"OPTIONS 401 retries once", http.MethodOptions, http.StatusUnauthorized, "", 2},
		{"GET 403 without OPA false retries once", http.MethodGet, http.StatusForbidden, "", 2},
		{"GET 403 with OPA false never retries", http.MethodGet, http.StatusForbidden, "false", 1},
		{"POST 401 never retries", http.MethodPost, http.StatusUnauthorized, "", 1},
		{"POST 403 never retries", http.MethodPost, http.StatusForbidden, "", 1},
		{"PUT 401 never retries", http.MethodPut, http.StatusUnauthorized, "", 1},
		{"PUT 403 never retries", http.MethodPut, http.StatusForbidden, "", 1},
		{"PATCH 401 never retries", http.MethodPatch, http.StatusUnauthorized, "", 1},
		{"PATCH 403 never retries", http.MethodPatch, http.StatusForbidden, "", 1},
		{"DELETE 401 never retries", http.MethodDelete, http.StatusUnauthorized, "", 1},
		{"DELETE 403 never retries", http.MethodDelete, http.StatusForbidden, "", 1},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var hits atomic.Int32
			api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				if tc.opaHeader != "" {
					w.Header().Set("x-opa-decision", tc.opaHeader)
				}
				w.WriteHeader(tc.status)
				if tc.method != http.MethodHead {
					_, _ = w.Write([]byte(`{"message":"auth failure"}`))
				}
			}))
			defer api.Close()

			cfg, _ := newOAuthFixture(t, api.URL, 3)
			_, err := DoMgmtRaw(context.Background(), cfg, RawMgmtRequestOptions{
				Method: tc.method,
				Path:   "/x",
			})
			if err == nil {
				t.Fatal("expected auth error")
			}
			var sdkErr *aisec.AISecSDKError
			if !errors.As(err, &sdkErr) || sdkErr.StatusCode != tc.status || sdkErr.RemoteOutcome != aisec.RemoteOutcomeRejected {
				t.Errorf("got err=%#v, want status=%d RemoteOutcome=Rejected", err, tc.status)
			}
			if got := hits.Load(); got != tc.wantHits {
				t.Errorf("hits = %d, want %d", got, tc.wantHits)
			}
		})
	}
}

func TestDoMgmtRaw_PreSendAndBoundedResponseReads(t *testing.T) {
	t.Run("pre-cancelled context sets RemoteOutcomeNotSent", func(t *testing.T) {
		var hits atomic.Int32
		api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			_, _ = w.Write([]byte(`{}`))
		}))
		defer api.Close()

		cfg, _ := newOAuthFixture(t, api.URL, 2)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := DoMgmtRaw(ctx, cfg, RawMgmtRequestOptions{Method: http.MethodPost, Path: "/x"})
		var sdkErr *aisec.AISecSDKError
		if !errors.As(err, &sdkErr) || sdkErr.RemoteOutcome != aisec.RemoteOutcomeNotSent {
			t.Fatalf("expected RemoteOutcomeNotSent, got %#v", err)
		}
		if hits.Load() != 0 {
			t.Fatalf("API hit %d times on pre-cancelled context", hits.Load())
		}
	})

	t.Run("oversized success response rejected cleanly", func(t *testing.T) {
		oldLimit := maxResponseBytes
		maxResponseBytes = 64
		defer func() { maxResponseBytes = oldLimit }()

		api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(bytes.Repeat([]byte("a"), 128))
		}))
		defer api.Close()

		cfg, _ := newOAuthFixture(t, api.URL, 0)
		_, err := DoMgmtRaw(context.Background(), cfg, RawMgmtRequestOptions{Method: http.MethodGet, Path: "/big"})
		var sdkErr *aisec.AISecSDKError
		if !errors.As(err, &sdkErr) || sdkErr.ErrorType != aisec.AISecSDKInternalError || sdkErr.RemoteOutcome != aisec.RemoteOutcomeUnknown {
			t.Fatalf("expected AISecSDKInternalError with Unknown outcome, got %#v", err)
		}
	})

	t.Run("oversized error body is bounded", func(t *testing.T) {
		oldLimit := maxErrorBodyBytes
		maxErrorBodyBytes = 64
		defer func() { maxErrorBodyBytes = oldLimit }()

		api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write(bytes.Repeat([]byte("x"), 256))
		}))
		defer api.Close()

		cfg, _ := newOAuthFixture(t, api.URL, 0)
		_, err := DoMgmtRaw(context.Background(), cfg, RawMgmtRequestOptions{Method: http.MethodGet, Path: "/err"})
		var sdkErr *aisec.AISecSDKError
		if !errors.As(err, &sdkErr) || sdkErr.StatusCode != http.StatusBadRequest || sdkErr.RemoteOutcome != aisec.RemoteOutcomeRejected {
			t.Fatalf("expected 400 Rejected error, got %#v", err)
		}
		if len(sdkErr.Message) > 128 {
			t.Fatalf("error message was not bounded: len=%d", len(sdkErr.Message))
		}
	})

	t.Run("oversized OAuth token body rejected cleanly", func(t *testing.T) {
		oldLimit := maxErrorBodyBytes
		maxErrorBodyBytes = 64
		defer func() { maxErrorBodyBytes = oldLimit }()

		tok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(bytes.Repeat([]byte("t"), 128))
		}))
		defer tok.Close()

		oc := NewOAuthClient(OAuthClientOpts{ClientID: "a", ClientSecret: "b", TsgID: "1", TokenEndpoint: tok.URL})
		_, err := oc.GetToken()
		var sdkErr *aisec.AISecSDKError
		if !errors.As(err, &sdkErr) || sdkErr.ErrorType != aisec.OAuthError || sdkErr.RemoteOutcome != aisec.RemoteOutcomeNotSent {
			t.Fatalf("expected OAuthError with NotSent outcome, got %#v", err)
		}
	})
}
