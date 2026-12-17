package internal

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cdot65/prisma-airs-go/aisec"
)

func TestExecuteWithRetry_SanitizesNonJSONAndPopulatesErrorMetadata(t *testing.T) {
	const canary = "CANARY_SECRET_999"

	t.Run("non_json_html_body_never_echoed", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("X-Request-Id", "req-html-502")
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte("<html><body>Proxy error token=" + canary + "</body></html>"))
		}))
		defer srv.Close()

		_, err := ExecuteWithRetry(RetryOptions{
			MaxRetries: 0,
			Execute: func(int) (*http.Response, error) {
				return srv.Client().Get(srv.URL)
			},
		})
		var sdkErr *aisec.AISecSDKError
		if !errors.As(err, &sdkErr) {
			t.Fatalf("expected *aisec.AISecSDKError, got %v", err)
		}
		if strings.Contains(sdkErr.Error(), canary) || strings.Contains(sdkErr.Message, canary) {
			t.Fatalf("non-JSON error body leaked into SDK error: %q", sdkErr.Message)
		}
		if !strings.Contains(sdkErr.Message, "non-JSON response") || !strings.Contains(sdkErr.Message, "text/html") {
			t.Errorf("expected sanitized content-type diagnostic, got %q", sdkErr.Message)
		}
		if sdkErr.RequestID != "req-html-502" {
			t.Errorf("RequestID = %q, want req-html-502", sdkErr.RequestID)
		}
		if sdkErr.ProblemDetails != nil {
			t.Errorf("expected nil ProblemDetails for HTML body, got %+v", sdkErr.ProblemDetails)
		}
	})

	t.Run("rfc7807_problem_details_and_retry_after_header", func(t *testing.T) {
		for _, hdr := range []string{"X-Request-Id", "X-Correlation-Id", "X-Trace-Id", "Request-Id"} {
			t.Run(hdr, func(t *testing.T) {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "application/problem+json")
					w.Header().Set(hdr, "corr-"+hdr)
					w.Header().Set("Retry-After", "7")
					w.WriteHeader(http.StatusTooManyRequests)
					_, _ = w.Write([]byte(`{
						"type": "https://errors.panw.example/rate-limit",
						"title": "Too Many Requests",
						"detail": "rate limit exceeded for tenant",
						"status": 429,
						"instance": "/v1/scans",
						"code": "RATE_LIMITED",
						"errors": [{"property": "limit", "reason": "exceeded"}]
					}`))
				}))
				defer srv.Close()

				_, err := ExecuteWithRetry(RetryOptions{
					MaxRetries: 0,
					Execute: func(int) (*http.Response, error) {
						return srv.Client().Get(srv.URL)
					},
				})
				var sdkErr *aisec.AISecSDKError
				if !errors.As(err, &sdkErr) {
					t.Fatalf("expected *aisec.AISecSDKError, got %v", err)
				}
				if !errors.Is(err, aisec.ErrRateLimited) || sdkErr.StatusCode != 429 {
					t.Fatalf("status/sentinel mismatch: %+v", sdkErr)
				}
				if sdkErr.RequestID != "corr-"+hdr {
					t.Errorf("RequestID = %q, want %q", sdkErr.RequestID, "corr-"+hdr)
				}
				if sdkErr.RetryAfter == nil || *sdkErr.RetryAfter != 7*time.Second {
					t.Errorf("RetryAfter = %v, want 7s", sdkErr.RetryAfter)
				}
				if sdkErr.ProblemDetails == nil || sdkErr.ProblemDetails.Title != "Too Many Requests" || sdkErr.ProblemDetails.Detail != "rate limit exceeded for tenant" || sdkErr.ProblemDetails.Code != "RATE_LIMITED" || len(sdkErr.ProblemDetails.Errors) != 1 {
					t.Fatalf("unexpected ProblemDetails: %+v", sdkErr.ProblemDetails)
				}
			})
		}
	})

	t.Run("retry_after_http_date_and_body_fallback", func(t *testing.T) {
		future := time.Now().Add(5 * time.Second).UTC().Format(http.TimeFormat)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/date" {
				w.Header().Set("Retry-After", future)
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"message":"busy"}`))
				return
			}
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"message":"slow down","retry_after":{"interval":4,"unit":"seconds"}}`))
		}))
		defer srv.Close()

		_, err := ExecuteWithRetry(RetryOptions{
			MaxRetries: 0,
			Execute:    func(int) (*http.Response, error) { return srv.Client().Get(srv.URL + "/date") },
		})
		var sdkErr *aisec.AISecSDKError
		if !errors.As(err, &sdkErr) || sdkErr.RetryAfter == nil || *sdkErr.RetryAfter <= 0 || *sdkErr.RetryAfter > 10*time.Second {
			t.Fatalf("HTTP-date RetryAfter = %v (err=%v)", sdkErr.RetryAfter, err)
		}

		_, err2 := ExecuteWithRetry(RetryOptions{
			MaxRetries: 0,
			Execute:    func(int) (*http.Response, error) { return srv.Client().Get(srv.URL + "/body") },
		})
		var sdkErr2 *aisec.AISecSDKError
		if !errors.As(err2, &sdkErr2) || sdkErr2.RetryAfter == nil || *sdkErr2.RetryAfter != 4*time.Second {
			t.Fatalf("body RetryAfter = %v, want 4s (err=%v)", sdkErr2.RetryAfter, err2)
		}
	})
}

func TestInternalOAuthRedactedFormatting(t *testing.T) {
	const canary = "CANARY_SECRET_999"
	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"access_token":"` + canary + `-bearer","expires_in":3600}`))
	}))
	defer tokenSrv.Close()

	opts := OAuthClientOpts{
		ClientID:      "client-1",
		ClientSecret:  canary + "-secret",
		TsgID:         "tsg-1",
		TokenEndpoint: tokenSrv.URL,
		HTTPClient:    tokenSrv.Client(),
	}
	oauthClient := NewOAuthClient(opts)
	if _, err := oauthClient.GetTokenContext(context.Background()); err != nil {
		t.Fatal(err)
	}
	resolveOpts := ResolveOAuthConfigOpts{
		ClientID:     "client-1",
		ClientSecret: canary + "-resolve-secret",
		TsgID:        "tsg-1",
	}
	svcCfg := &OAuthServiceConfig{
		BaseURL: "https://api.example.com",
		OAuth:   oauthClient,
		TsgID:   "tsg-1",
		Headers: http.Header{
			"Authorization":     []string{"Bearer " + canary + "-hdr"},
			"x-pan-token":       []string{canary + "-pan"},
			"x-portkey-api-key": []string{canary + "-pk"},
			"x-tsg-id":          []string{"tsg-1"},
		},
	}

	targets := []any{opts, &opts, oauthClient, *svcCfg, svcCfg, resolveOpts, &resolveOpts}
	for _, target := range targets {
		for _, format := range []string{"%v", "%+v", "%#v"} {
			out := fmt.Sprintf(format, target)
			if strings.Contains(out, canary) {
				t.Errorf("%T with %s leaked secret: %s", target, format, out)
			}
			if !strings.Contains(out, "[REDACTED]") {
				t.Errorf("%T with %s missing [REDACTED]: %s", target, format, out)
			}
		}
	}
}
