package typedhttp_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cdot65/prisma-airs-go/aisec"
	"github.com/cdot65/prisma-airs-go/aisec/internal"
	"github.com/cdot65/prisma-airs-go/aisec/internal/typedhttp"
)

func TestDoTagsValidationDiagnosticStagesAndPreservesSafeErrorMetadata(t *testing.T) {
	const canary = "CANARY_SECRET_999"

	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"access_token":"tok","expires_in":3600}`))
	}))
	defer tokenSrv.Close()

	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/bad-response":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"name":12345,"scope_name":"` + canary + `"}`))
		case "/problem":
			w.Header().Set("Content-Type", "application/problem+json")
			w.Header().Set("X-Request-Id", "req-typed-429")
			w.Header().Set("Retry-After", "5")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"title":"Too Many Requests","detail":"throttled","code":"THROTTLED"}`))
		}
	}))
	defer apiSrv.Close()

	cfg := &internal.OAuthServiceConfig{
		BaseURL: apiSrv.URL,
		OAuth: internal.NewOAuthClient(internal.OAuthClientOpts{
			ClientID:      "id",
			ClientSecret:  "secret",
			TsgID:         "tsg",
			TokenEndpoint: tokenSrv.URL,
			HTTPClient:    tokenSrv.Client(),
		}),
		HTTPClient: apiSrv.Client(),
		TsgID:      "tsg",
	}

	// 1. Request stage diagnostic (never sends network call, never leaks canary).
	_, err := typedhttp.Do[map[string]any](context.Background(), cfg, typedhttp.Options{
		MgmtRequestOptions: internal.MgmtRequestOptions{
			Method: http.MethodPost,
			Path:   "/never-called",
			Body:   map[string]any{"name": 999, "scope_name": canary},
		},
		RequestSchema: "GatewayWorkspaceCreateRequestSchema",
	})
	var diag *aisec.ValidationDiagnostic
	if !errors.As(err, &diag) || diag.Stage != "request" || diag.Path != "$.name" || diag.ExpectedKind != "string" || diag.ReceivedKind != "number" {
		t.Fatalf("request stage diagnostic mismatch: diag=%+v err=%v", diag, err)
	}
	if strings.Contains(err.Error(), canary) {
		t.Fatalf("request validation leaked canary: %s", err.Error())
	}

	// 2. Response stage diagnostic.
	_, err = typedhttp.Do[map[string]any](context.Background(), cfg, typedhttp.Options{
		MgmtRequestOptions: internal.MgmtRequestOptions{
			Method: http.MethodGet,
			Path:   "/bad-response",
		},
		ResponseSchema: "GatewayWorkspaceCreateRequestSchema",
	})
	var respDiag *aisec.ValidationDiagnostic
	if !errors.As(err, &respDiag) || respDiag.Stage != "response" || respDiag.Path != "$.name" {
		t.Fatalf("response stage diagnostic mismatch: diag=%+v err=%v", respDiag, err)
	}
	if strings.Contains(err.Error(), canary) {
		t.Fatalf("response validation leaked canary: %s", err.Error())
	}

	// 3. SafeErrors preserves ProblemDetails, RequestID, and RetryAfter.
	_, err = typedhttp.Do[map[string]any](context.Background(), cfg, typedhttp.Options{
		MgmtRequestOptions: internal.MgmtRequestOptions{
			Method: http.MethodGet,
			Path:   "/problem",
		},
		SafeErrors: true,
	})
	var sdkErr *aisec.AISecSDKError
	if !errors.As(err, &sdkErr) {
		t.Fatalf("expected *aisec.AISecSDKError, got %v", err)
	}
	if sdkErr.RequestID != "req-typed-429" || sdkErr.RetryAfter == nil || *sdkErr.RetryAfter != 5*time.Second || sdkErr.ProblemDetails == nil || sdkErr.ProblemDetails.Code != "THROTTLED" {
		t.Fatalf("SafeErrors dropped metadata: %+v", sdkErr)
	}
}
