package internal

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/cdot65/prisma-airs-go/aisec"
)

func TestDestinationPolicy_BlocksDisallowedRedirectAndStripsCrossOriginAuth(t *testing.T) {
	var evilHits atomic.Int32
	evilSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		evilHits.Add(1)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer evilSrv.Close()

	var secondAuth, secondPanToken string
	allowedTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secondAuth = r.Header.Get("Authorization")
		secondPanToken = r.Header.Get("x-pan-token")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer allowedTarget.Close()

	var originHits atomic.Int32
	var redirTo string
	originSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originHits.Add(1)
		http.Redirect(w, r, redirTo, http.StatusFound)
	}))
	defer originSrv.Close()

	// Policy allows originSrv and allowedTarget, NOT evilSrv.
	policy, err := aisec.NewOriginPolicy(originSrv.URL, allowedTarget.URL)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Redirect to disallowed host is blocked before following without retrying.
	redirTo = evilSrv.URL + "/steal"
	cfg := aisec.NewConfig(
		aisec.WithAPIKey("secret-key"),
		aisec.WithEndpoint(originSrv.URL),
		aisec.WithDestinationPolicy(policy),
		aisec.WithHTTPClient(originSrv.Client()),
	)
	_, err = DoRequest[map[string]any](context.Background(), cfg, RequestOptions{
		Method: http.MethodGet,
		Path:   "/start",
	})
	var sdkErr *aisec.AISecSDKError
	if !errors.As(err, &sdkErr) || sdkErr.ErrorType != aisec.UserRequestPayloadError {
		t.Fatalf("expected disallowed redirect to return UserRequestPayloadError, got %v", err)
	}
	if evilHits.Load() != 0 {
		t.Fatalf("disallowed redirect target received %d hits, want 0", evilHits.Load())
	}
	if originHits.Load() != 1 {
		t.Fatalf("disallowed redirect retried: originHits=%d, want 1", originHits.Load())
	}

	// 2. Redirect to a second allowed origin succeeds but strips auth headers.
	redirTo = allowedTarget.URL + "/next"
	_, err = DoRequest[map[string]any](context.Background(), cfg, RequestOptions{
		Method: http.MethodGet,
		Path:   "/start",
	})
	if err != nil {
		t.Fatalf("allowed redirect failed: %v", err)
	}
	if secondAuth != "" || secondPanToken != "" {
		t.Fatalf("auth leaked across cross-origin redirect: auth=%q pan=%q", secondAuth, secondPanToken)
	}
}

func TestDestinationPolicy_FailsClosedBeforeNetworkDispatch(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	panwPolicy := aisec.DefaultPANWDestinationPolicy()

	// Scan DoRequest fails closed before opening any connection.
	cfg := aisec.NewConfig(
		aisec.WithAPIKey("k"),
		aisec.WithEndpoint(srv.URL),
		aisec.WithDestinationPolicy(panwPolicy),
		aisec.WithHTTPClient(srv.Client()),
	)
	_, err := DoRequest[map[string]any](context.Background(), cfg, RequestOptions{
		Method: http.MethodGet,
		Path:   "/v1/scan/results",
	})
	var sdkErr *aisec.AISecSDKError
	if !errors.As(err, &sdkErr) || sdkErr.ErrorType != aisec.UserRequestPayloadError || sdkErr.RemoteOutcome != aisec.RemoteOutcomeNotSent {
		t.Fatalf("DoRequest policy rejection got %+v, want UserRequestPayloadError + RemoteOutcomeNotSent", err)
	}

	// ResolveOAuthConfig fails closed at construction for disallowed BaseURL or TokenEndpoint.
	_, err = ResolveOAuthConfig(ResolveOAuthConfigOpts{
		ClientID:          "id",
		ClientSecret:      "secret",
		TsgID:             "tsg",
		BaseURL:           srv.URL,
		TokenEndpoint:     "https://auth.apps.paloaltonetworks.com/oauth2/access_token",
		DestinationPolicy: panwPolicy,
	})
	if !errors.As(err, &sdkErr) || sdkErr.ErrorType != aisec.UserRequestPayloadError || sdkErr.RemoteOutcome != aisec.RemoteOutcomeNotSent {
		t.Fatalf("ResolveOAuthConfig disallowed BaseURL got %+v", err)
	}

	_, err = ResolveOAuthConfig(ResolveOAuthConfigOpts{
		ClientID:          "id",
		ClientSecret:      "secret",
		TsgID:             "tsg",
		BaseURL:           "https://api.sase.paloaltonetworks.com/aisec",
		TokenEndpoint:     srv.URL,
		DestinationPolicy: panwPolicy,
	})
	if !errors.As(err, &sdkErr) || sdkErr.ErrorType != aisec.UserRequestPayloadError || sdkErr.RemoteOutcome != aisec.RemoteOutcomeNotSent {
		t.Fatalf("ResolveOAuthConfig disallowed TokenEndpoint got %+v", err)
	}

	if hits.Load() != 0 {
		t.Fatalf("rejected policy requests still sent %d HTTP calls", hits.Load())
	}
}
