package redteam

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/cdot65/prisma-airs-go/aisec"
)

func newWorkspaceTestClient(t *testing.T, handler func(plane string, w http.ResponseWriter, r *http.Request), extra ...func(*Opts)) (*Client, *atomic.Int32) {
	t.Helper()
	var tokenCalls atomic.Int32
	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tokenCalls.Add(1)
		if ws := r.Header.Get(aisec.HeaderWorkspaceID); ws != "" {
			t.Errorf("OAuth token request leaked x-workspace-id=%q", ws)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"tok","expires_in":3600}`))
	}))
	t.Cleanup(tokenSrv.Close)

	mk := func(plane string) *httptest.Server {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			handler(plane, w, r)
		}))
		t.Cleanup(srv.Close)
		return srv
	}
	dataSrv, mgmtSrv, brokerSrv := mk("data"), mk("mgmt"), mk("broker")
	opts := Opts{
		ClientID:       "id",
		ClientSecret:   "secret",
		TsgID:          "1234567890",
		TokenEndpoint:  tokenSrv.URL,
		DataEndpoint:   dataSrv.URL,
		MgmtEndpoint:   mgmtSrv.URL,
		BrokerEndpoint: brokerSrv.URL,
		HTTPClient:     dataSrv.Client(),
	}
	for _, fn := range extra {
		fn(&opts)
	}
	c, err := NewClient(opts)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return c, &tokenCalls
}

func TestRedTeamWorkspace_OptsAndWithWithoutImmutability(t *testing.T) {
	var lastPlane, lastWS string
	c, _ := newWorkspaceTestClient(t, func(plane string, w http.ResponseWriter, r *http.Request) {
		lastPlane = plane
		lastWS = r.Header.Get(aisec.HeaderWorkspaceID)
		_, _ = w.Write([]byte(`{}`))
	}, func(o *Opts) { o.WorkspaceID = "ws-initial" })

	if c.WorkspaceID() != "ws-initial" {
		t.Fatalf("WorkspaceID = %q, want ws-initial", c.WorkspaceID())
	}
	ctx := context.Background()
	_, _ = c.Targets.Get(ctx, "t-1")
	if lastPlane != "mgmt" || lastWS != "ws-initial" {
		t.Fatalf("got plane=%q ws=%q, want mgmt/ws-initial", lastPlane, lastWS)
	}

	wsB := c.WithWorkspace("ws-second")
	plain := wsB.WithoutWorkspace()
	if c.WorkspaceID() != "ws-initial" || wsB.WorkspaceID() != "ws-second" || plain.WorkspaceID() != "" {
		t.Fatalf("immutability broken: c=%q wsB=%q plain=%q", c.WorkspaceID(), wsB.WorkspaceID(), plain.WorkspaceID())
	}

	_, _ = wsB.NetworkBroker.GetStats(ctx)
	if lastPlane != "broker" || lastWS != "ws-second" {
		t.Fatalf("broker got plane=%q ws=%q", lastPlane, lastWS)
	}
	_, _ = plain.Scans.Get(ctx, "job-1")
	if lastPlane != "data" || lastWS != "" {
		t.Fatalf("plain got plane=%q ws=%q", lastPlane, lastWS)
	}
	// Parent remains intact
	_, _ = c.Scans.Get(ctx, "job-1")
	if lastWS != "ws-initial" {
		t.Fatalf("parent mutated: ws=%q", lastWS)
	}
}

func TestRedTeamWorkspace_InvalidIdentifiersFailClosedBeforeAuthAndHTTP(t *testing.T) {
	// Constructor rejects invalid Opts.WorkspaceID
	for _, bad := range []string{" ", "workspace a", "workspace\n", "ws\r\nid", "wörkspace", strings.Repeat("w", 257)} {
		_, err := NewClient(Opts{
			ClientID:     "id",
			ClientSecret: "secret",
			TsgID:        "123",
			WorkspaceID:  bad,
		})
		var sdkErr *aisec.AISecSDKError
		if !errors.As(err, &sdkErr) || sdkErr.ErrorType != aisec.UserRequestPayloadError {
			t.Fatalf("NewClient(WorkspaceID=%q) err = %v, want UserRequestPayloadError", bad, err)
		}
	}

	var apiCalls atomic.Int32
	c, tokenCalls := newWorkspaceTestClient(t, func(_ string, w http.ResponseWriter, _ *http.Request) {
		apiCalls.Add(1)
		_, _ = w.Write([]byte(`{}`))
	})
	ctx := context.Background()

	for _, bad := range []string{"", " ", "workspace a", "workspace\n", "ws\r\nid", "wörkspace", strings.Repeat("w", 257)} {
		derived := c.WithWorkspace(bad)
		if derived.WorkspaceID() != "" {
			t.Fatalf("invalid WithWorkspace(%q) exposed WorkspaceID=%q", bad, derived.WorkspaceID())
		}
		var sdkErr *aisec.AISecSDKError
		if _, err := derived.Targets.Get(ctx, "t-1"); !errors.As(err, &sdkErr) || sdkErr.ErrorType != aisec.UserRequestPayloadError {
			t.Fatalf("WithWorkspace(%q).Targets.Get err = %v, want UserRequestPayloadError", bad, err)
		}
		if _, err := derived.Eula.GetStatus(ctx); !errors.As(err, &sdkErr) || sdkErr.ErrorType != aisec.UserRequestPayloadError {
			t.Fatalf("WithWorkspace(%q).Eula.GetStatus err = %v, want UserRequestPayloadError", bad, err)
		}
	}
	if tokenCalls.Load() != 0 || apiCalls.Load() != 0 {
		t.Fatalf("invalid workspace dispatched network calls: token=%d api=%d", tokenCalls.Load(), apiCalls.Load())
	}

	// Valid 256-char identifier & recovery via WithoutWorkspace succeed
	maxValid := strings.Repeat("w", 256)
	if _, err := c.WithWorkspace(maxValid).Scans.Get(ctx, "job-1"); err != nil {
		t.Fatalf("256-char workspace failed: %v", err)
	}
	if _, err := c.WithWorkspace("bad id").WithoutWorkspace().Scans.Get(ctx, "job-1"); err != nil {
		t.Fatalf("WithoutWorkspace recovery failed: %v", err)
	}
}

func TestRedTeamWorkspace_ConcurrentDerivedClientsShareToken(t *testing.T) {
	base, tokenCalls := newWorkspaceTestClient(t, func(_ string, w http.ResponseWriter, r *http.Request) {
		ws := r.Header.Get(aisec.HeaderWorkspaceID)
		_, _ = w.Write([]byte(`{"uuid":"` + ws + `"}`))
	})

	wsA := base.WithWorkspace("ws-alpha")
	wsB := base.WithWorkspace("ws-beta")
	plain := wsA.WithoutWorkspace()

	var wg sync.WaitGroup
	errs := make(chan error, 30)
	ctx := context.Background()
	for i := 0; i < 10; i++ {
		wg.Add(3)
		go func() {
			defer wg.Done()
			res, err := wsA.Targets.Get(ctx, "t")
			if err != nil {
				errs <- err
				return
			}
			if res.UUID != "ws-alpha" {
				errs <- fmt.Errorf("wsA mismatch: %q", res.UUID)
			}
		}()
		go func() {
			defer wg.Done()
			res, err := wsB.Targets.Get(ctx, "t")
			if err != nil {
				errs <- err
				return
			}
			if res.UUID != "ws-beta" {
				errs <- fmt.Errorf("wsB mismatch: %q", res.UUID)
			}
		}()
		go func() {
			defer wg.Done()
			res, err := plain.Targets.Get(ctx, "t")
			if err != nil {
				errs <- err
				return
			}
			if res.UUID != "" {
				errs <- fmt.Errorf("plain mismatch: %q", res.UUID)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if tokenCalls.Load() != 1 {
		t.Fatalf("expected 1 shared OAuth token fetch, got %d", tokenCalls.Load())
	}
}

func TestWorkspaceScopeError_DecodingAndSanitization(t *testing.T) {
	ctx := context.Background()

	t.Run("403_missing_scope_access_sanitized", func(t *testing.T) {
		c, _ := newWorkspaceTestClient(t, func(_ string, w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("x-opa-decision", "false")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"code":"missing_scope_access","workspace_id":"ws-denied","message":"workspace-private-detail-secret"}`))
		})
		_, err := c.WithWorkspace("ws-denied").Targets.Get(ctx, "t-1")
		var wsErr *WorkspaceScopeError
		if !errors.As(err, &wsErr) {
			t.Fatalf("expected *WorkspaceScopeError, got %T: %v", err, err)
		}
		if wsErr.StatusCode != http.StatusForbidden || wsErr.Code != WorkspaceScopeCodeMissingAccess || !wsErr.IsMissingScopeAccess() || wsErr.IsMissingScopeHeader() {
			t.Fatalf("unexpected WorkspaceScopeError: %+v", wsErr)
		}
		if wsErr.WorkspaceID != "ws-denied" {
			t.Fatalf("WorkspaceID = %q, want ws-denied", wsErr.WorkspaceID)
		}
		if wsFrom, ok := WorkspaceScopeErrorFrom(err); !ok || wsFrom != wsErr {
			t.Fatalf("WorkspaceScopeErrorFrom failed")
		}
		var sdkErr *aisec.AISecSDKError
		if !errors.As(err, &sdkErr) || sdkErr.StatusCode != http.StatusForbidden {
			t.Fatalf("Unwrap failed to expose *aisec.AISecSDKError: %v", err)
		}
		if !errors.Is(err, aisec.ErrForbidden) {
			t.Fatalf("errors.Is(err, aisec.ErrForbidden) = false")
		}
		rendered := err.Error() + " " + fmt.Sprintf("%+v", err) + " " + sdkErr.Message
		if strings.Contains(rendered, "workspace-private-detail-secret") {
			t.Fatalf("private upstream error detail leaked: %s", rendered)
		}
	})

	t.Run("403_missing_scope_header", func(t *testing.T) {
		c, _ := newWorkspaceTestClient(t, func(_ string, w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("x-opa-decision", "false")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"code":"missing_scope_header","message":"private-detail"}`))
		})
		_, err := c.NetworkBroker.GetStats(ctx)
		wsErr, ok := WorkspaceScopeErrorFrom(err)
		if !ok || !wsErr.IsMissingScopeHeader() || wsErr.StatusCode != http.StatusForbidden {
			t.Fatalf("expected missing_scope_header WorkspaceScopeError, got %v", err)
		}
		if !errors.Is(err, aisec.ErrForbidden) {
			t.Fatalf("expected ErrForbidden via Unwrap")
		}
		if strings.Contains(err.Error(), "private-detail") {
			t.Fatalf("leaked private detail: %s", err.Error())
		}
	})

	t.Run("400_invalid_scope_header", func(t *testing.T) {
		c, _ := newWorkspaceTestClient(t, func(_ string, w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"code":"invalid_scope_header","message":"raw-header-echo"}`))
		})
		_, err := c.WithWorkspace("ws-bad").Scans.Get(ctx, "j-1")
		wsErr, ok := WorkspaceScopeErrorFrom(err)
		if !ok || wsErr.Code != WorkspaceScopeCodeInvalidHeader || wsErr.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected invalid_scope_header WorkspaceScopeError, got %v", err)
		}
		if !errors.Is(err, aisec.ErrBadRequest) {
			t.Fatalf("expected ErrBadRequest via Unwrap")
		}
		if strings.Contains(err.Error(), "raw-header-echo") {
			t.Fatalf("leaked raw detail: %s", err.Error())
		}
	})

	t.Run("non_workspace_errors_not_misclassified", func(t *testing.T) {
		cases := []struct {
			name     string
			status   int
			body     string
			sentinel error
		}{
			{"403_other_code", http.StatusForbidden, `{"code":"other_code","message":"m"}`, aisec.ErrForbidden},
			{"403_no_code", http.StatusForbidden, `{"message":"m"}`, aisec.ErrForbidden},
			{"404_with_scope_code", http.StatusNotFound, `{"code":"missing_scope_access","message":"m"}`, aisec.ErrNotFound},
			{"500_with_scope_code", http.StatusInternalServerError, `{"code":"missing_scope_header","message":"m"}`, nil},
			{"403_non_json", http.StatusForbidden, `<html>forbidden</html>`, aisec.ErrForbidden},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				c, _ := newWorkspaceTestClient(t, func(_ string, w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("x-opa-decision", "false")
					w.WriteHeader(tc.status)
					_, _ = w.Write([]byte(tc.body))
				})
				_, err := c.Targets.Get(ctx, "t-1")
				if err == nil {
					t.Fatal("expected error")
				}
				if wsErr, ok := WorkspaceScopeErrorFrom(err); ok {
					t.Fatalf("misclassified %s as WorkspaceScopeError: %+v", tc.name, wsErr)
				}
				if tc.sentinel != nil && !errors.Is(err, tc.sentinel) {
					t.Fatalf("expected errors.Is %v, got %v", tc.sentinel, err)
				}
			})
		}

		if wsErr, ok := WorkspaceScopeErrorFrom(aisec.NewAISecSDKError("local", aisec.UserRequestPayloadError)); ok || wsErr != nil {
			t.Fatalf("local validation error misclassified: %+v", wsErr)
		}
	})
}
