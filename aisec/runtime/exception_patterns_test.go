package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/cdot65/prisma-airs-go/aisec"
)

func TestRuntimeClient_WorkspaceScopingAndConcurrency(t *testing.T) {
	var tokenFetches atomic.Int32
	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get(aisec.HeaderWorkspaceID); got != "" {
			t.Errorf("OAuth token endpoint must never receive %s, got %q", aisec.HeaderWorkspaceID, got)
		}
		tokenFetches.Add(1)
		_, _ = io.WriteString(w, `{"access_token":"shared-tok","expires_in":3600}`)
	}))
	defer tokenSrv.Close()

	var mu sync.Mutex
	seen := map[string]string{}
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen[r.URL.Path+"|"+r.Header.Get(aisec.HeaderWorkspaceID)] = r.Header.Get(aisec.HeaderWorkspaceID)
		mu.Unlock()
		switch {
		case strings.HasPrefix(r.URL.Path, aisec.MgmtProfilesTsgPath):
			_, _ = io.WriteString(w, `{"ai_profiles":[],"next_offset":0}`)
		case strings.HasPrefix(r.URL.Path, aisec.MgmtDLPProfilesPath):
			_, _ = io.WriteString(w, `{"dlp_profiles":[]}`)
		case strings.HasPrefix(r.URL.Path, aisec.MgmtDeploymentProfilesPath):
			_, _ = io.WriteString(w, `{"dp_profiles":[]}`)
		case strings.HasPrefix(r.URL.Path, aisec.RuntimeV1MgmtDashboardV2AppsAppslistPath):
			_, _ = io.WriteString(w, `{"apps":[]}`)
		case strings.HasPrefix(r.URL.Path, aisec.RuntimeV2ApiDataProfilesPath):
			_, _ = io.WriteString(w, `{"content":[]}`)
		default:
			_, _ = io.WriteString(w, `{}`)
		}
	}))
	defer apiSrv.Close()

	base, err := NewClient(Opts{
		ClientID:          "id",
		ClientSecret:      "secret",
		TsgID:             "123456",
		APIEndpoint:       apiSrv.URL,
		DashboardEndpoint: apiSrv.URL,
		DLPEndpoint:       apiSrv.URL,
		TokenEndpoint:     tokenSrv.URL,
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	if base.WorkspaceID() != aisec.DefaultWorkspaceID {
		t.Fatalf("default WorkspaceID = %q, want %q", base.WorkspaceID(), aisec.DefaultWorkspaceID)
	}

	wsA := base.WithWorkspace("ws-uuid-a")
	wsB := base.WithWorkspace("ws-uuid-b")
	wsDefault := wsA.WithDefaultWorkspace()

	if base.WorkspaceID() != aisec.DefaultWorkspaceID {
		t.Fatalf("parent mutated: %q", base.WorkspaceID())
	}
	if wsA.WorkspaceID() != "ws-uuid-a" || wsB.WorkspaceID() != "ws-uuid-b" || wsDefault.WorkspaceID() != aisec.DefaultWorkspaceID {
		t.Fatalf("unexpected derived workspace IDs: a=%q b=%q def=%q", wsA.WorkspaceID(), wsB.WorkspaceID(), wsDefault.WorkspaceID())
	}

	// Concurrent workspace calls share one OAuth token fetch without header races
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			if _, err := wsA.Profiles.List(context.Background(), ListOpts{}); err != nil {
				t.Errorf("wsA Profiles.List: %v", err)
			}
		}()
		go func() {
			defer wg.Done()
			if _, err := wsB.Profiles.List(context.Background(), ListOpts{}); err != nil {
				t.Errorf("wsB Profiles.List: %v", err)
			}
		}()
	}
	wg.Wait()

	if _, err := wsDefault.Profiles.List(context.Background(), ListOpts{}); err != nil {
		t.Fatalf("wsDefault Profiles.List: %v", err)
	}

	// Unscoped sub-clients must NOT send x-workspace-id even on a workspace-scoped Client
	if _, err := wsA.DlpProfiles.List(context.Background(), ListOpts{}); err != nil {
		t.Fatalf("DlpProfiles.List: %v", err)
	}
	if _, err := wsA.DeploymentProfiles.List(context.Background(), ListOpts{}); err != nil {
		t.Fatalf("DeploymentProfiles.List: %v", err)
	}
	if _, err := wsA.DLP.DataProfiles.List(context.Background(), DLPListOptions{}); err != nil {
		t.Fatalf("DLP.DataProfiles.List: %v", err)
	}

	if tokenFetches.Load() != 1 {
		t.Fatalf("expected 1 shared token fetch, got %d", tokenFetches.Load())
	}

	if _, ok := seen[aisec.MgmtProfilesTsgPath+"/123456|ws-uuid-a"]; !ok {
		t.Errorf("missing ws-uuid-a header on Profiles.List: %v", seen)
	}
	if _, ok := seen[aisec.MgmtProfilesTsgPath+"/123456|ws-uuid-b"]; !ok {
		t.Errorf("missing ws-uuid-b header on Profiles.List: %v", seen)
	}
	if _, ok := seen[aisec.MgmtProfilesTsgPath+"/123456|workspace_default"]; !ok {
		t.Errorf("missing workspace_default header on Profiles.List: %v", seen)
	}
	if _, ok := seen[aisec.MgmtDLPProfilesPath+"|"]; !ok {
		t.Errorf("DlpProfiles must not send x-workspace-id: %v", seen)
	}
	if _, ok := seen[aisec.MgmtDeploymentProfilesPath+"|"]; !ok {
		t.Errorf("DeploymentProfiles must not send x-workspace-id: %v", seen)
	}
	if _, ok := seen[aisec.RuntimeV2ApiDataProfilesPath+"|"]; !ok {
		t.Errorf("DLP must not send x-workspace-id: %v", seen)
	}
}

func TestRuntimeClient_InvalidWorkspaceIDFailsClosed(t *testing.T) {
	badIDs := []string{
		"",
		"   ",
		"ws with space",
		"ws\r\ninjected",
		strings.Repeat("a", 257),
	}

	// Opts.WorkspaceID rejects non-empty invalid values at construction
	for _, bad := range badIDs[1:] {
		_, err := NewClient(Opts{
			ClientID:     "id",
			ClientSecret: "secret",
			TsgID:        "123456",
			WorkspaceID:  bad,
		})
		var sdkErr *aisec.AISecSDKError
		if !errors.As(err, &sdkErr) || sdkErr.ErrorType != aisec.UserRequestPayloadError {
			t.Errorf("NewClient(WorkspaceID=%q): got %v, want UserRequestPayloadError", bad, err)
		}
	}

	// WithWorkspace fails closed before OAuth or HTTP
	offline, err := NewClient(Opts{
		ClientID:      "id",
		ClientSecret:  "secret",
		TsgID:         "123456",
		APIEndpoint:   "http://127.0.0.1:1",
		TokenEndpoint: "http://127.0.0.1:1",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range badIDs {
		derived := offline.WithWorkspace(bad)
		_, err := derived.Profiles.List(context.Background(), ListOpts{})
		var sdkErr *aisec.AISecSDKError
		if !errors.As(err, &sdkErr) || sdkErr.ErrorType != aisec.UserRequestPayloadError || sdkErr.RemoteOutcome != aisec.RemoteOutcomeNotSent {
			t.Errorf("WithWorkspace(%q).Profiles.List: got %#v, want UserRequestPayloadError+NotSent", bad, err)
		}
	}
}

func TestExceptionPatternsClient_CreateValidationAndNoRetry(t *testing.T) {
	t.Run("happy path with workspace header and AdditionalFields", func(t *testing.T) {
		tokenSrv, apiSrv := newTestMgmtServer(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost || r.URL.Path != aisec.MgmtExceptionPatternPath {
				t.Errorf("unexpected route: %s %s", r.Method, r.URL.Path)
			}
			if got := r.Header.Get(aisec.HeaderWorkspaceID); got != "ws-123" {
				t.Errorf("x-workspace-id = %q, want ws-123", got)
			}
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatalf("decode body: %v", err)
			}
			if body["label"] != "allow-internal" || body["pattern"] != "example.internal" || body["match_type"] != "exact" {
				t.Errorf("unexpected request body: %#v", body)
			}
			if _, hasPerformedBy := body["performed_by"]; hasPerformedBy {
				t.Errorf("empty performed_by should be omitted: %#v", body)
			}
			if body["extra_req"] != "ok" {
				t.Errorf("AdditionalFields on request lost: %#v", body)
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"pattern_id":"pat-1","label":"allow-internal","pattern":"example.internal","description":"Internal domain","match_type":"exact","used_by_profiles":2,"extra_resp":"kept"}`)
		})

		client := newTestClient(t, tokenSrv.URL, apiSrv.URL).WithWorkspace("ws-123")
		got, err := client.ExceptionPatterns.Create(context.Background(), CreateExceptionPatternRequest{
			Label:            "allow-internal",
			Pattern:          "example.internal",
			Description:      "Internal domain",
			MatchType:        "exact",
			AdditionalFields: map[string]json.RawMessage{"extra_req": json.RawMessage(`"ok"`)},
		})
		if err != nil {
			t.Fatalf("Create failed: %v", err)
		}
		if got.PatternID != "pat-1" || got.Label != "allow-internal" || got.UsedByProfiles == nil || *got.UsedByProfiles != 2 {
			t.Fatalf("unexpected response: %#v", got)
		}
		if string(got.AdditionalFields["extra_resp"]) != `"kept"` {
			t.Fatalf("AdditionalFields on response lost: %#v", got.AdditionalFields)
		}
	})

	t.Run("validation fails before OAuth", func(t *testing.T) {
		offline, err := NewClient(Opts{
			ClientID:      "id",
			ClientSecret:  "secret",
			TsgID:         "123456",
			APIEndpoint:   "http://127.0.0.1:1",
			TokenEndpoint: "http://127.0.0.1:1",
		})
		if err != nil {
			t.Fatal(err)
		}
		cases := []CreateExceptionPatternRequest{
			{Label: "", Pattern: "p", MatchType: "exact"},
			{Label: "  ", Pattern: "p", MatchType: "exact"},
			{Label: "l", Pattern: "", MatchType: "exact"},
			{Label: "l", Pattern: "p", MatchType: ""},
			{Label: "l", Pattern: "p", MatchType: "exact", PerformedBy: "   "},
			{Label: "l", Pattern: "p", MatchType: "exact", AdditionalFields: map[string]json.RawMessage{"label": json.RawMessage(`"x"`)}},
		}
		for i, req := range cases {
			_, err := offline.ExceptionPatterns.Create(context.Background(), req)
			var sdkErr *aisec.AISecSDKError
			if !errors.As(err, &sdkErr) || sdkErr.ErrorType != aisec.UserRequestPayloadError {
				t.Errorf("case %d: got %v, want UserRequestPayloadError", i, err)
			}
		}
	})

	t.Run("POST never retries on 500", func(t *testing.T) {
		var hits atomic.Int32
		tokenSrv, apiSrv := newTestMgmtServer(t, func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, `{"message":"boom"}`)
		})
		client, err := NewClient(Opts{
			ClientID:      "id",
			ClientSecret:  "secret",
			TsgID:         "123456",
			APIEndpoint:   apiSrv.URL,
			TokenEndpoint: tokenSrv.URL,
			NumRetries:    3,
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = client.ExceptionPatterns.Create(context.Background(), CreateExceptionPatternRequest{
			Label:     "l",
			Pattern:   "p",
			MatchType: "exact",
		})
		if err == nil {
			t.Fatal("expected error")
		}
		if hits.Load() != 1 {
			t.Fatalf("POST retried: hits=%d, want 1", hits.Load())
		}
	})
}
