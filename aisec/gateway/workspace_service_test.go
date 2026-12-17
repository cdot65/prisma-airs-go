package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/cdot65/prisma-airs-go/aisec"
)

func TestWorkspaceServiceClient_CRUDAndNoTsgHeader(t *testing.T) {
	const wsID = "550e8400-e29b-41d4-a716-446655440000"
	var calls []string

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			_, _ = io.WriteString(w, `{"access_token":"ws-token","expires_in":3600}`)
			return
		}
		if r.Header.Get(aisec.HeaderAuthToken) != "Bearer ws-token" {
			t.Errorf("missing Bearer auth on %s %s", r.Method, r.URL.Path)
		}
		if strings.HasPrefix(r.URL.Path, "/ws/") {
			if got := r.Header.Get(aisec.HeaderTsgID); got != "" {
				t.Errorf("Workspace Service request %s %s must NOT send %s header, got %q", r.Method, r.URL.Path, aisec.HeaderTsgID, got)
			}
		}
		calls = append(calls, r.Method+" "+r.URL.RequestURI())

		switch r.Method + " " + r.URL.Path {
		case "GET /ws/workspaces":
			q := r.URL.Query()
			if q.Get("limit") != "25" || q.Get("offset") != "5" || q.Get("name") != "prod" || q.Get("exact_name") != "prod-1" {
				t.Errorf("unexpected list query: %v", q)
			}
			_, _ = io.WriteString(w, `{"workspaces":[{"id":"`+wsID+`","name":"prod-1","description":"main","scope_name":"ws_prod_abc123","is_default":false,"status":"active","tsg_id":"1880179153","created_at":"2026-12-01T00:00:00Z","updated_at":null,"created_by":"sa","extra_ws":"kept"}],"total_count":1,"limit":25,"offset":5,"extra_list":true}`)
		case "POST /ws/workspaces":
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatalf("decode create body: %v", err)
			}
			if body["name"] != "prod-1" || body["scope_name"] != "ws_prod_abc123" || body["description"] != "initial" {
				t.Errorf("unexpected create body: %#v", body)
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"id":"`+wsID+`","name":"prod-1","description":"initial","scope_name":"ws_prod_abc123","is_default":false,"status":"provisioning","tsg_id":"1880179153","created_at":"2026-12-01T00:00:00Z","updated_at":null,"created_by":"sa"}`)
		case "GET /ws/workspaces/" + wsID:
			_, _ = io.WriteString(w, `{"id":"`+wsID+`","name":"prod-1","description":"initial","scope_name":"ws_prod_abc123","is_default":false,"status":"active","tsg_id":"1880179153","created_at":"2026-12-01T00:00:00Z","updated_at":"2026-12-01T01:00:00Z","created_by":"sa"}`)
		case "PUT /ws/workspaces/" + wsID:
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatalf("decode update body: %v", err)
			}
			desc, hasDesc := body["description"]
			if body["name"] != "prod-renamed" || !hasDesc || desc != nil {
				t.Errorf("expected explicit null description on clear, got %#v", body)
			}
			_, _ = io.WriteString(w, `{"id":"`+wsID+`","name":"prod-renamed","description":null,"scope_name":"ws_prod_abc123","is_default":false,"status":"active","tsg_id":"1880179153","created_at":"2026-12-01T00:00:00Z","updated_at":"2026-12-01T02:00:00Z","created_by":"sa"}`)
		default:
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
	}))
	defer server.Close()

	client, err := NewClient(Opts{
		ClientID:                 "id",
		ClientSecret:             "secret",
		TsgID:                    "1880179153",
		DataEndpoint:             server.URL + "/data",
		AdminEndpoint:            server.URL + "/admin",
		IAMEndpoint:              server.URL + "/iam",
		WorkspaceServiceEndpoint: server.URL + "/ws",
		TokenEndpoint:            server.URL + "/token",
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	if client.WorkspaceService == nil {
		t.Fatal("client.WorkspaceService must be initialized")
	}
	ctx := context.Background()

	listResp, err := client.WorkspaceService.List(ctx, WorkspaceServiceListOptions{
		Limit:     25,
		Offset:    5,
		Name:      "prod",
		ExactName: "prod-1",
	})
	if err != nil {
		t.Fatalf("List failed: %v", err)
	}
	if listResp.TotalCount != 1 || len(listResp.Workspaces) != 1 || listResp.Workspaces[0].ID != wsID {
		t.Fatalf("unexpected list response: %#v", listResp)
	}
	if string(listResp.AdditionalFields["extra_list"]) != "true" {
		t.Fatalf("list AdditionalFields lost: %#v", listResp.AdditionalFields)
	}
	if string(listResp.Workspaces[0].AdditionalFields["extra_ws"]) != `"kept"` {
		t.Fatalf("workspace AdditionalFields lost: %#v", listResp.Workspaces[0].AdditionalFields)
	}

	created, err := client.WorkspaceService.Create(ctx, WorkspaceServiceCreateRequest{
		Name:        "prod-1",
		ScopeName:   "ws_prod_abc123",
		Description: aisec.Value("initial"),
	})
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	if created.ID != wsID || created.Status != "provisioning" {
		t.Fatalf("unexpected created workspace: %#v", created)
	}

	got, err := client.WorkspaceService.Get(ctx, wsID)
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}
	if got.Status != "active" || got.UpdatedAt == nil {
		t.Fatalf("unexpected Get workspace: %#v", got)
	}

	updated, err := client.WorkspaceService.Update(ctx, wsID, WorkspaceServiceUpdateRequest{
		Name:        "prod-renamed",
		Description: aisec.Null[string](),
	})
	if err != nil {
		t.Fatalf("Update failed: %v", err)
	}
	if updated.Name != "prod-renamed" || updated.Description != nil {
		t.Fatalf("unexpected updated workspace: %#v", updated)
	}
	if len(calls) != 4 {
		t.Fatalf("expected 4 calls, got %v", calls)
	}
}

func TestWorkspaceServiceClient_ValidationAndNoRetryOnMutations(t *testing.T) {
	const wsID = "550e8400-e29b-41d4-a716-446655440000"

	t.Run("local validation before OAuth", func(t *testing.T) {
		client, err := NewClient(Opts{
			ClientID:                 "id",
			ClientSecret:             "secret",
			TsgID:                    "1880179153",
			WorkspaceServiceEndpoint: "http://127.0.0.1:1/ws",
			TokenEndpoint:            "http://127.0.0.1:1/token",
		})
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		assertPayload := func(label string, err error) {
			t.Helper()
			var sdkErr *aisec.AISecSDKError
			if !errors.As(err, &sdkErr) || sdkErr.ErrorType != aisec.UserRequestPayloadError {
				t.Errorf("%s: got %v, want UserRequestPayloadError", label, err)
			}
		}
		_, err = client.WorkspaceService.List(ctx, WorkspaceServiceListOptions{Limit: 101})
		assertPayload("List limit > 100", err)
		_, err = client.WorkspaceService.List(ctx, WorkspaceServiceListOptions{Offset: -1})
		assertPayload("List negative offset", err)
		_, err = client.WorkspaceService.Create(ctx, WorkspaceServiceCreateRequest{Name: "", ScopeName: "ws_ok"})
		assertPayload("Create empty name", err)
		_, err = client.WorkspaceService.Create(ctx, WorkspaceServiceCreateRequest{Name: "ok", ScopeName: "bad:scope"})
		assertPayload("Create invalid scope", err)
		_, err = client.WorkspaceService.Get(ctx, "ws-not-a-uuid")
		assertPayload("Get slug instead of UUID", err)
		_, err = client.WorkspaceService.Update(ctx, "not-a-uuid", WorkspaceServiceUpdateRequest{Name: "ok"})
		assertPayload("Update invalid UUID", err)
		_, err = client.WorkspaceService.Update(ctx, wsID, WorkspaceServiceUpdateRequest{Name: ""})
		assertPayload("Update empty name", err)
	})

	t.Run("POST and PUT never retry on 500", func(t *testing.T) {
		var postHits, putHits atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/token" {
				_, _ = io.WriteString(w, `{"access_token":"t","expires_in":3600}`)
				return
			}
			switch r.Method {
			case http.MethodPost:
				postHits.Add(1)
			case http.MethodPut:
				putHits.Add(1)
			}
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, `{"message":"boom"}`)
		}))
		defer server.Close()

		client, err := NewClient(Opts{
			ClientID:                 "id",
			ClientSecret:             "secret",
			TsgID:                    "1880179153",
			WorkspaceServiceEndpoint: server.URL,
			TokenEndpoint:            server.URL + "/token",
			NumRetries:               3,
		})
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		_, _ = client.WorkspaceService.Create(ctx, WorkspaceServiceCreateRequest{Name: "x", ScopeName: "ws_x"})
		_, _ = client.WorkspaceService.Update(ctx, wsID, WorkspaceServiceUpdateRequest{Name: "x"})
		if postHits.Load() != 1 || putHits.Load() != 1 {
			t.Fatalf("mutations retried: post=%d put=%d", postHits.Load(), putHits.Load())
		}
	})
}

func TestWorkspaceServiceProvision_FullFourStepAndExistingScope(t *testing.T) {
	const wsID = "550e8400-e29b-41d4-a716-446655440000"

	t.Run("full 4-step new scope with access policies and shared OAuth token", func(t *testing.T) {
		var calls []string
		var tokenCalls int
		var policyCount int

		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/token" {
				tokenCalls++
				_, _ = io.WriteString(w, `{"access_token":"shared-token","expires_in":3600}`)
				return
			}
			if r.Header.Get(aisec.HeaderAuthToken) != "Bearer shared-token" {
				t.Errorf("missing shared Bearer token on %s %s", r.Method, r.URL.Path)
			}
			if strings.HasPrefix(r.URL.Path, "/iam/") && r.Header.Get(aisec.HeaderTsgID) != "1880179153" {
				t.Errorf("IAM request %s %s missing x-tsg-id", r.Method, r.URL.Path)
			}
			if strings.HasPrefix(r.URL.Path, "/ws/") && r.Header.Get(aisec.HeaderTsgID) != "" {
				t.Errorf("Workspace Service request %s %s must not send x-tsg-id", r.Method, r.URL.Path)
			}
			calls = append(calls, r.Method+" "+r.URL.Path)

			switch r.Method + " " + r.URL.Path {
			case "POST /iam/scopes":
				_, _ = io.WriteString(w, `{"name":"ws_prod_a1b2c3","description":"Prod","resources":[],"tsg_id":"1880179153","id":"ws_prod_a1b2c3:1880179153"}`)
			case "POST /ws/workspaces":
				var body map[string]any
				_ = json.NewDecoder(r.Body).Decode(&body)
				if body["name"] != "Prod" || body["scope_name"] != "ws_prod_a1b2c3" || body["description"] != "Prod" {
					t.Errorf("unexpected workspace create body: %#v", body)
				}
				w.WriteHeader(http.StatusCreated)
				_, _ = io.WriteString(w, `{"id":"`+wsID+`","name":"Prod","description":"Prod","scope_name":"ws_prod_a1b2c3","is_default":false,"status":"active","tsg_id":"1880179153","created_at":"2026-12-01T00:00:00Z","updated_at":null,"created_by":"sa"}`)
			case "GET /iam/scopes/ws_prod_a1b2c3":
				_, _ = io.WriteString(w, `{"name":"ws_prod_a1b2c3","description":"Prod","resources":[],"tsg_id":"1880179153","id":"ws_prod_a1b2c3:1880179153"}`)
			case "PUT /iam/scopes/ws_prod_a1b2c3":
				var body struct {
					Name        string             `json:"name"`
					Description string             `json:"description"`
					Resources   []IAMScopeResource `json:"resources"`
				}
				_ = json.NewDecoder(r.Body).Decode(&body)
				if len(body.Resources) != 1 || body.Resources[0].ResourceType != "airs_workspace" || body.Resources[0].ResourceID != wsID {
					t.Errorf("unexpected bind body: %#v", body)
				}
				_ = json.NewEncoder(w).Encode(IAMScope{
					Name:        body.Name,
					Description: body.Description,
					Resources:   body.Resources,
					TSGID:       "1880179153",
					ID:          body.Name + ":1880179153",
				})
			case "POST /iam/access_policies":
				policyCount++
				var body map[string]any
				_ = json.NewDecoder(r.Body).Decode(&body)
				if body["resource"] != "prn:1880179153::::ws_prod_a1b2c3" {
					t.Errorf("unexpected access policy PRN: %#v", body)
				}
				w.WriteHeader(http.StatusCreated)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id":        "policy-" + string(rune('0'+policyCount)),
					"principal": body["principal"],
					"role":      body["role"],
					"resource":  body["resource"],
				})
			default:
				t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
			}
		}))
		defer server.Close()

		client, err := NewClient(Opts{
			ClientID:                 "id",
			ClientSecret:             "secret",
			TsgID:                    "1880179153",
			DataEndpoint:             server.URL + "/data",
			AdminEndpoint:            server.URL + "/admin",
			IAMEndpoint:              server.URL + "/iam",
			WorkspaceServiceEndpoint: server.URL + "/ws",
			TokenEndpoint:            server.URL + "/token",
		})
		if err != nil {
			t.Fatal(err)
		}

		res, err := client.WorkspaceService.Provision(context.Background(), WorkspaceServiceProvisionRequest{
			Name:        "Prod",
			ScopeName:   "ws_prod_a1b2c3",
			Description: aisec.Value("Prod"),
			RoleAssignments: []WorkspaceScopeRoleAssignment{
				{Principal: "sa@1880179153.iam.panserviceaccount.com", Role: "superuser"},
				{Principal: "viewer@example.com", Role: "view_only_admin"},
			},
		}, WorkspaceServiceProvisionOptions{})
		if err != nil {
			t.Fatalf("Provision failed: %v", err)
		}
		if tokenCalls != 1 {
			t.Fatalf("expected 1 shared OAuth token fetch, got %d", tokenCalls)
		}
		if !res.ScopeCreated || res.Workspace == nil || res.Workspace.ID != wsID || len(res.AccessPolicies) != 2 {
			t.Fatalf("unexpected Provision result: %#v", res)
		}
		wantCalls := []string{
			"POST /iam/scopes",
			"POST /ws/workspaces",
			"GET /iam/scopes/ws_prod_a1b2c3",
			"PUT /iam/scopes/ws_prod_a1b2c3",
			"POST /iam/access_policies",
			"POST /iam/access_policies",
		}
		if !reflect.DeepEqual(calls, wantCalls) {
			t.Fatalf("calls = %v, want %v", calls, wantCalls)
		}
	})

	t.Run("ExistingScope reuses scope without creating it or access policies", func(t *testing.T) {
		var calls []string
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/token" {
				_, _ = io.WriteString(w, `{"access_token":"t","expires_in":3600}`)
				return
			}
			calls = append(calls, r.Method+" "+r.URL.Path)
			switch r.Method + " " + r.URL.Path {
			case "GET /iam/scopes/ws_existing":
				_, _ = io.WriteString(w, `{"name":"ws_existing","description":"keep","resources":[],"tsg_id":"1880179153","id":"ws_existing:1880179153"}`)
			case "POST /ws/workspaces":
				_, _ = io.WriteString(w, `{"id":"`+wsID+`","name":"Staging","description":null,"scope_name":"ws_existing","is_default":false,"status":"active","tsg_id":"1880179153","created_at":"now","updated_at":null,"created_by":"sa"}`)
			case "PUT /iam/scopes/ws_existing":
				_, _ = io.WriteString(w, `{"name":"ws_existing","description":"keep","resources":[{"resource_type":"airs_workspace","resource_id":"`+wsID+`"}],"tsg_id":"1880179153","id":"ws_existing:1880179153"}`)
			default:
				t.Fatalf("unexpected call: %s %s", r.Method, r.URL.Path)
			}
		}))
		defer server.Close()

		client, err := NewClient(Opts{
			ClientID:                 "id",
			ClientSecret:             "secret",
			TsgID:                    "1880179153",
			IAMEndpoint:              server.URL + "/iam",
			WorkspaceServiceEndpoint: server.URL + "/ws",
			TokenEndpoint:            server.URL + "/token",
		})
		if err != nil {
			t.Fatal(err)
		}

		res, err := client.WorkspaceService.Provision(context.Background(), WorkspaceServiceProvisionRequest{
			Name:      "Staging",
			ScopeName: "ws_existing",
		}, WorkspaceServiceProvisionOptions{ExistingScope: true})
		if err != nil {
			t.Fatalf("Provision ExistingScope failed: %v", err)
		}
		if res.ScopeCreated || res.Workspace.ID != wsID || len(res.AccessPolicies) != 0 {
			t.Fatalf("unexpected ExistingScope result: %#v", res)
		}
		want := []string{
			"GET /iam/scopes/ws_existing",
			"POST /ws/workspaces",
			"GET /iam/scopes/ws_existing",
			"PUT /iam/scopes/ws_existing",
		}
		if !reflect.DeepEqual(calls, want) {
			t.Fatalf("calls = %v, want %v", calls, want)
		}
	})
}

func TestWorkspaceServiceProvision_FailureRecoveryMatrix(t *testing.T) {
	const wsID = "550e8400-e29b-41d4-a716-446655440000"

	cases := []struct {
		name               string
		existingScope      bool
		roleAssignments    []WorkspaceScopeRoleAssignment
		wantStage          string
		wantSentinel       error
		wantStatus         int
		wantCleanupAttempt bool
		wantScopeDeleted   bool
		wantCleanupErr     bool
		wantWorkspace      bool
		wantPolicies       int
		wantFailedIdx      *int
	}{
		{
			name:         "scope_create 409 conflict",
			wantStage:    WorkspaceProvisionStageScopeCreate,
			wantSentinel: aisec.ErrConflict,
		},
		{
			name:          "scope_reuse 404 missing",
			existingScope: true,
			wantStage:     WorkspaceProvisionStageScopeReuse,
			wantSentinel:  aisec.ErrNotFound,
		},
		{
			name:               "workspace_create 400 rollback succeeds",
			wantStage:          WorkspaceProvisionStageWorkspaceCreate,
			wantSentinel:       aisec.ErrBadRequest,
			wantCleanupAttempt: true,
			wantScopeDeleted:   true,
		},
		{
			name:               "workspace_create 403 rollback delete fails",
			wantStage:          WorkspaceProvisionStageWorkspaceCreate,
			wantSentinel:       aisec.ErrForbidden,
			wantCleanupAttempt: true,
			wantScopeDeleted:   false,
			wantCleanupErr:     true,
		},
		{
			name:               "workspace_create 400 existing scope never deleted",
			existingScope:      true,
			wantStage:          WorkspaceProvisionStageWorkspaceCreate,
			wantSentinel:       aisec.ErrBadRequest,
			wantCleanupAttempt: false,
		},
		{
			name:               "workspace_create 500 ambiguous retains scope",
			wantStage:          WorkspaceProvisionStageWorkspaceCreate,
			wantStatus:         http.StatusInternalServerError,
			wantCleanupAttempt: false,
		},
		{
			name:          "scope_bind 403 retains scope and workspace",
			wantStage:     WorkspaceProvisionStageScopeBind,
			wantSentinel:  aisec.ErrForbidden,
			wantWorkspace: true,
		},
		{
			name:          "scope_bind_verify missing binding retains scope and workspace",
			wantStage:     WorkspaceProvisionStageScopeBindVerify,
			wantWorkspace: true,
		},
		{
			name: "access_policy_assign partial failure retains succeeded policies",
			roleAssignments: []WorkspaceScopeRoleAssignment{
				{Principal: "first@example.com", Role: "superuser"},
				{Principal: "second@example.com", Role: "view_only_admin"},
			},
			wantStage:     WorkspaceProvisionStageAccessPolicyAssign,
			wantSentinel:  aisec.ErrConflict,
			wantWorkspace: true,
			wantPolicies:  1,
			wantFailedIdx: intPtr(1),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var deleteCalled bool
			var policyCalls int

			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/token" {
					_, _ = io.WriteString(w, `{"access_token":"t","expires_in":3600}`)
					return
				}
				switch r.Method + " " + r.URL.Path {
				case "POST /iam/scopes":
					if tc.name == "scope_create 409 conflict" {
						w.WriteHeader(http.StatusConflict)
						_, _ = io.WriteString(w, `{"message":"scope exists"}`)
						return
					}
					_, _ = io.WriteString(w, `{"name":"ws_test","description":"","resources":[],"tsg_id":"1880179153","id":"ws_test:1880179153"}`)
				case "GET /iam/scopes/ws_test":
					if tc.name == "scope_reuse 404 missing" {
						w.WriteHeader(http.StatusNotFound)
						_, _ = io.WriteString(w, `{"message":"missing"}`)
						return
					}
					_, _ = io.WriteString(w, `{"name":"ws_test","description":"","resources":[],"tsg_id":"1880179153","id":"ws_test:1880179153"}`)
				case "DELETE /iam/scopes/ws_test":
					deleteCalled = true
					if tc.name == "workspace_create 403 rollback delete fails" {
						w.WriteHeader(http.StatusMethodNotAllowed)
						_, _ = io.WriteString(w, `{"message":"not allowed"}`)
						return
					}
					w.WriteHeader(http.StatusNoContent)
				case "POST /ws/workspaces":
					switch tc.name {
					case "workspace_create 400 rollback succeeds", "workspace_create 400 existing scope never deleted":
						w.WriteHeader(http.StatusBadRequest)
						_, _ = io.WriteString(w, `{"message":"bad request"}`)
						return
					case "workspace_create 403 rollback delete fails":
						w.WriteHeader(http.StatusForbidden)
						_, _ = io.WriteString(w, `{"message":"forbidden"}`)
						return
					case "workspace_create 500 ambiguous retains scope":
						w.WriteHeader(http.StatusInternalServerError)
						_, _ = io.WriteString(w, `{"message":"internal error"}`)
						return
					}
					_, _ = io.WriteString(w, `{"id":"`+wsID+`","name":"Test","description":null,"scope_name":"ws_test","is_default":false,"status":"active","tsg_id":"1880179153","created_at":"now","updated_at":null,"created_by":"sa"}`)
				case "PUT /iam/scopes/ws_test":
					if tc.name == "scope_bind 403 retains scope and workspace" {
						w.WriteHeader(http.StatusForbidden)
						_, _ = io.WriteString(w, `{"message":"denied"}`)
						return
					}
					if tc.name == "scope_bind_verify missing binding retains scope and workspace" {
						_, _ = io.WriteString(w, `{"name":"ws_test","description":"","resources":[],"tsg_id":"1880179153","id":"ws_test:1880179153"}`)
						return
					}
					_, _ = io.WriteString(w, `{"name":"ws_test","description":"","resources":[{"resource_type":"airs_workspace","resource_id":"`+wsID+`"}],"tsg_id":"1880179153","id":"ws_test:1880179153"}`)
				case "POST /iam/access_policies":
					policyCalls++
					if policyCalls == 2 {
						w.WriteHeader(http.StatusConflict)
						_, _ = io.WriteString(w, `{"message":"duplicate policy"}`)
						return
					}
					w.WriteHeader(http.StatusCreated)
					_, _ = io.WriteString(w, `{"id":"pol-1","principal":"first@example.com","role":"superuser","resource":"prn:1880179153::::ws_test"}`)
				default:
					t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
				}
			}))
			defer server.Close()

			client, err := NewClient(Opts{
				ClientID:                 "id",
				ClientSecret:             "secret",
				TsgID:                    "1880179153",
				IAMEndpoint:              server.URL + "/iam",
				WorkspaceServiceEndpoint: server.URL + "/ws",
				TokenEndpoint:            server.URL + "/token",
			})
			if err != nil {
				t.Fatal(err)
			}

			res, err := client.WorkspaceService.Provision(context.Background(), WorkspaceServiceProvisionRequest{
				Name:            "Test",
				ScopeName:       "ws_test",
				RoleAssignments: tc.roleAssignments,
			}, WorkspaceServiceProvisionOptions{ExistingScope: tc.existingScope})
			if err == nil {
				t.Fatal("expected error, got nil")
			}
			var provErr *WorkspaceServiceProvisionError
			if !errors.As(err, &provErr) {
				t.Fatalf("expected *WorkspaceServiceProvisionError, got %T: %v", err, err)
			}
			if provErr.Stage != tc.wantStage {
				t.Errorf("Stage = %q, want %q", provErr.Stage, tc.wantStage)
			}
			if tc.wantSentinel != nil && !errors.Is(err, tc.wantSentinel) {
				t.Errorf("Unwrap failed: errors.Is(%v, %v) == false", err, tc.wantSentinel)
			}
			if tc.wantStatus != 0 {
				var sdkErr *aisec.AISecSDKError
				if !errors.As(err, &sdkErr) || sdkErr.StatusCode != tc.wantStatus {
					t.Errorf("Unwrap failed: got sdkErr=%v, want status %d", sdkErr, tc.wantStatus)
				}
			}
			if deleteCalled != tc.wantCleanupAttempt || provErr.CleanupAttempted != tc.wantCleanupAttempt {
				t.Errorf("cleanup mismatch: deleteCalled=%v CleanupAttempted=%v want=%v", deleteCalled, provErr.CleanupAttempted, tc.wantCleanupAttempt)
			}
			if res.ScopeDeleted != tc.wantScopeDeleted {
				t.Errorf("ScopeDeleted = %v, want %v", res.ScopeDeleted, tc.wantScopeDeleted)
			}
			if (provErr.CleanupError != nil) != tc.wantCleanupErr {
				t.Errorf("CleanupError = %v, wantErr=%v", provErr.CleanupError, tc.wantCleanupErr)
			}
			if (res.Workspace != nil) != tc.wantWorkspace {
				t.Errorf("Workspace present = %v, want %v", res.Workspace != nil, tc.wantWorkspace)
			}
			if len(res.AccessPolicies) != tc.wantPolicies {
				t.Errorf("AccessPolicies len = %d, want %d", len(res.AccessPolicies), tc.wantPolicies)
			}
			if tc.wantFailedIdx == nil && provErr.FailedAssignmentIndex != nil {
				t.Errorf("unexpected FailedAssignmentIndex: %d", *provErr.FailedAssignmentIndex)
			}
			if tc.wantFailedIdx != nil && (provErr.FailedAssignmentIndex == nil || *provErr.FailedAssignmentIndex != *tc.wantFailedIdx) {
				t.Errorf("FailedAssignmentIndex = %v, want %d", provErr.FailedAssignmentIndex, *tc.wantFailedIdx)
			}
		})
	}
}

func intPtr(v int) *int { return &v }

func TestWorkspaceServiceProvision_PreflightAndEdgeCases(t *testing.T) {
	// Reject insecure non-loopback WorkspaceServiceEndpoint
	_, err := NewClient(Opts{
		ClientID:                 "id",
		ClientSecret:             "secret",
		TsgID:                    "1880179153",
		WorkspaceServiceEndpoint: "http://example.com/airs/workspace/v1",
	})
	var sdkErr *aisec.AISecSDKError
	if !errors.As(err, &sdkErr) || sdkErr.ErrorType != aisec.UserRequestPayloadError {
		t.Fatalf("expected UserRequestPayloadError for insecure endpoint, got %v", err)
	}

	// Preflight validation happens before any OAuth call
	offline, err := NewClient(Opts{
		ClientID:                 "id",
		ClientSecret:             "secret",
		TsgID:                    "1880179153",
		WorkspaceServiceEndpoint: "http://127.0.0.1:1/ws",
		IAMEndpoint:              "http://127.0.0.1:1/iam",
		TokenEndpoint:            "http://127.0.0.1:1/token",
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	assertPayload := func(label string, err error) {
		t.Helper()
		var e *aisec.AISecSDKError
		if !errors.As(err, &e) || e.ErrorType != aisec.UserRequestPayloadError {
			t.Errorf("%s: got %v, want UserRequestPayloadError", label, err)
		}
	}
	_, err = offline.WorkspaceService.Provision(ctx, WorkspaceServiceProvisionRequest{Name: ""}, WorkspaceServiceProvisionOptions{})
	assertPayload("empty name", err)
	_, err = offline.WorkspaceService.Provision(ctx, WorkspaceServiceProvisionRequest{Name: "ws"}, WorkspaceServiceProvisionOptions{ExistingScope: true})
	assertPayload("existing scope without name", err)
	_, err = offline.WorkspaceService.Provision(ctx, WorkspaceServiceProvisionRequest{Name: "ws", ScopeName: "bad:id"}, WorkspaceServiceProvisionOptions{})
	assertPayload("composite scope name", err)
	_, err = offline.WorkspaceService.Provision(ctx, WorkspaceServiceProvisionRequest{
		Name:            "ws",
		ScopeName:       "ws_ok",
		RoleAssignments: []WorkspaceScopeRoleAssignment{{Principal: "  ", Role: "superuser"}},
	}, WorkspaceServiceProvisionOptions{})
	assertPayload("blank role assignment principal", err)
	_, err = offline.WorkspaceService.Provision(ctx, WorkspaceServiceProvisionRequest{
		Name:            "ws",
		ScopeName:       "ws_ok",
		RoleAssignments: []WorkspaceScopeRoleAssignment{{Principal: "sa@example.com", Role: "bad\nrole"}},
	}, WorkspaceServiceProvisionOptions{})
	assertPayload("control char role", err)

	// Create omits description when unset and rejects non-UUID workspace response
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			_, _ = io.WriteString(w, `{"access_token":"t","expires_in":3600}`)
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if _, hasDesc := body["description"]; hasDesc {
			t.Errorf("unset Description should be omitted on Create, got %#v", body)
		}
		_, _ = io.WriteString(w, `{"id":"not-a-uuid","name":"ws","description":null,"scope_name":"ws_ok","is_default":false,"status":"active","tsg_id":"1880179153","created_at":"now","updated_at":null,"created_by":"sa"}`)
	}))
	defer server.Close()
	client, err := NewClient(Opts{
		ClientID:                 "id",
		ClientSecret:             "secret",
		TsgID:                    "1880179153",
		WorkspaceServiceEndpoint: server.URL,
		TokenEndpoint:            server.URL + "/token",
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.WorkspaceService.Create(ctx, WorkspaceServiceCreateRequest{Name: "ws", ScopeName: "ws_ok"})
	if !errors.As(err, &sdkErr) || sdkErr.ErrorType != aisec.AISecSDKInternalError {
		t.Fatalf("expected AISecSDKInternalError for non-UUID id response, got %v", err)
	}

	// Verify WorkspaceServiceProvisionError.Error() string formatting
	pe := &WorkspaceServiceProvisionError{
		Stage:  WorkspaceProvisionStageScopeBind,
		Result: &WorkspaceServiceProvisionResult{ScopeName: "ws_demo"},
		Cause:  aisec.NewAISecSDKError("denied", aisec.ClientSideError),
	}
	if !strings.Contains(pe.Error(), "scope_bind") || !strings.Contains(pe.Error(), "ws_demo") {
		t.Fatalf("unexpected Error() string: %q", pe.Error())
	}
}
