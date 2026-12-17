package iam

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/cdot65/prisma-airs-go/aisec"
)

func newTestServers(t *testing.T, handler http.HandlerFunc) (*httptest.Server, *httptest.Server) {
	t.Helper()
	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(aisec.HeaderTsgID) != "" {
			t.Errorf("token endpoint must not receive %s header", aisec.HeaderTsgID)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"test-token","expires_in":3600}`)
	}))
	apiServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(aisec.HeaderAuthToken) != "Bearer test-token" {
			t.Errorf("missing or invalid Authorization header: %q", r.Header.Get(aisec.HeaderAuthToken))
		}
		handler(w, r)
	}))
	t.Cleanup(tokenServer.Close)
	t.Cleanup(apiServer.Close)
	return tokenServer, apiServer
}

func TestClient_CredentialResolutionAndHeaders(t *testing.T) {
	t.Run("PANW_IAM overrides PANW_MGMT", func(t *testing.T) {
		tokenServer, apiServer := newTestServers(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get(aisec.HeaderTsgID) != "111222333" {
				t.Errorf("x-tsg-id = %q, want 111222333", r.Header.Get(aisec.HeaderTsgID))
			}
			_, _ = io.WriteString(w, `{"count":0,"items":[]}`)
		})
		t.Setenv("PANW_MGMT_CLIENT_ID", "mgmt-id")
		t.Setenv("PANW_MGMT_CLIENT_SECRET", "mgmt-secret")
		t.Setenv("PANW_MGMT_TSG_ID", "999999999")
		t.Setenv("PANW_MGMT_TOKEN_ENDPOINT", "http://127.0.0.1:1/wrong")
		t.Setenv("PANW_IAM_CLIENT_ID", "iam-id")
		t.Setenv("PANW_IAM_CLIENT_SECRET", "iam-secret")
		t.Setenv("PANW_IAM_TSG_ID", "111222333")
		t.Setenv("PANW_IAM_TOKEN_ENDPOINT", tokenServer.URL)
		t.Setenv("PANW_IAM_ENDPOINT", apiServer.URL)

		client, err := NewClient(Opts{})
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}
		if client.Scopes == nil || client.AccessPolicies == nil {
			t.Fatalf("sub-clients must be initialized")
		}
		resp, err := client.Scopes.List(context.Background())
		if err != nil {
			t.Fatalf("Scopes.List failed: %v", err)
		}
		if resp.Count != 0 {
			t.Fatalf("count = %d, want 0", resp.Count)
		}
	})

	t.Run("falls back to PANW_MGMT", func(t *testing.T) {
		tokenServer, apiServer := newTestServers(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get(aisec.HeaderTsgID) != "555666777" {
				t.Errorf("x-tsg-id = %q, want 555666777", r.Header.Get(aisec.HeaderTsgID))
			}
			_, _ = io.WriteString(w, `{"count":0,"items":[]}`)
		})
		t.Setenv("PANW_IAM_CLIENT_ID", "")
		t.Setenv("PANW_IAM_CLIENT_SECRET", "")
		t.Setenv("PANW_IAM_TSG_ID", "")
		t.Setenv("PANW_IAM_TOKEN_ENDPOINT", "")
		t.Setenv("PANW_IAM_ENDPOINT", "")
		t.Setenv("PANW_MGMT_CLIENT_ID", "mgmt-id")
		t.Setenv("PANW_MGMT_CLIENT_SECRET", "mgmt-secret")
		t.Setenv("PANW_MGMT_TSG_ID", "555666777")
		t.Setenv("PANW_MGMT_TOKEN_ENDPOINT", tokenServer.URL)

		client, err := NewClient(Opts{Endpoint: apiServer.URL})
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}
		if _, err := client.Scopes.List(context.Background()); err != nil {
			t.Fatalf("Scopes.List failed: %v", err)
		}
	})

	t.Run("rejects insecure non-loopback endpoint", func(t *testing.T) {
		_, err := NewClient(Opts{
			ClientID:     "id",
			ClientSecret: "secret",
			TsgID:        "123456",
			Endpoint:     "http://example.com/iam/v1",
		})
		var sdkErr *aisec.AISecSDKError
		if !errors.As(err, &sdkErr) || sdkErr.ErrorType != aisec.UserRequestPayloadError {
			t.Fatalf("expected UserRequestPayloadError, got %v", err)
		}
	})
}

func TestIAMScopeResource_MetadataMarshalingAndAdditionalFields(t *testing.T) {
	t.Run("omits metadata when nil", func(t *testing.T) {
		res := IAMScopeResource{
			ResourceType: string(ResourceTypeAIRSWorkspace),
			ResourceID:   "550e8400-e29b-41d4-a716-446655440000",
		}
		raw, err := json.Marshal(res)
		if err != nil {
			t.Fatalf("Marshal failed: %v", err)
		}
		var obj map[string]any
		if err := json.Unmarshal(raw, &obj); err != nil {
			t.Fatalf("Unmarshal failed: %v", err)
		}
		if _, exists := obj["metadata"]; exists {
			t.Fatalf("expected metadata key to be omitted when nil, got %s", string(raw))
		}
		if obj["resource_type"] != "airs_workspace" || obj["resource_id"] != "550e8400-e29b-41d4-a716-446655440000" {
			t.Fatalf("unexpected marshaled object: %s", string(raw))
		}
	})

	t.Run("preserves non-nil empty metadata slice", func(t *testing.T) {
		res := IAMScopeResource{
			ResourceType: string(ResourceTypeAIRSWorkspace),
			ResourceID:   "550e8400-e29b-41d4-a716-446655440000",
			Metadata:     []any{},
		}
		raw, err := json.Marshal(res)
		if err != nil {
			t.Fatalf("Marshal failed: %v", err)
		}
		var obj map[string]any
		if err := json.Unmarshal(raw, &obj); err != nil {
			t.Fatalf("Unmarshal failed: %v", err)
		}
		meta, exists := obj["metadata"]
		if !exists {
			t.Fatalf("expected non-nil empty metadata slice to be preserved, got %s", string(raw))
		}
		if !reflect.DeepEqual(meta, []any{}) {
			t.Fatalf("metadata = %#v, want []any{}", meta)
		}
	})

	t.Run("preserves non-empty metadata and AdditionalFields", func(t *testing.T) {
		input := `{"resource_type":"airs_workspace","resource_id":"550e8400-e29b-41d4-a716-446655440000","metadata":["keep"],"extra":"value"}`
		var res IAMScopeResource
		if err := json.Unmarshal([]byte(input), &res); err != nil {
			t.Fatalf("Unmarshal failed: %v", err)
		}
		if !reflect.DeepEqual(res.Metadata, []any{"keep"}) {
			t.Fatalf("Metadata = %#v", res.Metadata)
		}
		if string(res.AdditionalFields["extra"]) != `"value"` {
			t.Fatalf("AdditionalFields = %#v", res.AdditionalFields)
		}
		roundtrip, err := json.Marshal(res)
		if err != nil {
			t.Fatalf("Marshal failed: %v", err)
		}
		var obj map[string]any
		_ = json.Unmarshal(roundtrip, &obj)
		if obj["extra"] != "value" || !reflect.DeepEqual(obj["metadata"], []any{"keep"}) {
			t.Fatalf("roundtrip lost fields: %s", string(roundtrip))
		}
	})
}

func TestScopesClient_BindAndUnbindWorkspace(t *testing.T) {
	const workspaceUUID = "550e8400-e29b-41d4-a716-446655440000"
	const otherUUID = "660e8400-e29b-41d4-a716-446655440001"

	t.Run("rejects workspace slug before HTTP", func(t *testing.T) {
		client, err := NewClient(Opts{
			ClientID:      "id",
			ClientSecret:  "secret",
			TsgID:         "123456",
			Endpoint:      "http://127.0.0.1:1",
			TokenEndpoint: "http://127.0.0.1:1",
		})
		if err != nil {
			t.Fatal(err)
		}
		for _, bad := range []string{"ws-test-abc123", "", "not-a-uuid"} {
			_, err := client.Scopes.BindWorkspace(context.Background(), "ws_scope_1", bad)
			var sdkErr *aisec.AISecSDKError
			if !errors.As(err, &sdkErr) || sdkErr.ErrorType != aisec.UserRequestPayloadError {
				t.Errorf("BindWorkspace(%q): expected UserRequestPayloadError, got %v", bad, err)
			}
		}
	})

	t.Run("binds airs_workspace UUID idempotently with omitted metadata", func(t *testing.T) {
		var currentResources []map[string]any
		currentResources = []map[string]any{
			{"resource_type": "custom_app", "resource_id": "app-1", "metadata": []any{"keep"}},
		}
		var putBodies []map[string]any

		tokenServer, apiServer := newTestServers(t, func(w http.ResponseWriter, r *http.Request) {
			switch r.Method + " " + r.URL.Path {
			case "GET /scopes/ws_scope_1":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"name":        "ws_scope_1",
					"description": "preserve me",
					"resources":   currentResources,
					"tsg_id":      "123456",
					"id":          "ws_scope_1:123456",
				})
			case "PUT /scopes/ws_scope_1":
				var body map[string]any
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Fatalf("decode PUT body: %v", err)
				}
				putBodies = append(putBodies, body)
				rawRes, _ := json.Marshal(body["resources"])
				var next []map[string]any
				_ = json.Unmarshal(rawRes, &next)
				currentResources = next
				_ = json.NewEncoder(w).Encode(map[string]any{
					"name":        "ws_scope_1",
					"description": body["description"],
					"resources":   currentResources,
					"tsg_id":      "123456",
					"id":          "ws_scope_1:123456",
				})
			default:
				t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
			}
		})

		client, err := NewClient(Opts{
			ClientID:      "id",
			ClientSecret:  "secret",
			TsgID:         "123456",
			Endpoint:      apiServer.URL,
			TokenEndpoint: tokenServer.URL,
		})
		if err != nil {
			t.Fatal(err)
		}

		// First bind adds airs_workspace + UUID without metadata key.
		scope, err := client.Scopes.BindWorkspace(context.Background(), "ws_scope_1", workspaceUUID)
		if err != nil {
			t.Fatalf("first BindWorkspace failed: %v", err)
		}
		if scope.Description != "preserve me" || len(scope.Resources) != 2 {
			t.Fatalf("unexpected scope after first bind: %#v", scope)
		}
		firstResources := putBodies[0]["resources"].([]any)
		added := firstResources[1].(map[string]any)
		if added["resource_type"] != "airs_workspace" || added["resource_id"] != workspaceUUID {
			t.Fatalf("unexpected added resource: %#v", added)
		}
		if _, hasMeta := added["metadata"]; hasMeta {
			t.Fatalf("newly bound airs_workspace must omit metadata key, got %#v", added)
		}
		preserved := firstResources[0].(map[string]any)
		if !reflect.DeepEqual(preserved["metadata"], []any{"keep"}) {
			t.Fatalf("existing resource metadata must be preserved: %#v", preserved)
		}

		// Second bind with same UUID is idempotent (no duplicate added).
		scope2, err := client.Scopes.BindWorkspace(context.Background(), "ws_scope_1", workspaceUUID)
		if err != nil {
			t.Fatalf("second BindWorkspace failed: %v", err)
		}
		if len(scope2.Resources) != 2 {
			t.Fatalf("duplicate binding added: %#v", scope2.Resources)
		}

		// BindResource with custom resource type adds without duplicating.
		scope3, err := client.Scopes.BindResource(context.Background(), "ws_scope_1", IAMScopeResource{
			ResourceType: "custom_resource",
			ResourceID:   "res-42",
		})
		if err != nil {
			t.Fatalf("BindResource failed: %v", err)
		}
		if len(scope3.Resources) != 3 {
			t.Fatalf("expected 3 resources, got %#v", scope3.Resources)
		}

		// UnbindWorkspace removes only the matching workspace binding.
		scope4, err := client.Scopes.UnbindWorkspace(context.Background(), "ws_scope_1", workspaceUUID)
		if err != nil {
			t.Fatalf("UnbindWorkspace failed: %v", err)
		}
		if len(scope4.Resources) != 2 {
			t.Fatalf("expected 2 resources after unbind, got %#v", scope4.Resources)
		}

		// Unbinding absent UUID is idempotent.
		scope5, err := client.Scopes.UnbindWorkspace(context.Background(), "ws_scope_1", otherUUID)
		if err != nil {
			t.Fatalf("idempotent UnbindWorkspace failed: %v", err)
		}
		if len(scope5.Resources) != 2 {
			t.Fatalf("expected 2 resources after idempotent unbind, got %#v", scope5.Resources)
		}

		// UnbindResource removes custom resource while keeping app-1.
		scope6, err := client.Scopes.UnbindResource(context.Background(), "ws_scope_1", IAMScopeResourceType("custom_resource"), "res-42")
		if err != nil {
			t.Fatalf("UnbindResource failed: %v", err)
		}
		if len(scope6.Resources) != 1 || scope6.Resources[0].ResourceID != "app-1" || scope6.Description != "preserve me" {
			t.Fatalf("unexpected remaining scope: %#v", scope6)
		}
	})
}

func TestScopesClient_NoRetryOnMutations(t *testing.T) {
	var postHits, putHits, deleteHits atomic.Int32
	tokenServer, apiServer := newTestServers(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost:
			postHits.Add(1)
		case http.MethodPut:
			putHits.Add(1)
		case http.MethodDelete:
			deleteHits.Add(1)
		}
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, `{"message":"internal error"}`)
	})

	client, err := NewClient(Opts{
		ClientID:      "id",
		ClientSecret:  "secret",
		TsgID:         "123456",
		Endpoint:      apiServer.URL,
		TokenEndpoint: tokenServer.URL,
		NumRetries:    3,
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := client.Scopes.Create(context.Background(), IAMScopeCreateInput{Name: "ws_scope_1"}); err == nil {
		t.Fatal("expected Create error")
	}
	if _, err := client.Scopes.Update(context.Background(), "ws_scope_1", IAMScopeUpdateInput{}); err == nil {
		t.Fatal("expected Update error")
	}
	if err := client.Scopes.Delete(context.Background(), "ws_scope_1"); err == nil {
		t.Fatal("expected Delete error")
	}

	if postHits.Load() != 1 || putHits.Load() != 1 || deleteHits.Load() != 1 {
		t.Fatalf("mutations must not retry: post=%d put=%d delete=%d", postHits.Load(), putHits.Load(), deleteHits.Load())
	}
}

func TestGenerateWorkspaceScopeName(t *testing.T) {
	name, err := GenerateWorkspaceScopeName("My Prod Workspace!")
	if err != nil {
		t.Fatalf("GenerateWorkspaceScopeName failed: %v", err)
	}
	if !regexp.MustCompile(`^ws_my_prod_workspace_[a-z0-9]{6}$`).MatchString(name) {
		t.Fatalf("unexpected generated scope name: %q", name)
	}
	if err := ValidateScopeName(name); err != nil {
		t.Fatalf("generated scope name failed validation: %v", err)
	}
	fallback, err := GenerateWorkspaceScopeName("!!!")
	if err != nil {
		t.Fatalf("fallback GenerateWorkspaceScopeName failed: %v", err)
	}
	if !strings.HasPrefix(fallback, "ws_workspace_") {
		t.Fatalf("unexpected fallback scope name: %q", fallback)
	}
}

func TestScopesClient_EdgeCasesAndHTTPErrors(t *testing.T) {
	if ResourceTypeAIRSWorkspace.String() != "airs_workspace" {
		t.Fatalf("unexpected String(): %q", ResourceTypeAIRSWorkspace.String())
	}

	// IAMScope and IAMScopeListResponse AdditionalFields round-trip
	var scope IAMScope
	if err := json.Unmarshal([]byte(`{"name":"ws_1","description":"d","resources":[],"tsg_id":"123","id":"ws_1:123","scope_extra":42}`), &scope); err != nil {
		t.Fatalf("Unmarshal IAMScope: %v", err)
	}
	b, err := json.Marshal(scope)
	if err != nil {
		t.Fatalf("Marshal IAMScope: %v", err)
	}
	if !strings.Contains(string(b), `"scope_extra":42`) {
		t.Fatalf("IAMScope AdditionalFields lost: %s", string(b))
	}

	var listResp IAMScopeListResponse
	if err := json.Unmarshal([]byte(`{"count":0,"items":[],"next_token":"abc"}`), &listResp); err != nil {
		t.Fatalf("Unmarshal IAMScopeListResponse: %v", err)
	}
	lb, err := json.Marshal(listResp)
	if err != nil {
		t.Fatalf("Marshal IAMScopeListResponse: %v", err)
	}
	if !strings.Contains(string(lb), `"next_token":"abc"`) {
		t.Fatalf("IAMScopeListResponse AdditionalFields lost: %s", string(lb))
	}

	// Validation rejections before HTTP
	offlineClient, err := NewClient(Opts{
		ClientID:      "id",
		ClientSecret:  "secret",
		TsgID:         "123456",
		Endpoint:      "http://127.0.0.1:1",
		TokenEndpoint: "http://127.0.0.1:1",
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	assertValidation := func(label string, err error) {
		t.Helper()
		var sdkErr *aisec.AISecSDKError
		if !errors.As(err, &sdkErr) || sdkErr.ErrorType != aisec.UserRequestPayloadError {
			t.Errorf("%s: got %v, want UserRequestPayloadError", label, err)
		}
	}
	_, err = offlineClient.Scopes.Get(ctx, "bad:composite")
	assertValidation("Get composite", err)
	_, err = offlineClient.Scopes.Create(ctx, IAMScopeCreateInput{Name: "ws_ok", Resources: []IAMScopeResource{{ResourceType: "", ResourceID: "x"}}})
	assertValidation("Create blank resource type", err)
	_, err = offlineClient.Scopes.Update(ctx, "bad:composite", IAMScopeUpdateInput{})
	assertValidation("Update composite", err)
	_, err = offlineClient.Scopes.BindResource(ctx, "ws_ok", IAMScopeResource{ResourceType: "airs_workspace", ResourceID: "ws-slug"})
	assertValidation("BindResource airs_workspace slug", err)
	_, err = offlineClient.Scopes.BindResource(ctx, "ws_ok", IAMScopeResource{ResourceType: " bad ", ResourceID: "x"})
	assertValidation("BindResource padded type", err)
	_, err = offlineClient.Scopes.BindResource(ctx, "ws_ok", IAMScopeResource{ResourceType: "custom", ResourceID: "bad\nid"})
	assertValidation("BindResource control char ID", err)
	_, err = offlineClient.Scopes.UnbindResource(ctx, "ws_ok", ResourceTypeAIRSWorkspace, "not-uuid")
	assertValidation("UnbindResource airs_workspace non-uuid", err)
	err = offlineClient.Scopes.Delete(ctx, "bad:composite")
	assertValidation("Delete composite", err)

	// HTTP 404 / 409 error mapping
	tokenServer, apiServer := newTestServers(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"message":"scope not found"}`)
		case http.MethodPost:
			w.WriteHeader(http.StatusConflict)
			_, _ = io.WriteString(w, `{"message":"scope already exists"}`)
		case http.MethodDelete:
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"message":"forbidden"}`)
		}
	})
	client, err := NewClient(Opts{
		ClientID:      "id",
		ClientSecret:  "secret",
		TsgID:         "123456",
		Endpoint:      apiServer.URL,
		TokenEndpoint: tokenServer.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Scopes.Get(ctx, "ws_missing"); !errors.Is(err, aisec.ErrNotFound) {
		t.Fatalf("Get 404: got %v, want ErrNotFound", err)
	}
	if _, err := client.Scopes.Create(ctx, IAMScopeCreateInput{Name: "ws_dup"}); !errors.Is(err, aisec.ErrConflict) {
		t.Fatalf("Create 409: got %v, want ErrConflict", err)
	}
	if err := client.Scopes.Delete(ctx, "ws_denied"); !errors.Is(err, aisec.ErrForbidden) {
		t.Fatalf("Delete 403: got %v, want ErrForbidden", err)
	}
}
