package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/cdot65/prisma-airs-go/aisec"
)

const testPolicyUUID = "550e8400-e29b-41d4-a716-446655440000"

func validCreateAccessPolicy() CreateAccessPolicy {
	eff := AccessPolicyEffectAllow
	en := true
	return CreateAccessPolicy{
		Name: "allow-mcp-tools",
		Subjects: []AccessPolicySubject{
			{Type: AccessPolicySubjectKindUser, ID: "user-123"},
		},
		Targets: []AccessPolicyTarget{
			NewMCPServerAccessPolicyTarget("srv-1", AccessPolicySelectionNames("read_docs")),
		},
		Description: aisec.Value("Allow user-123 to call read_docs"),
		Effect:      &eff,
		Enabled:     &en,
	}
}

func TestAccessPoliciesClientSCMManagedCRUD(t *testing.T) {
	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(aisec.HeaderTsgID) != "" {
			t.Error("x-tsg-id leaked to token endpoint")
		}
		_, _ = w.Write([]byte(`{"access_token":"scm-tok","expires_in":3600}`))
	}))
	defer tokenServer.Close()

	var methods []string
	apiServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer scm-tok" || r.Header.Get(aisec.HeaderTsgID) != "tenant-1" {
			t.Errorf("missing SCM auth headers: auth=%q tsg=%q", r.Header.Get("Authorization"), r.Header.Get(aisec.HeaderTsgID))
		}
		methods = append(methods, r.Method+" "+r.URL.RequestURI())
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/policies/access":
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			if body["name"] != "allow-mcp-tools" || body["effect"] != "allow" {
				t.Errorf("unexpected create body: %#v", body)
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"` + testPolicyUUID + `","object":"access_policy"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/policies/access":
			if r.URL.Query().Get("effect") != "allow" || r.URL.Query().Get("enabled") != "true" || r.URL.Query().Get("page_size") != "25" {
				t.Errorf("unexpected query: %s", r.URL.RawQuery)
			}
			_, _ = w.Write([]byte(`{"object":"list","total":1,"data":[{"id":"` + testPolicyUUID + `","name":"allow-mcp-tools","description":null,"enabled":true,"effect":"allow","version":1}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/policies/access/"+testPolicyUUID:
			_, _ = w.Write([]byte(`{
				"id": "` + testPolicyUUID + `",
				"name": "allow-mcp-tools",
				"description": null,
				"enabled": true,
				"effect": "allow",
				"version": 1,
				"subjects": [{"type":"user","id":"user-123","name":"Alice","email":null}],
				"targets": [
					{"type":"mcp_server","server_id":"srv-1","tools":["read_docs"]},
					{"type":"provider","provider_id":"prov-1","models":"ALL"},
					{"type":"future_target","custom_field":42}
				],
				"extra_vendor_flag": true
			}`))
		case r.Method == http.MethodPut && r.URL.Path == "/policies/access/"+testPolicyUUID:
			_, _ = w.Write([]byte(`{"id":"` + testPolicyUUID + `","version":2}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/policies/access/"+testPolicyUUID:
			_, _ = w.Write([]byte(`{"id":"` + testPolicyUUID + `","deleted":true}`))
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.RequestURI())
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer apiServer.Close()

	client, err := NewClient(Opts{
		ClientID:      "id",
		ClientSecret:  "secret",
		TsgID:         "tenant-1",
		TokenEndpoint: tokenServer.URL,
		DataEndpoint:  apiServer.URL,
		AdminEndpoint: apiServer.URL,
		HTTPClient:    apiServer.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	created, err := client.AccessPolicies.Create(ctx, validCreateAccessPolicy())
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if created.ID == nil || *created.ID != testPolicyUUID {
		t.Fatalf("created = %#v", created)
	}

	eff := AccessPolicyEffectAllow
	en := true
	pageSize := uint64(25)
	page, err := client.AccessPolicies.List(ctx, &AccessPolicyListOptions{
		Effect:   &eff,
		Enabled:  &en,
		PageSize: &pageSize,
	})
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if page.Total == nil || *page.Total != 1 || page.Data == nil || len(*page.Data) != 1 {
		t.Fatalf("page = %#v", page)
	}
	if !(*page.Data)[0].Description.IsNull() {
		t.Fatalf("expected explicit null description on list item")
	}

	pol, err := client.AccessPolicies.Get(ctx, testPolicyUUID)
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	if pol.Version == nil || *pol.Version != 1 || pol.Targets == nil || len(*pol.Targets) != 3 {
		t.Fatalf("pol = %#v", pol)
	}
	if (*pol.Targets)[0].MCPServer == nil || (*pol.Targets)[1].Provider == nil || (*pol.Targets)[2].Unknown == nil {
		t.Fatalf("targets did not preserve known and unknown variants: %#v", *pol.Targets)
	}
	if pol.Extra["extra_vendor_flag"] != true {
		t.Fatalf("extra field lost: %#v", pol.Extra)
	}

	updated, err := client.AccessPolicies.Update(ctx, testPolicyUUID, UpdateAccessPolicy{
		Version:  1,
		Subjects: []AccessPolicySubject{{Type: AccessPolicySubjectKindUser, ID: "user-123"}},
		Targets:  []AccessPolicyTarget{NewProviderAccessPolicyTarget("prov-1", nil)},
	})
	if err != nil {
		t.Fatalf("Update() error = %v", err)
	}
	if updated["version"] != float64(2) {
		t.Fatalf("updated = %#v", updated)
	}

	deleted, err := client.AccessPolicies.Delete(ctx, testPolicyUUID)
	if err != nil {
		t.Fatalf("Delete() error = %v", err)
	}
	if deleted["deleted"] != true {
		t.Fatalf("deleted = %#v", deleted)
	}
	if len(methods) != 5 {
		t.Fatalf("expected 5 calls, got %v", methods)
	}
}

func TestAccessPoliciesStandaloneKeyAuthAndNoRedirects(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		if r.Header.Get("x-portkey-api-key") != "pk-control-key" {
			t.Errorf("x-portkey-api-key = %q", r.Header.Get("x-portkey-api-key"))
		}
		if r.Header.Get("Authorization") != "" || r.Header.Get(aisec.HeaderTsgID) != "" {
			t.Error("SCM auth leaked onto standalone key-authenticated AccessPoliciesClient")
		}
		if r.Method == http.MethodPut {
			// Verify 409 conflict is returned unchanged without retries or merges.
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"message":"version conflict"}`))
			return
		}
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"message":"unavailable"}`))
			return
		}
		_, _ = w.Write([]byte(`{"object":"list","total":0,"data":[]}`))
	}))
	defer srv.Close()

	// Missing endpoint or API key fails closed.
	if _, err := NewAccessPoliciesClient(AccessPoliciesOpts{Endpoint: srv.URL}); err == nil {
		t.Fatal("expected error when APIKey missing")
	}
	if _, err := NewAccessPoliciesClient(AccessPoliciesOpts{APIKey: "pk-control-key"}); err == nil {
		t.Fatal("expected error when Endpoint missing")
	}

	c, err := NewAccessPoliciesClient(AccessPoliciesOpts{
		Endpoint:   srv.URL,
		APIKey:     "pk-control-key",
		NumRetries: 3,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.List(context.Background(), nil); err != nil {
		t.Fatalf("List() error = %v", err)
	}

	// 409 conflict returns unchanged.
	_, err = c.Update(context.Background(), testPolicyUUID, UpdateAccessPolicy{
		Version:  1,
		Subjects: []AccessPolicySubject{{Type: AccessPolicySubjectKindUser, ID: "u-1"}},
		Targets:  []AccessPolicyTarget{NewProviderAccessPolicyTarget("p-1", nil)},
	})
	var sdkErr *aisec.AISecSDKError
	if !errors.As(err, &sdkErr) || sdkErr.StatusCode != http.StatusConflict {
		t.Fatalf("Update 409 got %v", err)
	}

	// DELETE 503 must NEVER retry even with NumRetries=3.
	before := attempts.Load()
	_, err = c.Delete(context.Background(), testPolicyUUID)
	if !errors.As(err, &sdkErr) || sdkErr.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("Delete 503 got %v", err)
	}
	if attempts.Load()-before != 1 {
		t.Fatalf("DELETE retried: delta=%d, want 1", attempts.Load()-before)
	}

	// Redirects must be blocked on standalone key-authenticated client.
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://evil.example/policies", http.StatusFound)
	}))
	defer redirSrv.Close()
	redirClient, err := NewAccessPoliciesClient(AccessPoliciesOpts{Endpoint: redirSrv.URL, APIKey: "pk-key"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := redirClient.List(context.Background(), nil); err == nil {
		t.Fatal("expected redirect error on standalone AccessPoliciesClient")
	}

	// Selection and target round-trip tests.
	allSel := AccessPolicySelectionAll()
	rawAll, err := json.Marshal(allSel)
	if err != nil || string(rawAll) != `"ALL"` {
		t.Fatalf("Marshal(ALL) = %s, err = %v", rawAll, err)
	}
	var decodedAll AccessPolicySelection
	if err := json.Unmarshal(rawAll, &decodedAll); err != nil || !decodedAll.All {
		t.Fatalf("Unmarshal(ALL) = %#v, err = %v", decodedAll, err)
	}
	namesSel := AccessPolicySelectionNames("tool_a", "tool_b")
	rawNames, err := json.Marshal(namesSel)
	if err != nil || string(rawNames) != `["tool_a","tool_b"]` {
		t.Fatalf("Marshal(names) = %s, err = %v", rawNames, err)
	}
	var decodedNames AccessPolicySelection
	if err := json.Unmarshal(rawNames, &decodedNames); err != nil || len(decodedNames.Names) != 2 {
		t.Fatalf("Unmarshal(names) = %#v, err = %v", decodedNames, err)
	}
}

func TestAccessPoliciesValidationParityWithSCMSdkRs(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	c, err := NewAccessPoliciesClient(AccessPoliciesOpts{Endpoint: srv.URL, APIKey: "pk-key"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// Invalid UUID on Get/Update/Delete
	if _, err := c.Get(ctx, "not-a-uuid"); err == nil {
		t.Error("Get accepted non-UUID")
	}
	if _, err := c.Delete(ctx, "../escape"); err == nil {
		t.Error("Delete accepted path traversal")
	}

	// Name too long (>64 runes) or empty
	badName := validCreateAccessPolicy()
	badName.Name = strings.Repeat("a", 65)
	if _, err := c.Create(ctx, badName); err == nil {
		t.Error("Create accepted 65-char name")
	}

	// Description >256 runes
	badDesc := validCreateAccessPolicy()
	badDesc.Description = aisec.Value(strings.Repeat("d", 257))
	if _, err := c.Create(ctx, badDesc); err == nil {
		t.Error("Create accepted 257-char description")
	}

	// Allow policy without specific subject (only user:ANY) rejected.
	allowAny := validCreateAccessPolicy()
	allowAny.Subjects = []AccessPolicySubject{{Type: AccessPolicySubjectKindUser, ID: "ANY"}}
	if _, err := c.Create(ctx, allowAny); err == nil {
		t.Error("Create accepted allow policy with only ANY subject")
	}

	// Group with ID="ANY" rejected even on deny.
	deny := AccessPolicyEffectDeny
	groupAny := validCreateAccessPolicy()
	groupAny.Effect = &deny
	groupAny.Subjects = []AccessPolicySubject{{Type: AccessPolicySubjectKindGroup, ID: "ANY"}}
	if _, err := c.Create(ctx, groupAny); err == nil {
		t.Error("Create accepted group:ANY subject")
	}

	// Empty tools selection on mcp_server rejected.
	emptyTools := validCreateAccessPolicy()
	emptyTools.Targets = []AccessPolicyTarget{NewMCPServerAccessPolicyTarget("srv-1", AccessPolicySelection{})}
	if _, err := c.Create(ctx, emptyTools); err == nil {
		t.Error("Create accepted empty mcp_server tools selection")
	}

	// Extension overriding known field rejected.
	badExtra := validCreateAccessPolicy()
	badExtra.Extra = AccessPolicyExtensions{"name": "override"}
	if _, err := c.Create(ctx, badExtra); err == nil {
		t.Error("Create accepted extension overriding known field")
	}

	// Update with version 0 rejected.
	if _, err := c.Update(ctx, testPolicyUUID, UpdateAccessPolicy{
		Version:  0,
		Subjects: []AccessPolicySubject{{Type: AccessPolicySubjectKindUser, ID: "u-1"}},
		Targets:  []AccessPolicyTarget{NewProviderAccessPolicyTarget("p-1", nil)},
	}); err == nil {
		t.Error("Update accepted version=0")
	}

	// List with invalid RFC3339 start_time or over-long user_id rejected.
	badTime := "not-a-timestamp"
	if _, err := c.List(ctx, &AccessPolicyListOptions{StartTime: &badTime}); err == nil {
		t.Error("List accepted invalid start_time")
	}
	longUser := strings.Repeat("u", 37)
	if _, err := c.List(ctx, &AccessPolicyListOptions{UserID: &longUser}); err == nil {
		t.Error("List accepted 37-char user_id")
	}

	if calls.Load() != 0 {
		t.Fatalf("expected 0 network calls on validation failures, got %d", calls.Load())
	}

	// Verify deny policy with user:ANY + agent:ANY IS accepted and sent!
	denyAny := validCreateAccessPolicy()
	denyAny.Effect = &deny
	denyAny.Subjects = []AccessPolicySubject{
		{Type: AccessPolicySubjectKindUser, ID: "ANY"},
		{Type: AccessPolicySubjectKindAgent, ID: "ANY"},
	}
	if _, err := c.Create(ctx, denyAny); err != nil {
		t.Fatalf("expected deny with user:ANY + agent:ANY to succeed, got %v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected 1 network call, got %d", calls.Load())
	}
}

func TestAccessPoliciesClientZeroMutationRetriesSCM(t *testing.T) {
	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"access_token":"scm-tok","expires_in":3600}`))
	}))
	defer tokenServer.Close()

	var attempts atomic.Int32
	apiServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"message":"server error"}`))
	}))
	defer apiServer.Close()

	c, err := NewClient(Opts{
		ClientID:      "id",
		ClientSecret:  "secret",
		TsgID:         "tenant",
		TokenEndpoint: tokenServer.URL,
		DataEndpoint:  apiServer.URL,
		AdminEndpoint: apiServer.URL,
		NumRetries:    3,
		HTTPClient:    apiServer.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.AccessPolicies.Create(context.Background(), validCreateAccessPolicy()); err == nil {
		t.Fatal("expected 500 error")
	}
	if attempts.Load() != 1 {
		t.Fatalf("POST /policies/access retried on SCM client: attempts=%d, want 1", attempts.Load())
	}

	// Also confirm WithWorkspace("bad-uuid") fails closed before any network call.
	attempts.Store(0)
	_, err = c.WithWorkspace("not-a-uuid").AccessPolicies.List(context.Background(), nil)
	var sdkErr *aisec.AISecSDKError
	if !errors.As(err, &sdkErr) || sdkErr.ErrorType != aisec.UserRequestPayloadError {
		t.Fatalf("WithWorkspace invalid UUID got %v, want UserRequestPayloadError", err)
	}
	if attempts.Load() != 0 {
		t.Fatalf("invalid WithWorkspace reached network: %d", attempts.Load())
	}
}
