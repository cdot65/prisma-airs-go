package gateway

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cdot65/prisma-airs-go/aisec"
	"github.com/cdot65/prisma-airs-go/aisec/gateway/schema"
)

const (
	testWSAlpha = "660e8400-e29b-41d4-a716-446655440000"
	testWSBeta  = "770e8400-e29b-41d4-a716-446655440000"
	testItemID  = "550e8400-e29b-41d4-a716-446655440000"
)

func newWorkspaceScopeTestClient(t *testing.T, handler func(plane string, w http.ResponseWriter, r *http.Request), extraOpts ...func(*Opts)) (*Client, *atomic.Int32) {
	t.Helper()
	var tokenCalls atomic.Int32
	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tokenCalls.Add(1)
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
	dataSrv := mk("data")
	adminSrv := mk("admin")
	iamSrv := mk("iam")
	wsSrv := mk("workspace")

	opts := Opts{
		ClientID:                 "id",
		ClientSecret:             "secret",
		TsgID:                    "1234567890",
		TokenEndpoint:            tokenSrv.URL,
		DataEndpoint:             dataSrv.URL,
		AdminEndpoint:            adminSrv.URL,
		IAMEndpoint:              iamSrv.URL,
		WorkspaceServiceEndpoint: wsSrv.URL,
		HTTPClient:               dataSrv.Client(),
	}
	for _, fn := range extraOpts {
		fn(&opts)
	}
	c, err := NewClient(opts)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return c, &tokenCalls
}

func TestWorkspaceScope_All43BoundRoutes(t *testing.T) {
	type routeCase struct {
		name   string
		method string
		path   string
		call   func(ctx context.Context, c *Client) error
	}

	ctx := context.Background()
	cases := []routeCase{
		// Configs (6)
		{"Configs.List", http.MethodGet, "/configs", func(ctx context.Context, c *Client) error {
			_, err := c.Configs.List(ctx, schema.ConfigsListOptions{})
			return err
		}},
		{"Configs.Create", http.MethodPost, "/configs", func(ctx context.Context, c *Client) error {
			_, err := c.Configs.Create(ctx, schema.ConfigsCreateRequest{Name: "cfg"})
			return err
		}},
		{"Configs.Get", http.MethodGet, "/configs/cfg-1", func(ctx context.Context, c *Client) error {
			_, err := c.Configs.Get(ctx, "cfg-1")
			return err
		}},
		{"Configs.Update", http.MethodPut, "/configs/cfg-1", func(ctx context.Context, c *Client) error {
			_, err := c.Configs.Update(ctx, "cfg-1", schema.ConfigsUpdateRequest{})
			return err
		}},
		{"Configs.Delete", http.MethodDelete, "/configs/cfg-1", func(ctx context.Context, c *Client) error {
			_, err := c.Configs.Delete(ctx, "cfg-1")
			return err
		}},
		{"Configs.ListVersions", http.MethodGet, "/configs/cfg-1/versions", func(ctx context.Context, c *Client) error {
			_, err := c.Configs.ListVersions(ctx, "cfg-1")
			return err
		}},

		// Guardrails (8)
		{"Guardrails.List", http.MethodGet, "/guardrails", func(ctx context.Context, c *Client) error {
			_, err := c.Guardrails.List(ctx, schema.GuardrailsListOptions{})
			return err
		}},
		{"Guardrails.Create", http.MethodPost, "/guardrails", func(ctx context.Context, c *Client) error {
			_, err := c.Guardrails.Create(ctx, schema.CreateGuardrailRequest{Name: "gr"})
			return err
		}},
		{"Guardrails.Get", http.MethodGet, "/guardrails/" + testItemID, func(ctx context.Context, c *Client) error {
			_, err := c.Guardrails.Get(ctx, testItemID)
			return err
		}},
		{"Guardrails.Update", http.MethodPut, "/guardrails/" + testItemID, func(ctx context.Context, c *Client) error {
			_, err := c.Guardrails.Update(ctx, testItemID, schema.UpdateGuardrailRequest{})
			return err
		}},
		{"Guardrails.Delete", http.MethodDelete, "/guardrails/" + testItemID, func(ctx context.Context, c *Client) error {
			return c.Guardrails.Delete(ctx, testItemID)
		}},
		{"Guardrails.ListMCPServers", http.MethodGet, "/guardrails/" + testItemID + "/mcp-servers", func(ctx context.Context, c *Client) error {
			_, err := c.Guardrails.ListMCPServers(ctx, testItemID)
			return err
		}},
		{"Guardrails.SetMCPServers", http.MethodPut, "/guardrails/" + testItemID + "/mcp-servers", func(ctx context.Context, c *Client) error {
			_, err := c.Guardrails.SetMCPServers(ctx, testItemID, schema.BulkSyncMCPServerMappingsRequest{})
			return err
		}},
		{"Guardrails.UpsertMCPServer", http.MethodPut, "/guardrails/" + testItemID + "/mcp-servers/srv-1", func(ctx context.Context, c *Client) error {
			_, err := c.Guardrails.UpsertMCPServer(ctx, testItemID, "srv-1", schema.UpsertMCPServerMappingRequest{})
			return err
		}},

		// MCPServers (12)
		{"MCPServers.List", http.MethodGet, "/mcp-servers", func(ctx context.Context, c *Client) error {
			_, err := c.MCPServers.List(ctx, schema.MCPServersListOptions{})
			return err
		}},
		{"MCPServers.Create", http.MethodPost, "/mcp-servers", func(ctx context.Context, c *Client) error {
			_, err := c.MCPServers.Create(ctx, schema.CreateMCPServer{Name: "srv", MCPIntegrationID: testItemID})
			return err
		}},
		{"MCPServers.Get", http.MethodGet, "/mcp-servers/srv-1", func(ctx context.Context, c *Client) error {
			_, err := c.MCPServers.Get(ctx, "srv-1")
			return err
		}},
		{"MCPServers.Update", http.MethodPut, "/mcp-servers/srv-1", func(ctx context.Context, c *Client) error {
			_, err := c.MCPServers.Update(ctx, "srv-1", schema.UpdateMCPServer{})
			return err
		}},
		{"MCPServers.Delete", http.MethodDelete, "/mcp-servers/srv-1", func(ctx context.Context, c *Client) error {
			_, err := c.MCPServers.Delete(ctx, "srv-1")
			return err
		}},
		{"MCPServers.Test", http.MethodPost, "/mcp-servers/srv-1/test", func(ctx context.Context, c *Client) error {
			_, err := c.MCPServers.Test(ctx, "srv-1")
			return err
		}},
		{"MCPServers.ListCapabilities", http.MethodGet, "/mcp-servers/srv-1/capabilities", func(ctx context.Context, c *Client) error {
			_, err := c.MCPServers.ListCapabilities(ctx, "srv-1", schema.MCPServersListCapabilitiesOptions{})
			return err
		}},
		{"MCPServers.SetCapabilities", http.MethodPut, "/mcp-servers/srv-1/capabilities", func(ctx context.Context, c *Client) error {
			_, err := c.MCPServers.SetCapabilities(ctx, "srv-1", schema.BulkUpdateMCPServerCapabilities{})
			return err
		}},
		{"MCPServers.ListUserAccess", http.MethodGet, "/mcp-servers/srv-1/user-access", func(ctx context.Context, c *Client) error {
			_, err := c.MCPServers.ListUserAccess(ctx, "srv-1", schema.MCPServersListUserAccessOptions{})
			return err
		}},
		{"MCPServers.SetUserAccess", http.MethodPut, "/mcp-servers/srv-1/user-access", func(ctx context.Context, c *Client) error {
			_, err := c.MCPServers.SetUserAccess(ctx, "srv-1", schema.BulkUpdateMCPServerUserAccess{})
			return err
		}},
		{"MCPServers.ListConnections", http.MethodGet, "/mcp-servers/srv-1/connections", func(ctx context.Context, c *Client) error {
			_, err := c.MCPServers.ListConnections(ctx, "srv-1", schema.MCPServersListConnectionsOptions{})
			return err
		}},
		{"MCPServers.DeleteConnections", http.MethodDelete, "/mcp-servers/srv-1/connections", func(ctx context.Context, c *Client) error {
			_, err := c.MCPServers.DeleteConnections(ctx, "srv-1", schema.MCPServersDeleteConnectionsOptions{})
			return err
		}},

		// RateLimits (5)
		{"RateLimits.List", http.MethodGet, "/policies/rate-limits", func(ctx context.Context, c *Client) error {
			_, err := c.RateLimits.List(ctx, schema.RateLimitsListOptions{})
			return err
		}},
		{"RateLimits.Create", http.MethodPost, "/policies/rate-limits", func(ctx context.Context, c *Client) error {
			_, err := c.RateLimits.Create(ctx, schema.CreateRateLimitsPolicyRequest{})
			return err
		}},
		{"RateLimits.Get", http.MethodGet, "/policies/rate-limits/rl-1", func(ctx context.Context, c *Client) error {
			_, err := c.RateLimits.Get(ctx, "rl-1", schema.RateLimitsGetOptions{})
			return err
		}},
		{"RateLimits.Update", http.MethodPut, "/policies/rate-limits/rl-1", func(ctx context.Context, c *Client) error {
			_, err := c.RateLimits.Update(ctx, "rl-1", schema.UpdateRateLimitsPolicyRequest{})
			return err
		}},
		{"RateLimits.Delete", http.MethodDelete, "/policies/rate-limits/rl-1", func(ctx context.Context, c *Client) error {
			_, err := c.RateLimits.Delete(ctx, "rl-1")
			return err
		}},

		// UsageLimits (7)
		{"UsageLimits.List", http.MethodGet, "/policies/usage-limits", func(ctx context.Context, c *Client) error {
			_, err := c.UsageLimits.List(ctx, schema.UsageLimitsListOptions{})
			return err
		}},
		{"UsageLimits.Create", http.MethodPost, "/policies/usage-limits", func(ctx context.Context, c *Client) error {
			_, err := c.UsageLimits.Create(ctx, schema.CreateUsageLimitsPolicyRequest{})
			return err
		}},
		{"UsageLimits.Get", http.MethodGet, "/policies/usage-limits/ul-1", func(ctx context.Context, c *Client) error {
			_, err := c.UsageLimits.Get(ctx, "ul-1", schema.UsageLimitsGetOptions{})
			return err
		}},
		{"UsageLimits.Update", http.MethodPut, "/policies/usage-limits/ul-1", func(ctx context.Context, c *Client) error {
			_, err := c.UsageLimits.Update(ctx, "ul-1", schema.UpdateUsageLimitsPolicyRequest{})
			return err
		}},
		{"UsageLimits.Delete", http.MethodDelete, "/policies/usage-limits/ul-1", func(ctx context.Context, c *Client) error {
			_, err := c.UsageLimits.Delete(ctx, "ul-1")
			return err
		}},
		{"UsageLimits.ListEntities", http.MethodGet, "/policies/usage-limits/ul-1/entities", func(ctx context.Context, c *Client) error {
			_, err := c.UsageLimits.ListEntities(ctx, "ul-1", schema.UsageLimitsListEntitiesOptions{})
			return err
		}},
		{"UsageLimits.ResetEntity", http.MethodPut, "/policies/usage-limits/ul-1/entities/ent-1/reset", func(ctx context.Context, c *Client) error {
			_, err := c.UsageLimits.ResetEntity(ctx, "ul-1", "ent-1")
			return err
		}},

		// Providers (5)
		{"Providers.List", http.MethodGet, "/providers", func(ctx context.Context, c *Client) error {
			_, err := c.Providers.List(ctx, schema.ProvidersListOptions{})
			return err
		}},
		{"Providers.Create", http.MethodPost, "/providers", func(ctx context.Context, c *Client) error {
			_, err := c.Providers.Create(ctx, schema.ProvidersCreateRequest{Name: "p", IntegrationID: testItemID})
			return err
		}},
		{"Providers.Get", http.MethodGet, "/providers/prov-1", func(ctx context.Context, c *Client) error {
			_, err := c.Providers.Get(ctx, "prov-1", schema.ProvidersGetOptions{})
			return err
		}},
		{"Providers.Update", http.MethodPut, "/providers/prov-1", func(ctx context.Context, c *Client) error {
			_, err := c.Providers.Update(ctx, "prov-1", schema.ProvidersUpdateRequest{}, schema.ProvidersUpdateOptions{})
			return err
		}},
		{"Providers.Delete", http.MethodDelete, "/providers/prov-1", func(ctx context.Context, c *Client) error {
			_, err := c.Providers.Delete(ctx, "prov-1", schema.ProvidersDeleteOptions{})
			return err
		}},
	}

	if len(cases) != 43 {
		t.Fatalf("bound route count = %d, want 43", len(cases))
	}

	var mu sync.Mutex
	var lastPlane, lastMethod, lastPath string
	var lastQuery url.Values

	base, _ := newWorkspaceScopeTestClient(t, func(plane string, w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		lastPlane = plane
		lastMethod = r.Method
		lastPath = r.URL.Path
		lastQuery = r.URL.Query()
		mu.Unlock()
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"message":"probe"}`))
	})

	scoped := base.WithWorkspace(testWSAlpha)
	cleared := scoped.WithoutWorkspace()

	if base.WorkspaceID() != "" {
		t.Fatalf("parent WorkspaceID = %q, want empty", base.WorkspaceID())
	}
	if scoped.WorkspaceID() != testWSAlpha {
		t.Fatalf("scoped WorkspaceID = %q, want %q", scoped.WorkspaceID(), testWSAlpha)
	}
	if cleared.WorkspaceID() != "" {
		t.Fatalf("cleared WorkspaceID = %q, want empty", cleared.WorkspaceID())
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// 1. Scoped client injects workspace_id=<uuid>
			_ = tc.call(ctx, scoped)
			if lastPlane != "data" || lastMethod != tc.method || lastPath != tc.path {
				t.Fatalf("scoped route = %s %s %s, want data %s %s", lastPlane, lastMethod, lastPath, tc.method, tc.path)
			}
			got := lastQuery["workspace_id"]
			if len(got) != 1 || got[0] != testWSAlpha {
				t.Fatalf("scoped workspace_id query = %v, want [%s]", got, testWSAlpha)
			}

			// 2. Unscoped parent stays untouched
			_ = tc.call(ctx, base)
			if lastQuery.Has("workspace_id") {
				t.Fatalf("parent unexpectedly sent workspace_id=%v", lastQuery["workspace_id"])
			}

			// 3. WithoutWorkspace() clears workspace_id
			_ = tc.call(ctx, cleared)
			if lastQuery.Has("workspace_id") {
				t.Fatalf("WithoutWorkspace unexpectedly sent workspace_id=%v", lastQuery["workspace_id"])
			}
		})
	}
}

func TestWorkspaceScope_ExplicitOptOverridesClientDefault(t *testing.T) {
	var lastQuery url.Values
	base, _ := newWorkspaceScopeTestClient(t, func(_ string, w http.ResponseWriter, r *http.Request) {
		lastQuery = r.URL.Query()
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"message":"probe"}`))
	})
	scoped := base.WithWorkspace(testWSAlpha)
	explicit := testWSBeta
	ctx := context.Background()

	calls := []struct {
		name string
		fn   func()
	}{
		{"Guardrails.List", func() { _, _ = scoped.Guardrails.List(ctx, schema.GuardrailsListOptions{WorkspaceID: &explicit}) }},
		{"Configs.List", func() { _, _ = scoped.Configs.List(ctx, schema.ConfigsListOptions{WorkspaceID: &explicit}) }},
		{"Providers.List", func() { _, _ = scoped.Providers.List(ctx, schema.ProvidersListOptions{WorkspaceID: &explicit}) }},
		{"Providers.Get", func() { _, _ = scoped.Providers.Get(ctx, "p1", schema.ProvidersGetOptions{WorkspaceID: &explicit}) }},
		{"Providers.Update", func() {
			_, _ = scoped.Providers.Update(ctx, "p1", schema.ProvidersUpdateRequest{}, schema.ProvidersUpdateOptions{WorkspaceID: &explicit})
		}},
		{"Providers.Delete", func() {
			_, _ = scoped.Providers.Delete(ctx, "p1", schema.ProvidersDeleteOptions{WorkspaceID: &explicit})
		}},
		{"MCPServers.List", func() { _, _ = scoped.MCPServers.List(ctx, schema.MCPServersListOptions{WorkspaceID: &explicit}) }},
		{"MCPServers.ListConnections", func() {
			_, _ = scoped.MCPServers.ListConnections(ctx, "srv-1", schema.MCPServersListConnectionsOptions{WorkspaceID: &explicit})
		}},
		{"MCPServers.DeleteConnections", func() {
			_, _ = scoped.MCPServers.DeleteConnections(ctx, "srv-1", schema.MCPServersDeleteConnectionsOptions{WorkspaceID: &explicit})
		}},
		{"RateLimits.List", func() { _, _ = scoped.RateLimits.List(ctx, schema.RateLimitsListOptions{WorkspaceID: &explicit}) }},
		{"RateLimits.Get", func() {
			_, _ = scoped.RateLimits.Get(ctx, "rl-1", schema.RateLimitsGetOptions{WorkspaceID: &explicit})
		}},
		{"UsageLimits.List", func() { _, _ = scoped.UsageLimits.List(ctx, schema.UsageLimitsListOptions{WorkspaceID: &explicit}) }},
		{"UsageLimits.Get", func() {
			_, _ = scoped.UsageLimits.Get(ctx, "ul-1", schema.UsageLimitsGetOptions{WorkspaceID: &explicit})
		}},
	}

	for _, tc := range calls {
		t.Run(tc.name, func(t *testing.T) {
			tc.fn()
			got := lastQuery["workspace_id"]
			if len(got) != 1 || got[0] != testWSBeta {
				t.Fatalf("workspace_id = %v, want [%s]", got, testWSBeta)
			}
		})
	}
}

func TestWorkspaceScope_OrgAdminAndUnscopedRoutesNeverInjected(t *testing.T) {
	var lastQuery url.Values
	base, _ := newWorkspaceScopeTestClient(t, func(_ string, w http.ResponseWriter, r *http.Request) {
		lastQuery = r.URL.Query()
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"message":"probe"}`))
	})
	scoped := base.WithWorkspace(testWSAlpha)
	ctx := context.Background()
	now := time.Now().UTC()

	calls := []struct {
		name string
		fn   func()
	}{
		{"OrgGuardrails.Get", func() { _, _ = scoped.OrgGuardrails.Get(ctx, testItemID) }},
		{"Integrations.Get", func() { _, _ = scoped.Integrations.Get(ctx, testItemID) }},
		{"MCPIntegrations.Get", func() { _, _ = scoped.MCPIntegrations.Get(ctx, testItemID) }},
		{"SecretReferences.Get", func() { _, _ = scoped.SecretReferences.Get(ctx, testItemID) }},
		{"Deployments.Get", func() { _, _ = scoped.Deployments.Get(ctx, testItemID) }},
		{"Organisations.GetSelf", func() { _, _ = scoped.Organisations.GetSelf(ctx) }},
		{"Plugins.List", func() { _, _ = scoped.Plugins.List(ctx) }},
		{"AuditLogs.List", func() { _, _ = scoped.AuditLogs.List(ctx, AuditLogListOptions{Start: now.Add(-time.Hour), End: now}) }},
		{"EgressAllowlist.List", func() { _, _ = scoped.EgressAllowlist.List(ctx, EgressAllowlistListOptions{}) }},
		{"EgressAllowlist.Get", func() { _, _ = scoped.EgressAllowlist.Get(ctx, testItemID) }},
		{"Workspaces.List", func() { _, _ = scoped.Workspaces.List(ctx, WorkspaceListOptions{}) }},
		{"IAMScopes.List", func() { _, _ = scoped.IAMScopes.List(ctx) }},
		{"WorkspaceService.List", func() { _, _ = scoped.WorkspaceService.List(ctx, WorkspaceServiceListOptions{}) }},
		{"APIKeys.Get", func() { _, _ = scoped.APIKeys.Get(ctx, testItemID) }},
		{"APIKeys.GetForKind", func() { _, _ = scoped.APIKeys.GetForKind(ctx, APIKeyService, testItemID) }},
		{"LogExports.Get", func() { _, _ = scoped.LogExports.Get(ctx, "exp-1") }},
		{"Guardrails.GetCatalog", func() { _, _ = scoped.Guardrails.GetCatalog(ctx) }},
	}

	for _, tc := range calls {
		t.Run(tc.name, func(t *testing.T) {
			lastQuery = nil
			tc.fn()
			if lastQuery.Has("workspace_id") {
				t.Fatalf("%s unexpectedly injected workspace_id=%v", tc.name, lastQuery["workspace_id"])
			}
		})
	}
}

func TestWorkspaceScope_InvalidUUIDFailsClosedBeforeAuthAndHTTP(t *testing.T) {
	// 1. Constructor rejects invalid Opts.WorkspaceID immediately
	_, err := NewClient(Opts{
		ClientID:     "id",
		ClientSecret: "secret",
		TsgID:        "1234567890",
		WorkspaceID:  "not-a-uuid",
	})
	var sdkErr *aisec.AISecSDKError
	if !errors.As(err, &sdkErr) || sdkErr.ErrorType != aisec.UserRequestPayloadError {
		t.Fatalf("NewClient invalid WorkspaceID err = %v, want UserRequestPayloadError", err)
	}

	// 2. Valid Opts.WorkspaceID works
	var lastQuery url.Values
	var apiCalls atomic.Int32
	c, tokenCalls := newWorkspaceScopeTestClient(t, func(_ string, w http.ResponseWriter, r *http.Request) {
		apiCalls.Add(1)
		lastQuery = r.URL.Query()
		_, _ = w.Write([]byte(`{}`))
	}, func(o *Opts) { o.WorkspaceID = testWSAlpha })
	if c.WorkspaceID() != testWSAlpha {
		t.Fatalf("Opts.WorkspaceID not preserved: %q", c.WorkspaceID())
	}

	// 3. Invalid WithWorkspace fails closed before OAuth or HTTP
	ctx := context.Background()
	for _, bad := range []string{"", "workspace_default", "not-a-uuid", "660e8400e29b41d4a716446655440000 "} {
		derived := c.WithWorkspace(bad)
		if derived.WorkspaceID() != "" {
			t.Fatalf("invalid WithWorkspace(%q) exposed WorkspaceID=%q", bad, derived.WorkspaceID())
		}
		_, err := derived.Guardrails.Get(ctx, testItemID)
		if !errors.As(err, &sdkErr) || sdkErr.ErrorType != aisec.UserRequestPayloadError {
			t.Fatalf("WithWorkspace(%q).Guardrails.Get err = %v, want UserRequestPayloadError", bad, err)
		}
		_, err = derived.EgressAllowlist.List(ctx, EgressAllowlistListOptions{})
		if !errors.As(err, &sdkErr) || sdkErr.ErrorType != aisec.UserRequestPayloadError {
			t.Fatalf("WithWorkspace(%q).EgressAllowlist.List err = %v, want UserRequestPayloadError", bad, err)
		}
	}
	if tokenCalls.Load() != 0 || apiCalls.Load() != 0 {
		t.Fatalf("invalid WithWorkspace triggered network calls: token=%d api=%d", tokenCalls.Load(), apiCalls.Load())
	}

	// 4. WithoutWorkspace recovers from an invalid derived client
	recovered := c.WithWorkspace("not-a-uuid").WithoutWorkspace()
	if _, err := recovered.Configs.Get(ctx, "cfg-1"); err != nil {
		t.Fatalf("recovered.Configs.Get failed: %v", err)
	}
	if lastQuery.Has("workspace_id") {
		t.Fatalf("recovered client sent workspace_id=%v", lastQuery["workspace_id"])
	}
}

func TestWorkspaceScope_ConcurrentDerivedClientsShareOAuthToken(t *testing.T) {
	base, tokenCalls := newWorkspaceScopeTestClient(t, func(_ string, w http.ResponseWriter, r *http.Request) {
		ws := r.URL.Query().Get("workspace_id")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"` + ws + `"}`))
	})

	wsA := base.WithWorkspace(testWSAlpha)
	wsB := base.WithWorkspace(testWSBeta)
	plain := wsA.WithoutWorkspace()

	var wg sync.WaitGroup
	errs := make(chan error, 30)
	ctx := context.Background()
	for i := 0; i < 10; i++ {
		wg.Add(3)
		go func() {
			defer wg.Done()
			res, err := wsA.Configs.Get(ctx, "cfg-a")
			if err != nil {
				errs <- err
				return
			}
			if res.ID == nil || *res.ID != testWSAlpha {
				errs <- errors.New("wsA mismatch")
			}
		}()
		go func() {
			defer wg.Done()
			res, err := wsB.Configs.Get(ctx, "cfg-b")
			if err != nil {
				errs <- err
				return
			}
			if res.ID == nil || *res.ID != testWSBeta {
				errs <- errors.New("wsB mismatch")
			}
		}()
		go func() {
			defer wg.Done()
			res, err := plain.Configs.Get(ctx, "cfg-p")
			if err != nil {
				errs <- err
				return
			}
			if res.ID == nil || *res.ID != "" {
				errs <- errors.New("plain mismatch")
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
