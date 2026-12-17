package gateway

import (
	"fmt"
	"net/http"

	"github.com/cdot65/prisma-airs-go/aisec"
	"github.com/cdot65/prisma-airs-go/aisec/iam"
	"github.com/cdot65/prisma-airs-go/aisec/internal"
)

// Opts configures Gateway management, Workspace Service, and IAM access with shared SCM OAuth.
type Opts struct {
	ClientID, ClientSecret, TsgID, DataEndpoint, AdminEndpoint, TokenEndpoint string
	NumRetries                                                                int
	HTTPClient                                                                *http.Client
	IAMEndpoint                                                               string
	WorkspaceServiceEndpoint                                                  string
	// WorkspaceID optionally pins a default workspace UUID injected as the
	// workspace_id query parameter on all 43 workspace-bound control-plane routes.
	WorkspaceID             string
	Inference               *InferenceOpts
	DestinationPolicy       *aisec.DestinationPolicy
	WithoutResponseDefaults bool
}

// String formats Opts with ClientSecret and nested Inference APIKey redacted.
func (o Opts) String() string {
	inf := "<nil>"
	if o.Inference != nil {
		inf = o.Inference.String()
	}
	return fmt.Sprintf("gateway.Opts{ClientID:%q, ClientSecret:%q, TsgID:%q, DataEndpoint:%q, AdminEndpoint:%q, TokenEndpoint:%q, IAMEndpoint:%q, WorkspaceServiceEndpoint:%q, WorkspaceID:%q, NumRetries:%d, Inference:%s}",
		o.ClientID, internal.RedactSecret(o.ClientSecret), o.TsgID, o.DataEndpoint, o.AdminEndpoint, o.TokenEndpoint, o.IAMEndpoint, o.WorkspaceServiceEndpoint, o.WorkspaceID, o.NumRetries, inf)
}

// GoString implements fmt.GoStringer with secrets redacted.
func (o Opts) GoString() string { return o.String() }

// Client exposes Gateway CRUD and explicit lifecycle operations.
type Client struct {
	Guardrails       *GuardrailsClient
	OrgGuardrails    *OrgGuardrailsClient
	Configs          *ConfigsClient
	Integrations     *IntegrationsClient
	Providers        *ProvidersClient
	MCPIntegrations  *MCPIntegrationsClient
	MCPServers       *MCPServersClient
	APIKeys          *APIKeysClient
	UsageLimits      *UsageLimitsClient
	RateLimits       *RateLimitsClient
	SecretReferences *SecretReferencesClient
	Deployments      *DeploymentsClient
	EgressAllowlist  *EgressAllowlistClient
	// AccessPolicies exposes experimental Portkey-plane access policies (/policies/access).
	// For canonical Strata Cloud Manager IAM access policies (/iam/v1/access_policies),
	// use aisec/iam.Client.AccessPolicies instead.
	AccessPolicies    *AccessPoliciesClient
	Workspaces        *WorkspacesClient
	WorkspaceService  *WorkspaceServiceClient
	IAMScopes         *IAMScopesClient
	Organisations     *OrganisationsClient
	Plugins           *PluginsClient
	AuditLogs         *AuditLogsClient
	LogExports        *LogExportsClient
	Telemetry         *TelemetryClient
	Inference         *InferenceClient
	iamClient         *iam.Client
	dataCfg, adminCfg *internal.OAuthServiceConfig
	iamCfg, wsCfg     *internal.OAuthServiceConfig
	workspaceID       string
}

// GuardrailsClient manages Guardrails resources.
type GuardrailsClient struct {
	cfg, adminCfg *internal.OAuthServiceConfig
	workspaceID   string
}

// OrgGuardrailsClient manages OrgGuardrails resources.
type OrgGuardrailsClient struct{ cfg *internal.OAuthServiceConfig }

// ConfigsClient manages Configs resources.
type ConfigsClient struct {
	cfg         *internal.OAuthServiceConfig
	workspaceID string
}

// IntegrationsClient manages Integrations resources.
type IntegrationsClient struct{ cfg *internal.OAuthServiceConfig }

// ProvidersClient manages Providers resources.
type ProvidersClient struct {
	cfg         *internal.OAuthServiceConfig
	workspaceID string
}

// MCPIntegrationsClient manages MCPIntegrations resources.
type MCPIntegrationsClient struct{ cfg *internal.OAuthServiceConfig }

// MCPServersClient manages MCPServers resources.
type MCPServersClient struct {
	cfg         *internal.OAuthServiceConfig
	workspaceID string
}

// APIKeysClient manages APIKeys resources.
type APIKeysClient struct{ cfg *internal.OAuthServiceConfig }

// UsageLimitsClient manages UsageLimits resources.
type UsageLimitsClient struct {
	cfg         *internal.OAuthServiceConfig
	workspaceID string
}

// RateLimitsClient manages RateLimits resources.
type RateLimitsClient struct {
	cfg         *internal.OAuthServiceConfig
	workspaceID string
}

// SecretReferencesClient manages SecretReferences resources.
type SecretReferencesClient struct{ cfg *internal.OAuthServiceConfig }

// DeploymentsClient manages Deployments resources.
type DeploymentsClient struct{ cfg *internal.OAuthServiceConfig }

// NewClient creates a Gateway management client using options, PANW_AI_GW or PANW_MGMT credentials.
func NewClient(opts Opts) (*Client, error) {
	if opts.WorkspaceID != "" && !aisec.IsValidUUID(opts.WorkspaceID) {
		return nil, invalidInput("workspace ID must be a valid UUID")
	}
	data, err := internal.ResolveOAuthConfig(internal.ResolveOAuthConfigOpts{
		ClientID:                opts.ClientID,
		ClientSecret:            opts.ClientSecret,
		TsgID:                   opts.TsgID,
		BaseURL:                 internal.ResolveEndpoint(opts.DataEndpoint, aisec.EnvGatewayDataEndpoint, aisec.DefaultGatewayDataEndpoint),
		TokenEndpoint:           opts.TokenEndpoint,
		NumRetries:              opts.NumRetries,
		HTTPClient:              opts.HTTPClient,
		PrimaryEnvPrefix:        "PANW_AI_GW",
		FallbackEnvPrefix:       "PANW_MGMT",
		DestinationPolicy:       opts.DestinationPolicy,
		WithoutResponseDefaults: opts.WithoutResponseDefaults,
	})
	if err != nil {
		return nil, err
	}
	data.Headers = http.Header{}
	data.Headers.Set(aisec.HeaderTsgID, data.TsgID)
	admin := *data
	admin.Headers = data.Headers.Clone()
	admin.BaseURL = internal.ResolveEndpoint(opts.AdminEndpoint, aisec.EnvGatewayAdminEndpoint, aisec.DefaultGatewayAdminEndpoint)
	if err := internal.ValidateEndpointWithPolicy(admin.BaseURL, opts.DestinationPolicy); err != nil {
		return nil, err
	}

	iamCfg := *data
	iamCfg.BaseURL = internal.ResolveEndpoint(opts.IAMEndpoint, aisec.EnvIAMEndpoint, aisec.DefaultIAMEndpoint)
	if err := internal.ValidateEndpointWithPolicy(iamCfg.BaseURL, opts.DestinationPolicy); err != nil {
		return nil, err
	}
	iamCfg.Headers = data.Headers.Clone()
	iamClient := internal.NewIAMClientFromConfig(&iamCfg).(*iam.Client)

	wsCfg := *data
	wsCfg.Headers = nil // Workspace Service authenticates with OAuth bearer only; never send x-tsg-id.
	wsCfg.BaseURL = internal.ResolveEndpoint(opts.WorkspaceServiceEndpoint, aisec.EnvWorkspaceServiceEndpoint, aisec.DefaultWorkspaceServiceEndpoint)
	if err := internal.ValidateEndpointWithPolicy(wsCfg.BaseURL, opts.DestinationPolicy); err != nil {
		return nil, err
	}

	var inference *InferenceClient
	if opts.Inference != nil {
		infOpts := *opts.Inference
		if infOpts.DestinationPolicy == nil {
			infOpts.DestinationPolicy = opts.DestinationPolicy
		}
		inference, err = NewInferenceClient(infOpts)
		if err != nil {
			return nil, err
		}
	}

	base := &Client{
		dataCfg:   data,
		adminCfg:  &admin,
		iamCfg:    &iamCfg,
		wsCfg:     &wsCfg,
		iamClient: iamClient,
		Inference: inference,
	}
	return base.derive(opts.WorkspaceID, nil), nil
}

func (c *Client) derive(workspaceID string, preSendErr error) *Client {
	data := *c.dataCfg
	admin := *c.adminCfg
	ws := *c.wsCfg
	data.PreSendErr = preSendErr
	admin.PreSendErr = preSendErr
	ws.PreSendErr = preSendErr

	iamClient := c.iamClient
	if preSendErr != nil {
		iamCopy := *c.iamCfg
		iamCopy.PreSendErr = preSendErr
		iamClient = internal.NewIAMClientFromConfig(&iamCopy).(*iam.Client)
	}

	derived := &Client{
		dataCfg:     c.dataCfg,
		adminCfg:    c.adminCfg,
		iamCfg:      c.iamCfg,
		wsCfg:       c.wsCfg,
		iamClient:   c.iamClient,
		Inference:   c.Inference,
		workspaceID: workspaceID,
	}
	derived.Guardrails = &GuardrailsClient{cfg: &data, adminCfg: &admin, workspaceID: workspaceID}
	derived.OrgGuardrails = &OrgGuardrailsClient{cfg: &admin}
	derived.Configs = &ConfigsClient{cfg: &data, workspaceID: workspaceID}
	derived.Integrations = &IntegrationsClient{cfg: &admin}
	derived.Providers = &ProvidersClient{cfg: &data, workspaceID: workspaceID}
	derived.MCPIntegrations = &MCPIntegrationsClient{cfg: &admin}
	derived.MCPServers = &MCPServersClient{cfg: &data, workspaceID: workspaceID}
	derived.APIKeys = &APIKeysClient{cfg: &data}
	derived.UsageLimits = &UsageLimitsClient{cfg: &data, workspaceID: workspaceID}
	derived.RateLimits = &RateLimitsClient{cfg: &data, workspaceID: workspaceID}
	derived.SecretReferences = &SecretReferencesClient{cfg: &admin}
	derived.Deployments = &DeploymentsClient{cfg: &admin}
	derived.EgressAllowlist = &EgressAllowlistClient{cfg: &admin}
	derived.AccessPolicies = &AccessPoliciesClient{cfg: &data}
	derived.IAMScopes = &IAMScopesClient{scopes: iamClient.Scopes}
	derived.Workspaces = &WorkspacesClient{dataCfg: &data, adminCfg: &admin, scopes: derived.IAMScopes}
	derived.WorkspaceService = &WorkspaceServiceClient{
		cfg:            &ws,
		scopes:         iamClient.Scopes,
		accessPolicies: iamClient.AccessPolicies,
		tsgID:          data.TsgID,
	}
	derived.Organisations = &OrganisationsClient{cfg: &admin}
	derived.Plugins = &PluginsClient{cfg: &admin}
	derived.AuditLogs = &AuditLogsClient{cfg: &admin}
	derived.LogExports = &LogExportsClient{cfg: &data}
	derived.Telemetry = &TelemetryClient{cfg: &data}
	return derived
}

// WorkspaceID returns the active workspace UUID bound to this client, or empty if unscoped.
func (c *Client) WorkspaceID() string { return c.workspaceID }

// WithWorkspace returns an immutable derived Client sharing the underlying OAuth token cache
// and HTTP client that injects `workspace_id=<workspaceUUID>` into the query string of all
// 43 workspace-bound control-plane operations (Configs, Guardrails, MCPServers, Providers,
// RateLimits, and UsageLimits) unless the caller already supplied an explicit workspace_id.
//
// Org- and admin-plane operations are never injected with workspace_id. If workspaceUUID is
// not a valid UUID, the derived client fails closed with aisec.UserRequestPayloadError before
// authenticating or dispatching any HTTP request.
func (c *Client) WithWorkspace(workspaceUUID string) *Client {
	if !aisec.IsValidUUID(workspaceUUID) {
		return c.derive("", invalidInput("workspace ID must be a valid UUID"))
	}
	return c.derive(workspaceUUID, nil)
}

// WithoutWorkspace returns an immutable derived Client with workspace scoping cleared,
// sharing the underlying OAuth token cache and HTTP client without mutating the receiver.
func (c *Client) WithoutWorkspace() *Client {
	return c.derive("", nil)
}

// ResponseDefaultsDisabled reports whether drift-accurate response decoding is enabled.
func (c *Client) ResponseDefaultsDisabled() bool {
	return c.dataCfg != nil && c.dataCfg.WithoutResponseDefaults
}

// WithoutResponseDefaults returns an immutable derived Client with WithoutResponseDefaults
// enabled while sharing the underlying OAuth token cache, HTTP client, and workspace scope.
func (c *Client) WithoutResponseDefaults() *Client {
	dataCopy := *c.dataCfg
	dataCopy.WithoutResponseDefaults = true
	adminCopy := *c.adminCfg
	adminCopy.WithoutResponseDefaults = true
	iamCopy := *c.iamCfg
	iamCopy.WithoutResponseDefaults = true
	wsCopy := *c.wsCfg
	wsCopy.WithoutResponseDefaults = true
	base := &Client{
		dataCfg:   &dataCopy,
		adminCfg:  &adminCopy,
		iamCfg:    &iamCopy,
		wsCfg:     &wsCopy,
		iamClient: internal.NewIAMClientFromConfig(&iamCopy).(*iam.Client),
		Inference: c.Inference,
	}
	return base.derive(c.workspaceID, nil)
}

func seg(value string) string { return internal.PathSeg(value) }

// RuntimeInference returns the configured inference client or a configuration error.
// Inference requires its own key and endpoint; SCM credentials are never reused.
func (c *Client) RuntimeInference() (*InferenceClient, error) {
	if c.Inference == nil {
		return nil, aisec.NewAISecSDKError("configure Inference options or construct NewInferenceClient", aisec.MissingVariableError)
	}
	return c.Inference, nil
}
