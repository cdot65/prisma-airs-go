package gateway

import (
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
	Inference                                                                 *InferenceOpts
}

// Client exposes Gateway CRUD and explicit lifecycle operations.
type Client struct {
	Guardrails        *GuardrailsClient
	OrgGuardrails     *OrgGuardrailsClient
	Configs           *ConfigsClient
	Integrations      *IntegrationsClient
	Providers         *ProvidersClient
	MCPIntegrations   *MCPIntegrationsClient
	MCPServers        *MCPServersClient
	APIKeys           *APIKeysClient
	UsageLimits       *UsageLimitsClient
	RateLimits        *RateLimitsClient
	SecretReferences  *SecretReferencesClient
	Deployments       *DeploymentsClient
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
}

// GuardrailsClient manages Guardrails resources.
type GuardrailsClient struct{ cfg, adminCfg *internal.OAuthServiceConfig }

// OrgGuardrailsClient manages OrgGuardrails resources.
type OrgGuardrailsClient struct{ cfg *internal.OAuthServiceConfig }

// ConfigsClient manages Configs resources.
type ConfigsClient struct{ cfg *internal.OAuthServiceConfig }

// IntegrationsClient manages Integrations resources.
type IntegrationsClient struct{ cfg *internal.OAuthServiceConfig }

// ProvidersClient manages Providers resources.
type ProvidersClient struct{ cfg *internal.OAuthServiceConfig }

// MCPIntegrationsClient manages MCPIntegrations resources.
type MCPIntegrationsClient struct{ cfg *internal.OAuthServiceConfig }

// MCPServersClient manages MCPServers resources.
type MCPServersClient struct{ cfg *internal.OAuthServiceConfig }

// APIKeysClient manages APIKeys resources.
type APIKeysClient struct{ cfg *internal.OAuthServiceConfig }

// UsageLimitsClient manages UsageLimits resources.
type UsageLimitsClient struct{ cfg *internal.OAuthServiceConfig }

// RateLimitsClient manages RateLimits resources.
type RateLimitsClient struct{ cfg *internal.OAuthServiceConfig }

// SecretReferencesClient manages SecretReferences resources.
type SecretReferencesClient struct{ cfg *internal.OAuthServiceConfig }

// DeploymentsClient manages Deployments resources.
type DeploymentsClient struct{ cfg *internal.OAuthServiceConfig }

// NewClient creates a Gateway management client using options, PANW_AI_GW or PANW_MGMT credentials.
func NewClient(opts Opts) (*Client, error) {
	data, err := internal.ResolveOAuthConfig(internal.ResolveOAuthConfigOpts{ClientID: opts.ClientID, ClientSecret: opts.ClientSecret, TsgID: opts.TsgID, BaseURL: internal.ResolveEndpoint(opts.DataEndpoint, aisec.EnvGatewayDataEndpoint, aisec.DefaultGatewayDataEndpoint), TokenEndpoint: opts.TokenEndpoint, NumRetries: opts.NumRetries, HTTPClient: opts.HTTPClient, PrimaryEnvPrefix: "PANW_AI_GW", FallbackEnvPrefix: "PANW_MGMT"})
	if err != nil {
		return nil, err
	}
	data.Headers = http.Header{}
	data.Headers.Set(aisec.HeaderTsgID, data.TsgID)
	admin := *data
	admin.Headers = data.Headers.Clone()
	admin.BaseURL = internal.ResolveEndpoint(opts.AdminEndpoint, aisec.EnvGatewayAdminEndpoint, aisec.DefaultGatewayAdminEndpoint)
	c := &Client{dataCfg: data, adminCfg: &admin}
	c.Guardrails = &GuardrailsClient{cfg: data, adminCfg: &admin}
	c.OrgGuardrails = &OrgGuardrailsClient{cfg: &admin}
	c.Configs = &ConfigsClient{cfg: data}
	c.Integrations = &IntegrationsClient{cfg: &admin}
	c.Providers = &ProvidersClient{cfg: data}
	c.MCPIntegrations = &MCPIntegrationsClient{cfg: &admin}
	c.MCPServers = &MCPServersClient{cfg: data}
	c.APIKeys = &APIKeysClient{cfg: data}
	c.UsageLimits = &UsageLimitsClient{cfg: data}
	c.RateLimits = &RateLimitsClient{cfg: data}
	c.SecretReferences = &SecretReferencesClient{cfg: &admin}
	c.Deployments = &DeploymentsClient{cfg: &admin}
	iamCfg := *data
	iamCfg.BaseURL = internal.ResolveEndpoint(opts.IAMEndpoint, aisec.EnvIAMEndpoint, aisec.DefaultIAMEndpoint)
	if err := internal.ValidateEndpoint(iamCfg.BaseURL); err != nil {
		return nil, err
	}
	iamCfg.Headers = data.Headers.Clone()
	c.iamClient = internal.NewIAMClientFromConfig(&iamCfg).(*iam.Client)
	c.IAMScopes = &IAMScopesClient{scopes: c.iamClient.Scopes}
	c.Workspaces = &WorkspacesClient{dataCfg: data, adminCfg: &admin, scopes: c.IAMScopes}
	wsCfg := *data
	wsCfg.Headers = nil // Workspace Service authenticates with OAuth bearer only; never send x-tsg-id.
	wsCfg.BaseURL = internal.ResolveEndpoint(opts.WorkspaceServiceEndpoint, aisec.EnvWorkspaceServiceEndpoint, aisec.DefaultWorkspaceServiceEndpoint)
	if err := internal.ValidateEndpoint(wsCfg.BaseURL); err != nil {
		return nil, err
	}
	c.WorkspaceService = &WorkspaceServiceClient{
		cfg:            &wsCfg,
		scopes:         c.iamClient.Scopes,
		accessPolicies: c.iamClient.AccessPolicies,
		tsgID:          data.TsgID,
	}
	c.Organisations = &OrganisationsClient{cfg: &admin}
	c.Plugins = &PluginsClient{cfg: &admin}
	c.AuditLogs = &AuditLogsClient{cfg: &admin}
	c.LogExports = &LogExportsClient{cfg: data}
	c.Telemetry = &TelemetryClient{cfg: data}
	if opts.Inference != nil {
		c.Inference, err = NewInferenceClient(*opts.Inference)
		if err != nil {
			return nil, err
		}
	}
	return c, nil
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
