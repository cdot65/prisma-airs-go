package iam

import (
	"fmt"
	"net/http"

	"github.com/cdot65/prisma-airs-go/aisec"
	"github.com/cdot65/prisma-airs-go/aisec/internal"
)

func init() {
	internal.RegisterIAMClientFactory(func(cfg *internal.OAuthServiceConfig) any {
		return newClientFromConfig(cfg)
	})
}

// Opts configures the canonical SCM IAM client.
// Credentials resolve from Opts, then PANW_IAM_*, then PANW_MGMT_*.
type Opts struct {
	ClientID                string
	ClientSecret            string
	TsgID                   string
	Endpoint                string
	TokenEndpoint           string
	NumRetries              int
	HTTPClient              *http.Client
	DestinationPolicy       *aisec.DestinationPolicy
	WithoutResponseDefaults bool
}

// String formats Opts with ClientSecret redacted.
func (o Opts) String() string {
	return fmt.Sprintf("iam.Opts{ClientID:%q, ClientSecret:%q, TsgID:%q, Endpoint:%q, TokenEndpoint:%q, NumRetries:%d}",
		o.ClientID, internal.RedactSecret(o.ClientSecret), o.TsgID, o.Endpoint, o.TokenEndpoint, o.NumRetries)
}

// GoString implements fmt.GoStringer with ClientSecret redacted.
func (o Opts) GoString() string { return o.String() }

// Client exposes SCM IAM Scopes and AccessPolicies operations sharing a single OAuth token cache.
type Client struct {
	Scopes         *ScopesClient
	AccessPolicies *AccessPoliciesClient
	cfg            *internal.OAuthServiceConfig
}

func newClientFromConfig(cfg *internal.OAuthServiceConfig) *Client {
	return &Client{
		Scopes:         &ScopesClient{cfg: cfg},
		AccessPolicies: &AccessPoliciesClient{cfg: cfg},
		cfg:            cfg,
	}
}

// NewClient constructs a canonical SCM IAM client targeting /iam/v1 with the x-tsg-id header.
func NewClient(opts Opts) (*Client, error) {
	endpoint := internal.ResolveEndpoint(opts.Endpoint, aisec.EnvIAMEndpoint, aisec.DefaultIAMEndpoint)
	if err := internal.ValidateEndpointWithPolicy(endpoint, opts.DestinationPolicy); err != nil {
		return nil, err
	}
	cfg, err := internal.ResolveOAuthConfig(internal.ResolveOAuthConfigOpts{
		ClientID:                opts.ClientID,
		ClientSecret:            opts.ClientSecret,
		TsgID:                   opts.TsgID,
		BaseURL:                 endpoint,
		TokenEndpoint:           opts.TokenEndpoint,
		NumRetries:              opts.NumRetries,
		HTTPClient:              opts.HTTPClient,
		PrimaryEnvPrefix:        "PANW_IAM",
		FallbackEnvPrefix:       "PANW_MGMT",
		DestinationPolicy:       opts.DestinationPolicy,
		WithoutResponseDefaults: opts.WithoutResponseDefaults,
	})
	if err != nil {
		return nil, err
	}
	cfg.Headers = http.Header{}
	cfg.Headers.Set(aisec.HeaderTsgID, cfg.TsgID)
	return newClientFromConfig(cfg), nil
}

// ResponseDefaultsDisabled reports whether drift-accurate response decoding is enabled.
func (c *Client) ResponseDefaultsDisabled() bool {
	return c.cfg != nil && c.cfg.WithoutResponseDefaults
}

// WithoutResponseDefaults returns an immutable derived Client with WithoutResponseDefaults
// enabled while sharing the underlying OAuth token cache and HTTP client.
func (c *Client) WithoutResponseDefaults() *Client {
	cfgCopy := *c.cfg
	cfgCopy.WithoutResponseDefaults = true
	return newClientFromConfig(&cfgCopy)
}
