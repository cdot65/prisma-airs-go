package internal

import (
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/cdot65/prisma-airs-go/aisec"
)

// OAuthServiceConfig is the resolved OAuth configuration for a service.
type OAuthServiceConfig struct {
	BaseURL    string
	OAuth      *OAuthClient
	NumRetries int
	TsgID      string
	// HTTPClient, when set, is used for API requests (token requests use the
	// OAuthClient's own client, configured from the same value).
	HTTPClient *http.Client
	// Headers are service-specific API headers; they are never sent to the token endpoint.
	Headers http.Header
	// PreSendErr, when non-nil, fails closed before OAuth or HTTP dispatch (for example,
	// when a fluent scoper like WithWorkspace received an invalid identifier).
	PreSendErr error
	// ErrorTransform optionally wraps or replaces a non-2xx HTTP error using the bounded
	// response body (e.g., decoding service-specific structured refusal envelopes).
	ErrorTransform func(status int, body []byte, baseErr *aisec.AISecSDKError) error
	// DestinationPolicy optionally restricts API and redirect destinations.
	DestinationPolicy *aisec.DestinationPolicy
	// WithoutResponseDefaults preserves wire omission instead of synthesizing client-side defaults.
	WithoutResponseDefaults bool
}

// ResolveOAuthConfigOpts are options for resolving OAuth config.
type ResolveOAuthConfigOpts struct {
	ClientID                string
	ClientSecret            string
	TsgID                   string
	BaseURL                 string
	NumRetries              int
	TokenEndpoint           string
	TokenBufferMs           int
	PrimaryEnvPrefix        string // e.g. "PANW_RED_TEAM"
	FallbackEnvPrefix       string // e.g. "PANW_MGMT"
	HTTPClient              *http.Client
	DestinationPolicy       *aisec.DestinationPolicy
	WithoutResponseDefaults bool
}

// RedactSecret replaces any non-empty secret string with "[REDACTED]".
func RedactSecret(v string) string {
	if v == "" {
		return ""
	}
	return "[REDACTED]"
}

func redactHeaders(h http.Header) map[string][]string {
	if len(h) == 0 {
		return nil
	}
	out := make(map[string][]string, len(h))
	for k, vals := range h {
		lower := strings.ToLower(k)
		if lower == "authorization" || lower == "x-pan-token" || lower == "x-portkey-api-key" ||
			strings.Contains(lower, "secret") || strings.Contains(lower, "token") || strings.Contains(lower, "key") {
			out[k] = []string{"[REDACTED]"}
			continue
		}
		cp := make([]string, len(vals))
		copy(cp, vals)
		out[k] = cp
	}
	return out
}

// String formats OAuthServiceConfig with OAuth secrets and sensitive headers redacted.
func (c OAuthServiceConfig) String() string {
	return fmt.Sprintf("internal.OAuthServiceConfig{BaseURL:%q, TsgID:%q, NumRetries:%d, OAuth:%s, Headers:%v}",
		c.BaseURL, c.TsgID, c.NumRetries, c.OAuth.String(), redactHeaders(c.Headers))
}

// GoString implements fmt.GoStringer with secrets redacted.
func (c OAuthServiceConfig) GoString() string { return c.String() }

// String formats ResolveOAuthConfigOpts with ClientSecret redacted.
func (o ResolveOAuthConfigOpts) String() string {
	return fmt.Sprintf("internal.ResolveOAuthConfigOpts{ClientID:%q, ClientSecret:%q, TsgID:%q, BaseURL:%q, TokenEndpoint:%q, NumRetries:%d}",
		o.ClientID, RedactSecret(o.ClientSecret), o.TsgID, o.BaseURL, o.TokenEndpoint, o.NumRetries)
}

// GoString implements fmt.GoStringer with ClientSecret redacted.
func (o ResolveOAuthConfigOpts) GoString() string { return o.String() }

// ResolveOAuthConfig resolves OAuth2 credentials from options -> primary env vars -> fallback env vars.
func ResolveOAuthConfig(opts ResolveOAuthConfigOpts) (*OAuthServiceConfig, error) {
	clientID := firstNonEmpty(opts.ClientID,
		os.Getenv(opts.PrimaryEnvPrefix+"_CLIENT_ID"),
		envOrEmpty(opts.FallbackEnvPrefix, "_CLIENT_ID"),
	)
	clientSecret := firstNonEmpty(opts.ClientSecret,
		os.Getenv(opts.PrimaryEnvPrefix+"_CLIENT_SECRET"),
		envOrEmpty(opts.FallbackEnvPrefix, "_CLIENT_SECRET"),
	)
	tsgID := firstNonEmpty(opts.TsgID,
		os.Getenv(opts.PrimaryEnvPrefix+"_TSG_ID"),
		envOrEmpty(opts.FallbackEnvPrefix, "_TSG_ID"),
	)
	tokenEndpoint := firstNonEmpty(opts.TokenEndpoint,
		os.Getenv(opts.PrimaryEnvPrefix+"_TOKEN_ENDPOINT"),
		envOrEmpty(opts.FallbackEnvPrefix, "_TOKEN_ENDPOINT"),
	)

	numRetries := opts.NumRetries
	if numRetries < 0 {
		numRetries = 0
	}
	if numRetries > aisec.MaxNumberOfRetries {
		numRetries = aisec.MaxNumberOfRetries
	}

	if clientID == "" {
		hint := opts.PrimaryEnvPrefix + "_CLIENT_ID"
		if opts.FallbackEnvPrefix != "" {
			hint += " / " + opts.FallbackEnvPrefix + "_CLIENT_ID"
		}
		return nil, aisec.NewAISecSDKError(
			fmt.Sprintf("clientId is required (option or %s env var)", hint),
			aisec.MissingVariableError,
		)
	}
	if clientSecret == "" {
		hint := opts.PrimaryEnvPrefix + "_CLIENT_SECRET"
		if opts.FallbackEnvPrefix != "" {
			hint += " / " + opts.FallbackEnvPrefix + "_CLIENT_SECRET"
		}
		return nil, aisec.NewAISecSDKError(
			fmt.Sprintf("clientSecret is required (option or %s env var)", hint),
			aisec.MissingVariableError,
		)
	}
	if tsgID == "" {
		hint := opts.PrimaryEnvPrefix + "_TSG_ID"
		if opts.FallbackEnvPrefix != "" {
			hint += " / " + opts.FallbackEnvPrefix + "_TSG_ID"
		}
		return nil, aisec.NewAISecSDKError(
			fmt.Sprintf("tsgId is required (option or %s env var)", hint),
			aisec.MissingVariableError,
		)
	}

	if opts.DestinationPolicy != nil {
		if err := ValidateEndpointWithPolicy(opts.BaseURL, opts.DestinationPolicy); err != nil {
			return nil, err
		}
		effectiveTokenEndpoint := tokenEndpoint
		if effectiveTokenEndpoint == "" {
			effectiveTokenEndpoint = aisec.DefaultTokenEndpoint
		}
		if err := ValidateEndpointWithPolicy(effectiveTokenEndpoint, opts.DestinationPolicy); err != nil {
			return nil, err
		}
	}

	oauthClient := NewOAuthClient(OAuthClientOpts{
		ClientID:          clientID,
		ClientSecret:      clientSecret,
		TsgID:             tsgID,
		TokenEndpoint:     tokenEndpoint,
		TokenBufferMs:     opts.TokenBufferMs,
		HTTPClient:        opts.HTTPClient,
		DestinationPolicy: opts.DestinationPolicy,
	})

	return &OAuthServiceConfig{
		BaseURL:                 strings.TrimRight(opts.BaseURL, "/"),
		OAuth:                   oauthClient,
		HTTPClient:              opts.HTTPClient,
		NumRetries:              numRetries,
		TsgID:                   tsgID,
		DestinationPolicy:       opts.DestinationPolicy,
		WithoutResponseDefaults: opts.WithoutResponseDefaults,
	}, nil
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

func envOrEmpty(prefix, suffix string) string {
	if prefix == "" {
		return ""
	}
	return os.Getenv(prefix + suffix)
}

// ResolveEndpoint picks a base URL: explicit option, then the environment
// variable named envVar, then the default. Trailing slashes are removed.
func ResolveEndpoint(explicit, envVar, def string) string {
	return strings.TrimRight(firstNonEmpty(explicit, envOrEmpty(envVar, ""), def), "/")
}

var iamClientFactory func(cfg *OAuthServiceConfig) any

// RegisterIAMClientFactory registers the aisec/iam constructor for sibling packages
// sharing an OAuthClient token cache without exposing internal types publicly.
func RegisterIAMClientFactory(fn func(cfg *OAuthServiceConfig) any) {
	iamClientFactory = fn
}

// NewIAMClientFromConfig constructs a shared-OAuth IAM client from an existing config.
func NewIAMClientFromConfig(cfg *OAuthServiceConfig) any {
	if iamClientFactory == nil {
		return nil
	}
	return iamClientFactory(cfg)
}

var dlpClientFactory func(cfg *OAuthServiceConfig) any

// RegisterDLPClientFactory registers the aisec/dlp constructor for sibling packages
// (such as aisec/runtime) sharing an OAuthClient token cache without exposing internal types publicly.
func RegisterDLPClientFactory(fn func(cfg *OAuthServiceConfig) any) {
	dlpClientFactory = fn
}

// NewDLPClientFromConfig constructs a shared-OAuth DLP client from an existing config.
func NewDLPClientFromConfig(cfg *OAuthServiceConfig) any {
	if dlpClientFactory == nil {
		return nil
	}
	return dlpClientFactory(cfg)
}
