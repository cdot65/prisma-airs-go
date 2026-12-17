package dlp

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/cdot65/prisma-airs-go/aisec"
	"github.com/cdot65/prisma-airs-go/aisec/dlp/schema"
	"github.com/cdot65/prisma-airs-go/aisec/internal"
)

func init() {
	internal.RegisterDLPClientFactory(func(cfg *internal.OAuthServiceConfig) any {
		return newClientFromConfig(cfg)
	})
}

// Opts configures a canonical Enterprise DLP API client.
// Credentials resolve in order: Opts -> PANW_DLP_* -> PANW_MGMT_*.
// Endpoint resolves in order: Opts.Endpoint -> PANW_DLP_ENDPOINT -> PANW_MGMT_DLP_ENDPOINT -> aisec.DefaultDLPEndpoint.
type Opts struct {
	ClientID      string
	ClientSecret  string
	TsgID         string
	Endpoint      string
	TokenEndpoint string
	NumRetries    int
	// HTTPClient overrides the HTTP client used for API and token requests.
	// Defaults to the SDK client.
	HTTPClient *http.Client
	// DestinationPolicy optionally restricts API, OAuth, and redirect destinations.
	DestinationPolicy *aisec.DestinationPolicy
	// WithoutResponseDefaults preserves wire field omission for drift-accurate decoding.
	WithoutResponseDefaults bool
}

// String formats Opts with ClientSecret redacted.
func (o Opts) String() string {
	return fmt.Sprintf("dlp.Opts{ClientID:%q, ClientSecret:%q, TsgID:%q, Endpoint:%q, TokenEndpoint:%q, NumRetries:%d}",
		o.ClientID, internal.RedactSecret(o.ClientSecret), o.TsgID, o.Endpoint, o.TokenEndpoint, o.NumRetries)
}

// GoString implements fmt.GoStringer with ClientSecret redacted.
func (o Opts) GoString() string { return o.String() }

// Client is the canonical Enterprise DLP API client covering all 12 resource families.
type Client struct {
	DataFilteringProfiles *DataFilteringProfilesClient
	DataPatterns          *DataPatternsClient
	DataProfiles          *DataProfilesClient
	Dictionaries          *DictionariesClient
	Peripherals           *PeripheralsClient
	OcrEnablement         *OcrEnablementClient
	EndpointPolicies      *EndpointPoliciesClient
	DocumentTypes         *DocumentTypesClient
	EdmDatasets           *EdmDatasetsClient
	Reports               *ReportsClient
	Incidents             *IncidentsClient
	LegacyIncidents       *LegacyIncidentsClient

	cfg *internal.OAuthServiceConfig
}

// NewClient creates a canonical Enterprise DLP client.
func NewClient(opts Opts) (*Client, error) {
	endpoint := resolveDLPEndpoint(opts.Endpoint)
	if err := internal.ValidateEndpointWithPolicy(endpoint, opts.DestinationPolicy); err != nil {
		return nil, err
	}

	cfg, err := internal.ResolveOAuthConfig(internal.ResolveOAuthConfigOpts{
		ClientID:                opts.ClientID,
		ClientSecret:            opts.ClientSecret,
		TsgID:                   opts.TsgID,
		BaseURL:                 endpoint,
		NumRetries:              opts.NumRetries,
		TokenEndpoint:           opts.TokenEndpoint,
		PrimaryEnvPrefix:        "PANW_DLP",
		FallbackEnvPrefix:       "PANW_MGMT",
		HTTPClient:              opts.HTTPClient,
		DestinationPolicy:       opts.DestinationPolicy,
		WithoutResponseDefaults: opts.WithoutResponseDefaults,
	})
	if err != nil {
		return nil, err
	}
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

func resolveDLPEndpoint(explicit string) string {
	for _, candidate := range []string{
		explicit,
		os.Getenv(aisec.EnvDLPAPIEndpoint),
		os.Getenv(aisec.EnvDLPEndpoint),
		aisec.DefaultDLPEndpoint,
	} {
		if trimmed := strings.TrimSpace(candidate); trimmed != "" {
			return strings.TrimRight(trimmed, "/")
		}
	}
	return aisec.DefaultDLPEndpoint
}

func newClientFromConfig(cfg *internal.OAuthServiceConfig) *Client {
	return &Client{
		DataFilteringProfiles: &DataFilteringProfilesClient{cfg: cfg},
		DataPatterns:          &DataPatternsClient{cfg: cfg},
		DataProfiles:          &DataProfilesClient{cfg: cfg},
		Dictionaries:          &DictionariesClient{cfg: cfg},
		Peripherals:           &PeripheralsClient{cfg: cfg},
		OcrEnablement:         &OcrEnablementClient{cfg: cfg},
		EndpointPolicies:      &EndpointPoliciesClient{cfg: cfg},
		DocumentTypes:         &DocumentTypesClient{cfg: cfg},
		EdmDatasets:           &EdmDatasetsClient{cfg: cfg},
		Reports:               &ReportsClient{cfg: cfg},
		Incidents:             &IncidentsClient{cfg: cfg},
		LegacyIncidents:       &LegacyIncidentsClient{cfg: cfg},
		cfg:                   cfg,
	}
}

// --- Shared Listing & Upload Options ---

// ListOptions supports zero-based Spring paging and repeated sort criteria.
type ListOptions struct {
	Page     *int
	Size     *int
	Sort     []string
	Keywords *bool
}

// ListAllOptions bounds Spring pagination; Max defaults to 10,000 records.
// An explicit zero Max collects all pages, capped at 10,000 pages.
type ListAllOptions struct {
	Size     int
	Sort     []string
	Keywords *bool
	Max      *int
}

// DataFilteringProfileListOptions filters data filtering profiles (`GET /v2/api/data-filtering-profiles`).
type DataFilteringProfileListOptions struct {
	Page   *int
	Size   *int
	Sort   []string
	Status string
	Name   string
}

// PeripheralListOptions filters peripherals (`GET /v2/api/peripherals`).
type PeripheralListOptions struct {
	Page           *int
	Size           *int
	Sort           []string
	PeripheralType string
	WithGroups     *bool
}

// EndpointPolicyListOptions filters endpoint policies (`GET /v2/api/endpoint-policies`).
type EndpointPolicyListOptions struct {
	Page    *int
	Size    *int
	Sort    []string
	Enabled *bool
}

// BinaryFile holds file bytes and metadata for multipart uploads.
type BinaryFile struct {
	Filename    string
	ContentType string
	Data        []byte
}

// DocumentTypeUpload contains typed metadata and optional training files for `POST /v2/api/document-types`.
type DocumentTypeUpload struct {
	Metadata schema.DocumentTypeRequest
	File     *BinaryFile
	Positive *BinaryFile
	Negative *BinaryFile
}

// IncidentResultsOptions retrieves one page of an asynchronous v4 incident query (`GET /v4/api/incidents`).
type IncidentResultsOptions struct {
	Token               string
	Offset              int
	PageSize            int
	IncludeDataProfiles *bool
}

// LegacyIncidentListOptions filters deprecated v2 incident listing (`GET /v2/api/incidents`).
type LegacyIncidentListOptions struct {
	Ascending  *bool
	Channel    string
	StartTime  string
	EndTime    string
	FileSHAs   string
	PageNumber *int
	PageSize   *int
	Region     string
	ReportIDs  []string
	SortBy     string
	UserIDs    []string
}

func invalid(message string) error {
	return aisec.NewAISecSDKError(message, aisec.UserRequestPayloadError)
}

func validateFilter(name, value string) error {
	if len(value) > 4096 {
		return invalid(name + " exceeds maximum filter length")
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return invalid(name + " contains control characters")
		}
	}
	return nil
}

func springQuery(page, size *int, sort []string) (url.Values, error) {
	q := url.Values{}
	if page != nil {
		if *page < 0 {
			return nil, invalid("page must be nonnegative")
		}
		q.Set("page", fmt.Sprint(*page))
	}
	if size != nil {
		if *size < 1 {
			return nil, invalid("size must be positive")
		}
		q.Set("size", fmt.Sprint(*size))
	}
	if len(sort) > 128 {
		return nil, invalid("sort exceeds maximum entries")
	}
	for _, s := range sort {
		if s == "" || len(s) > 1024 {
			return nil, invalid("invalid sort value")
		}
		if err := validateFilter("sort", s); err != nil {
			return nil, err
		}
		q.Add("sort", s)
	}
	return q, nil
}

func listQuery(opts ListOptions) (url.Values, error) {
	q, err := springQuery(opts.Page, opts.Size, opts.Sort)
	if err != nil {
		return nil, err
	}
	if opts.Keywords != nil {
		q.Set("keywords", fmt.Sprint(*opts.Keywords))
	}
	return q, nil
}

type springPage[T any] struct {
	items      []T
	last       *bool
	totalPages *float64
}

func int64ToFloatPtr(v *int64) *float64 {
	if v == nil {
		return nil
	}
	f := float64(*v)
	return &f
}

func derefSlice[T any](s *[]T) []T {
	if s == nil {
		return nil
	}
	return *s
}

func collectSpring[T any](ctx context.Context, opts ListAllOptions, fetch func(context.Context, int, int) (springPage[T], error)) ([]T, error) {
	maximum := 10000
	if opts.Max != nil {
		maximum = *opts.Max
	}
	size := opts.Size
	if size == 0 {
		size = 50
	}
	if maximum < 0 || size < 1 {
		return nil, invalid("invalid DLP collection bounds")
	}
	items := []T{}
	for page := 0; page < 10000; page++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		p, err := fetch(ctx, page, size)
		if err != nil {
			return nil, err
		}
		count := len(p.items)
		if maximum > 0 && len(items)+count > maximum {
			count = maximum - len(items)
		}
		items = append(items, p.items[:count]...)
		if maximum > 0 && len(items) >= maximum {
			return items, nil
		}
		if p.last == nil && len(p.items) == 0 {
			return items, nil
		}
		final := false
		if p.last != nil {
			final = *p.last
		} else if p.totalPages != nil {
			final = float64(page+1) >= *p.totalPages
		} else {
			final = len(p.items) < size
		}
		if final {
			return items, nil
		}
		if len(p.items) == 0 {
			return nil, aisec.NewAISecSDKError("DLP listing returned an empty non-final page", aisec.AISecSDKInternalError)
		}
	}
	return nil, aisec.NewAISecSDKError("DLP pagination exceeded its page bound", aisec.AISecSDKInternalError)
}
