package runtime

import (
	"context"

	"github.com/cdot65/prisma-airs-go/aisec"
	"github.com/cdot65/prisma-airs-go/aisec/dlp"
	parity "github.com/cdot65/prisma-airs-go/aisec/parity/schema"
)

func dlpInvalid(message string) error {
	return aisec.NewAISecSDKError(message, aisec.UserRequestPayloadError)
}

// DLPClient groups Enterprise DLP baseline management resources under their separate endpoint,
// sharing management OAuth via the canonical aisec/dlp package.
// Call Canonical() to access all 12 Enterprise DLP sub-clients sharing the same OAuth token cache.
type DLPClient struct {
	DataFilteringProfiles *DataFilteringProfilesClient
	DataPatterns          *DataPatternsClient
	DataProfiles          *DataProfilesClient
	Dictionaries          *DictionariesClient

	canonical *dlp.Client
}

// Canonical returns the underlying canonical *dlp.Client sharing this runtime client's
// OAuth token cache and HTTPClient (exposing all 12 Enterprise DLP resource families).
func (c *DLPClient) Canonical() *dlp.Client {
	return c.canonical
}

// DLPListOptions supports zero-based Spring pages and repeated sort criteria.
type DLPListOptions = dlp.ListOptions

// DLPListAllOptions bounds collection; Max defaults to 10,000 records; an explicit zero collects all pages, capped at 10,000 pages.
type DLPListAllOptions = dlp.ListAllOptions

// DataFilteringProfilesClient delegates to the canonical aisec/dlp DataFilteringProfilesClient.
type DataFilteringProfilesClient struct {
	inner *dlp.DataFilteringProfilesClient
}

// List calls GET /v2/api/data-filtering-profiles.
func (c *DataFilteringProfilesClient) List(ctx context.Context, opts DLPListOptions) (*parity.PageDataFilteringProfileResponse, error) {
	return c.inner.List(ctx, dlp.DataFilteringProfileListOptions{
		Page: opts.Page,
		Size: opts.Size,
		Sort: opts.Sort,
	})
}

// Get calls GET /v2/api/data-filtering-profiles/{resourceId}.
func (c *DataFilteringProfilesClient) Get(ctx context.Context, resourceId string) (*parity.DataFilteringProfileResponse, error) {
	return c.inner.Get(ctx, resourceId)
}

// Replace calls PUT /v2/api/data-filtering-profiles/{resourceId}.
func (c *DataFilteringProfilesClient) Replace(ctx context.Context, resourceId string, body parity.DataFilteringProfileRequest) (*parity.DataFilteringProfileResponse, error) {
	return c.inner.Replace(ctx, resourceId, body)
}

// ListAll follows server pagination with a maximum and a bounded page count.
func (c *DataFilteringProfilesClient) ListAll(ctx context.Context, opts DLPListAllOptions) ([]parity.PageDataFilteringProfileResponseContentItem, error) {
	return c.inner.ListAll(ctx, opts)
}

// DataPatternsClient delegates to the canonical aisec/dlp DataPatternsClient.
type DataPatternsClient struct{ inner *dlp.DataPatternsClient }

// List calls GET /v2/api/data-patterns.
func (c *DataPatternsClient) List(ctx context.Context, opts DLPListOptions) (*parity.PageDataPatternResponse, error) {
	return c.inner.List(ctx, opts)
}

// Create calls POST /v2/api/data-patterns.
func (c *DataPatternsClient) Create(ctx context.Context, body parity.DataPatternRequest) (*parity.DataPatternResponse, error) {
	return c.inner.Create(ctx, body)
}

// Get calls GET /v2/api/data-patterns/{resourceId}.
func (c *DataPatternsClient) Get(ctx context.Context, resourceId string) (*parity.DataPatternResponse, error) {
	return c.inner.Get(ctx, resourceId)
}

// Replace calls PUT /v2/api/data-patterns/{resourceId}.
func (c *DataPatternsClient) Replace(ctx context.Context, resourceId string, body parity.DataPatternRequest) (*parity.DataPatternResponse, error) {
	return c.inner.Replace(ctx, resourceId, body)
}

// Patch calls PATCH /v2/api/data-patterns/{resourceId}.
func (c *DataPatternsClient) Patch(ctx context.Context, resourceId string, body parity.DataPatternPatchRequest) (*parity.DataPatternResponse, error) {
	return c.inner.Patch(ctx, resourceId, body)
}

// Delete calls DELETE /v2/api/data-patterns/{resourceId}.
func (c *DataPatternsClient) Delete(ctx context.Context, resourceId string) error {
	return c.inner.Delete(ctx, resourceId)
}

// ListAll follows server pagination with a maximum and a bounded page count.
func (c *DataPatternsClient) ListAll(ctx context.Context, opts DLPListAllOptions) ([]parity.PageDataPatternResponseContentItem, error) {
	return c.inner.ListAll(ctx, opts)
}

// DataProfilesClient delegates to the canonical aisec/dlp DataProfilesClient
// (including tolerant detection-rule decoding on responses).
type DataProfilesClient struct{ inner *dlp.DataProfilesClient }

// List calls GET /v2/api/data-profiles.
func (c *DataProfilesClient) List(ctx context.Context, opts DLPListOptions) (*parity.PageDataProfileResponse, error) {
	return c.inner.List(ctx, opts)
}

// Create calls POST /v2/api/data-profiles.
func (c *DataProfilesClient) Create(ctx context.Context, body parity.AdvancedDataProfileRequest) (*parity.DataProfileResponse, error) {
	return c.inner.Create(ctx, body)
}

// Get calls GET /v2/api/data-profiles/{resourceId}.
func (c *DataProfilesClient) Get(ctx context.Context, resourceId string) (*parity.DataProfileResponse, error) {
	return c.inner.Get(ctx, resourceId)
}

// Replace calls PUT /v2/api/data-profiles/{resourceId}.
func (c *DataProfilesClient) Replace(ctx context.Context, resourceId string, body parity.AdvancedDataProfileRequest) (*parity.DataProfileResponse, error) {
	return c.inner.Replace(ctx, resourceId, body)
}

// Patch calls PATCH /v2/api/data-profiles/{resourceId}.
func (c *DataProfilesClient) Patch(ctx context.Context, resourceId string, body parity.DataProfilePatchRequest) (*parity.DataProfileResponse, error) {
	return c.inner.Patch(ctx, resourceId, body)
}

// ListAll follows server pagination with a maximum and a bounded page count.
func (c *DataProfilesClient) ListAll(ctx context.Context, opts DLPListAllOptions) ([]parity.PageDataProfileResponseContentItem, error) {
	return c.inner.ListAll(ctx, opts)
}

// DictionariesClient delegates to the canonical aisec/dlp DictionariesClient.
type DictionariesClient struct{ inner *dlp.DictionariesClient }

// List calls GET /v2/api/dictionaries.
func (c *DictionariesClient) List(ctx context.Context, opts DLPListOptions) (*parity.PageDictionaryResponse, error) {
	return c.inner.List(ctx, opts)
}

// Patch calls PATCH /v2/api/dictionaries/{resourceId}.
func (c *DictionariesClient) Patch(ctx context.Context, resourceId string, body parity.DictionaryPatchRequest) (*parity.DictionaryResponse, error) {
	return c.inner.Patch(ctx, resourceId, body)
}

// Delete calls DELETE /v2/api/dictionaries/{resourceId}.
func (c *DictionariesClient) Delete(ctx context.Context, resourceId string) error {
	return c.inner.Delete(ctx, resourceId)
}

// ListAll follows server pagination with a maximum and a bounded page count.
func (c *DictionariesClient) ListAll(ctx context.Context, opts DLPListAllOptions) ([]parity.PageDictionaryResponseContentItem, error) {
	return c.inner.ListAll(ctx, opts)
}
