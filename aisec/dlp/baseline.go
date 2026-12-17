package dlp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"strings"

	"github.com/cdot65/prisma-airs-go/aisec"
	"github.com/cdot65/prisma-airs-go/aisec/internal"
	"github.com/cdot65/prisma-airs-go/aisec/internal/typedhttp"
	parity "github.com/cdot65/prisma-airs-go/aisec/parity/schema"
)

// DictionaryUpload contains typed metadata and the keyword file bytes for multipart dictionary upload.
type DictionaryUpload struct {
	Metadata        parity.DictionaryRequest
	File            []byte
	IncludeKeywords *bool
}

// DictionaryGetOptions controls whether dictionary keyword content is included.
type DictionaryGetOptions struct{ IncludeKeywords *bool }

// --- DataFilteringProfilesClient ---

// DataFilteringProfilesClient manages Enterprise DLP data filtering profiles (`/v2/api/data-filtering-profiles`).
type DataFilteringProfilesClient struct{ cfg *internal.OAuthServiceConfig }

// List lists data filtering profiles (`GET /v2/api/data-filtering-profiles`).
func (c *DataFilteringProfilesClient) List(ctx context.Context, opts DataFilteringProfileListOptions) (*parity.PageDataFilteringProfileResponse, error) {
	query, err := springQuery(opts.Page, opts.Size, opts.Sort)
	if err != nil {
		return nil, err
	}
	if opts.Status != "" {
		if opts.Status != "enabled" && opts.Status != "disabled" {
			return nil, invalid("status must be enabled or disabled")
		}
		query.Set("status", opts.Status)
	}
	if opts.Name != "" {
		if err := validateFilter("name", opts.Name); err != nil {
			return nil, err
		}
		query.Set("name", opts.Name)
	}
	return typedhttp.Do[parity.PageDataFilteringProfileResponse](ctx, c.cfg, typedhttp.Options{
		MgmtRequestOptions: internal.MgmtRequestOptions{Method: http.MethodGet, Path: aisec.RuntimeV2ApiDataFilteringProfilesPath, Query: query},
		SafeErrors:         true,
		ResponseSchema:     "PageDataFilteringProfileResponseSchema",
	})
}

// Get reads a data filtering profile (`GET /v2/api/data-filtering-profiles/{resourceId}`).
func (c *DataFilteringProfilesClient) Get(ctx context.Context, resourceID string) (*parity.DataFilteringProfileResponse, error) {
	if resourceID == "" {
		return nil, invalid("resource ID is required")
	}
	return typedhttp.Do[parity.DataFilteringProfileResponse](ctx, c.cfg, typedhttp.Options{
		MgmtRequestOptions: internal.MgmtRequestOptions{Method: http.MethodGet, Path: aisec.RuntimeV2ApiDataFilteringProfilesPath + "/" + internal.PathSeg(resourceID)},
		SafeErrors:         true,
		ResponseSchema:     "DataFilteringProfileResponseSchema",
	})
}

// Replace replaces a data filtering profile (`PUT /v2/api/data-filtering-profiles/{resourceId}`).
func (c *DataFilteringProfilesClient) Replace(ctx context.Context, resourceID string, body parity.DataFilteringProfileRequest) (*parity.DataFilteringProfileResponse, error) {
	if resourceID == "" {
		return nil, invalid("resource ID is required")
	}
	return typedhttp.Do[parity.DataFilteringProfileResponse](ctx, c.cfg, typedhttp.Options{
		MgmtRequestOptions: internal.MgmtRequestOptions{Method: http.MethodPut, Path: aisec.RuntimeV2ApiDataFilteringProfilesPath + "/" + internal.PathSeg(resourceID), Body: body},
		SafeErrors:         true,
		RequestSchema:      "DataFilteringProfileRequestSchema",
		ResponseSchema:     "DataFilteringProfileResponseSchema",
	})
}

// ListAll collects pages of data filtering profiles with bounded Spring pagination.
func (c *DataFilteringProfilesClient) ListAll(ctx context.Context, opts ListAllOptions) ([]parity.PageDataFilteringProfileResponseContentItem, error) {
	return collectSpring(ctx, opts, func(ctx context.Context, page, size int) (springPage[parity.PageDataFilteringProfileResponseContentItem], error) {
		resp, err := c.List(ctx, DataFilteringProfileListOptions{Page: &page, Size: &size, Sort: opts.Sort})
		if err != nil {
			return springPage[parity.PageDataFilteringProfileResponseContentItem]{}, err
		}
		return springPage[parity.PageDataFilteringProfileResponseContentItem]{resp.Content, resp.Last, resp.TotalPages}, nil
	})
}

// --- DataPatternsClient ---

// DataPatternsClient manages Enterprise DLP data patterns (`/v2/api/data-patterns`).
type DataPatternsClient struct{ cfg *internal.OAuthServiceConfig }

// List lists data patterns (`GET /v2/api/data-patterns`).
func (c *DataPatternsClient) List(ctx context.Context, opts ListOptions) (*parity.PageDataPatternResponse, error) {
	query, err := listQuery(opts)
	if err != nil {
		return nil, err
	}
	return typedhttp.Do[parity.PageDataPatternResponse](ctx, c.cfg, typedhttp.Options{
		MgmtRequestOptions: internal.MgmtRequestOptions{Method: http.MethodGet, Path: aisec.RuntimeV2ApiDataPatternsPath, Query: query},
		SafeErrors:         true,
		ResponseSchema:     "PageDataPatternResponseSchema",
	})
}

// Create creates a data pattern (`POST /v2/api/data-patterns`).
func (c *DataPatternsClient) Create(ctx context.Context, body parity.DataPatternRequest) (*parity.DataPatternResponse, error) {
	return typedhttp.Do[parity.DataPatternResponse](ctx, c.cfg, typedhttp.Options{
		MgmtRequestOptions: internal.MgmtRequestOptions{Method: http.MethodPost, Path: aisec.RuntimeV2ApiDataPatternsPath, Body: body},
		SafeErrors:         true,
		RequestSchema:      "DataPatternRequestSchema",
		ResponseSchema:     "DataPatternResponseSchema",
	})
}

// Get reads a data pattern (`GET /v2/api/data-patterns/{resourceId}`).
func (c *DataPatternsClient) Get(ctx context.Context, resourceID string) (*parity.DataPatternResponse, error) {
	if resourceID == "" {
		return nil, invalid("resource ID is required")
	}
	return typedhttp.Do[parity.DataPatternResponse](ctx, c.cfg, typedhttp.Options{
		MgmtRequestOptions: internal.MgmtRequestOptions{Method: http.MethodGet, Path: aisec.RuntimeV2ApiDataPatternsPath + "/" + internal.PathSeg(resourceID)},
		SafeErrors:         true,
		ResponseSchema:     "DataPatternResponseSchema",
	})
}

// Replace replaces a data pattern (`PUT /v2/api/data-patterns/{resourceId}`).
func (c *DataPatternsClient) Replace(ctx context.Context, resourceID string, body parity.DataPatternRequest) (*parity.DataPatternResponse, error) {
	if resourceID == "" {
		return nil, invalid("resource ID is required")
	}
	return typedhttp.Do[parity.DataPatternResponse](ctx, c.cfg, typedhttp.Options{
		MgmtRequestOptions: internal.MgmtRequestOptions{Method: http.MethodPut, Path: aisec.RuntimeV2ApiDataPatternsPath + "/" + internal.PathSeg(resourceID), Body: body},
		SafeErrors:         true,
		RequestSchema:      "DataPatternRequestSchema",
		ResponseSchema:     "DataPatternResponseSchema",
	})
}

// Patch partially updates a data pattern using JSON Merge Patch (`PATCH /v2/api/data-patterns/{resourceId}`).
func (c *DataPatternsClient) Patch(ctx context.Context, resourceID string, body parity.DataPatternPatchRequest) (*parity.DataPatternResponse, error) {
	if resourceID == "" {
		return nil, invalid("resource ID is required")
	}
	return typedhttp.Do[parity.DataPatternResponse](ctx, c.cfg, typedhttp.Options{
		MgmtRequestOptions: internal.MgmtRequestOptions{Method: http.MethodPatch, Path: aisec.RuntimeV2ApiDataPatternsPath + "/" + internal.PathSeg(resourceID), Body: body},
		SafeErrors:         true,
		RequestSchema:      "DataPatternPatchRequestSchema",
		ResponseSchema:     "DataPatternResponseSchema",
		ContentType:        "application/merge-patch+json",
	})
}

// Delete deletes (or archives server-side) a data pattern (`DELETE /v2/api/data-patterns/{resourceId}`).
func (c *DataPatternsClient) Delete(ctx context.Context, resourceID string) error {
	if resourceID == "" {
		return invalid("resource ID is required")
	}
	_, err := typedhttp.Do[any](ctx, c.cfg, typedhttp.Options{
		MgmtRequestOptions: internal.MgmtRequestOptions{Method: http.MethodDelete, Path: aisec.RuntimeV2ApiDataPatternsPath + "/" + internal.PathSeg(resourceID), ResponsePolicy: internal.AllowEmptyJSON},
		SafeErrors:         true,
	})
	return err
}

// ListAll collects pages of data patterns with bounded Spring pagination.
func (c *DataPatternsClient) ListAll(ctx context.Context, opts ListAllOptions) ([]parity.PageDataPatternResponseContentItem, error) {
	return collectSpring(ctx, opts, func(ctx context.Context, page, size int) (springPage[parity.PageDataPatternResponseContentItem], error) {
		resp, err := c.List(ctx, ListOptions{Page: &page, Size: &size, Sort: opts.Sort, Keywords: opts.Keywords})
		if err != nil {
			return springPage[parity.PageDataPatternResponseContentItem]{}, err
		}
		return springPage[parity.PageDataPatternResponseContentItem]{resp.Content, resp.Last, resp.TotalPages}, nil
	})
}

// --- DataProfilesClient ---

// DataProfilesClient manages Enterprise DLP data profiles (`/v2/api/data-profiles`).
// Responses use tolerant detection-rule decoding so unfamiliar server rule_type values
// decode and round-trip losslessly, while requests remain strictly validated.
type DataProfilesClient struct{ cfg *internal.OAuthServiceConfig }

// List lists data profiles (`GET /v2/api/data-profiles`).
func (c *DataProfilesClient) List(ctx context.Context, opts ListOptions) (*parity.PageDataProfileResponse, error) {
	query, err := listQuery(opts)
	if err != nil {
		return nil, err
	}
	return typedhttp.Do[parity.PageDataProfileResponse](ctx, c.cfg, typedhttp.Options{
		MgmtRequestOptions: internal.MgmtRequestOptions{Method: http.MethodGet, Path: aisec.RuntimeV2ApiDataProfilesPath, Query: query},
		SafeErrors:         true,
		ResponseSchema:     "TolerantPageDataProfileResponseSchema",
	})
}

// Create creates a data profile (`POST /v2/api/data-profiles`).
func (c *DataProfilesClient) Create(ctx context.Context, body parity.AdvancedDataProfileRequest) (*parity.DataProfileResponse, error) {
	return typedhttp.Do[parity.DataProfileResponse](ctx, c.cfg, typedhttp.Options{
		MgmtRequestOptions: internal.MgmtRequestOptions{Method: http.MethodPost, Path: aisec.RuntimeV2ApiDataProfilesPath, Body: body},
		SafeErrors:         true,
		RequestSchema:      "AdvancedDataProfileRequestSchema",
		ResponseSchema:     "TolerantDataProfileResponseSchema",
	})
}

// Get reads a data profile (`GET /v2/api/data-profiles/{resourceId}`).
func (c *DataProfilesClient) Get(ctx context.Context, resourceID string) (*parity.DataProfileResponse, error) {
	if resourceID == "" {
		return nil, invalid("resource ID is required")
	}
	return typedhttp.Do[parity.DataProfileResponse](ctx, c.cfg, typedhttp.Options{
		MgmtRequestOptions: internal.MgmtRequestOptions{Method: http.MethodGet, Path: aisec.RuntimeV2ApiDataProfilesPath + "/" + internal.PathSeg(resourceID)},
		SafeErrors:         true,
		ResponseSchema:     "TolerantDataProfileResponseSchema",
	})
}

// Replace replaces a data profile (`PUT /v2/api/data-profiles/{resourceId}`).
func (c *DataProfilesClient) Replace(ctx context.Context, resourceID string, body parity.AdvancedDataProfileRequest) (*parity.DataProfileResponse, error) {
	if resourceID == "" {
		return nil, invalid("resource ID is required")
	}
	return typedhttp.Do[parity.DataProfileResponse](ctx, c.cfg, typedhttp.Options{
		MgmtRequestOptions: internal.MgmtRequestOptions{Method: http.MethodPut, Path: aisec.RuntimeV2ApiDataProfilesPath + "/" + internal.PathSeg(resourceID), Body: body},
		SafeErrors:         true,
		RequestSchema:      "AdvancedDataProfileRequestSchema",
		ResponseSchema:     "TolerantDataProfileResponseSchema",
	})
}

// Patch partially updates a data profile using JSON Merge Patch (`PATCH /v2/api/data-profiles/{resourceId}`).
func (c *DataProfilesClient) Patch(ctx context.Context, resourceID string, body parity.DataProfilePatchRequest) (*parity.DataProfileResponse, error) {
	if resourceID == "" {
		return nil, invalid("resource ID is required")
	}
	return typedhttp.Do[parity.DataProfileResponse](ctx, c.cfg, typedhttp.Options{
		MgmtRequestOptions: internal.MgmtRequestOptions{Method: http.MethodPatch, Path: aisec.RuntimeV2ApiDataProfilesPath + "/" + internal.PathSeg(resourceID), Body: body},
		SafeErrors:         true,
		RequestSchema:      "DataProfilePatchRequestSchema",
		ResponseSchema:     "TolerantDataProfileResponseSchema",
		ContentType:        "application/merge-patch+json",
	})
}

// ListAll collects pages of data profiles with bounded Spring pagination.
func (c *DataProfilesClient) ListAll(ctx context.Context, opts ListAllOptions) ([]parity.PageDataProfileResponseContentItem, error) {
	return collectSpring(ctx, opts, func(ctx context.Context, page, size int) (springPage[parity.PageDataProfileResponseContentItem], error) {
		resp, err := c.List(ctx, ListOptions{Page: &page, Size: &size, Sort: opts.Sort, Keywords: opts.Keywords})
		if err != nil {
			return springPage[parity.PageDataProfileResponseContentItem]{}, err
		}
		return springPage[parity.PageDataProfileResponseContentItem]{resp.Content, resp.Last, resp.TotalPages}, nil
	})
}

// --- DictionariesClient ---

// DictionariesClient manages Enterprise DLP dictionaries (`/v2/api/dictionaries`).
type DictionariesClient struct{ cfg *internal.OAuthServiceConfig }

// List lists dictionaries (`GET /v2/api/dictionaries`).
func (c *DictionariesClient) List(ctx context.Context, opts ListOptions) (*parity.PageDictionaryResponse, error) {
	query, err := listQuery(opts)
	if err != nil {
		return nil, err
	}
	return typedhttp.Do[parity.PageDictionaryResponse](ctx, c.cfg, typedhttp.Options{
		MgmtRequestOptions: internal.MgmtRequestOptions{Method: http.MethodGet, Path: aisec.RuntimeV2ApiDictionariesPath, Query: query},
		SafeErrors:         true,
		ResponseSchema:     "PageDictionaryResponseSchema",
	})
}

// Create uploads metadata.json and a keyword file (`POST /v2/api/dictionaries`).
func (c *DictionariesClient) Create(ctx context.Context, input DictionaryUpload) (*parity.DictionaryResponse, error) {
	return c.upload(ctx, http.MethodPost, aisec.RuntimeV2ApiDictionariesPath, input)
}

// Replace replaces a dictionary via multipart upload (`PUT /v2/api/dictionaries/{resourceId}`).
// A documented 204 response returns nil, nil.
func (c *DictionariesClient) Replace(ctx context.Context, id string, input DictionaryUpload) (*parity.DictionaryResponse, error) {
	if id == "" {
		return nil, invalid("dictionary ID is required")
	}
	return c.upload(ctx, http.MethodPut, aisec.RuntimeV2ApiDictionariesPath+"/"+internal.PathSeg(id), input)
}

func (c *DictionariesClient) upload(ctx context.Context, method, path string, input DictionaryUpload) (*parity.DictionaryResponse, error) {
	if err := parity.Validate("DictionaryRequestSchema", input.Metadata); err != nil {
		return nil, aisec.WrapError("invalid dictionary metadata", aisec.UserRequestPayloadError, err)
	}
	if strings.TrimSpace(input.Metadata.OriginalFileName) == "" {
		return nil, invalid("dictionary filename is required")
	}
	metadata, err := json.Marshal(input.Metadata)
	if err != nil {
		return nil, aisec.WrapError("invalid dictionary metadata", aisec.UserRequestPayloadError, err)
	}
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	for _, part := range []struct {
		name, filename, kind string
		data                 []byte
	}{
		{"json", "metadata.json", "application/json", metadata},
		{"file", input.Metadata.OriginalFileName, "text/plain", input.File},
	} {
		header := textproto.MIMEHeader{}
		header.Set("Content-Disposition", mime.FormatMediaType("form-data", map[string]string{"name": part.name, "filename": part.filename}))
		header.Set("Content-Type", part.kind)
		writer, err := form.CreatePart(header)
		if err != nil {
			return nil, err
		}
		if _, err = writer.Write(part.data); err != nil {
			return nil, err
		}
	}
	if err := form.Close(); err != nil {
		return nil, err
	}
	query := url.Values{}
	if input.IncludeKeywords != nil {
		query.Set("keywords", fmt.Sprint(*input.IncludeKeywords))
	}
	raw, err := internal.DoMgmtRaw(ctx, c.cfg, internal.RawMgmtRequestOptions{
		Method:      method,
		Path:        path,
		Query:       query,
		Body:        body.Bytes(),
		ContentType: form.FormDataContentType(),
	})
	if err != nil {
		return nil, safeDictError(err)
	}
	if len(bytes.TrimSpace(raw.Body)) == 0 {
		if method == http.MethodPut && raw.Status == http.StatusNoContent {
			return nil, nil
		}
		return nil, aisec.NewHTTPError("expected dictionary response", aisec.AISecSDKInternalError, raw.Status)
	}
	if err := parity.ValidateJSON("DictionaryResponseSchema", raw.Body); err != nil {
		return nil, aisec.WrapError("invalid dictionary response", aisec.AISecSDKInternalError, err)
	}
	r, err := internal.DecodeMgmtResponse[parity.DictionaryResponse](raw, internal.RequireJSON)
	if err != nil {
		return nil, err
	}
	return &r.Data, nil
}

// Get reads a dictionary, optionally including keyword content (`GET /v2/api/dictionaries/{resourceId}`).
func (c *DictionariesClient) Get(ctx context.Context, id string, opts DictionaryGetOptions) (*parity.DictionaryResponse, error) {
	if id == "" {
		return nil, invalid("dictionary ID is required")
	}
	query := url.Values{}
	if opts.IncludeKeywords != nil {
		query.Set("keywords", fmt.Sprint(*opts.IncludeKeywords))
	}
	raw, err := internal.DoMgmtRaw(ctx, c.cfg, internal.RawMgmtRequestOptions{
		Method: http.MethodGet,
		Path:   aisec.RuntimeV2ApiDictionariesPath + "/" + internal.PathSeg(id),
		Query:  query,
	})
	if err != nil {
		return nil, safeDictError(err)
	}
	if err := parity.ValidateJSON("DictionaryResponseSchema", raw.Body); err != nil {
		return nil, aisec.WrapError("invalid dictionary response", aisec.AISecSDKInternalError, err)
	}
	r, err := internal.DecodeMgmtResponse[parity.DictionaryResponse](raw, internal.RequireJSON)
	if err != nil {
		return nil, err
	}
	return &r.Data, nil
}

// Patch partially updates a dictionary using JSON Merge Patch (`PATCH /v2/api/dictionaries/{resourceId}`).
func (c *DictionariesClient) Patch(ctx context.Context, resourceID string, body parity.DictionaryPatchRequest) (*parity.DictionaryResponse, error) {
	if resourceID == "" {
		return nil, invalid("resource ID is required")
	}
	return typedhttp.Do[parity.DictionaryResponse](ctx, c.cfg, typedhttp.Options{
		MgmtRequestOptions: internal.MgmtRequestOptions{Method: http.MethodPatch, Path: aisec.RuntimeV2ApiDictionariesPath + "/" + internal.PathSeg(resourceID), Body: body},
		SafeErrors:         true,
		RequestSchema:      "DictionaryPatchRequestSchema",
		ResponseSchema:     "DictionaryResponseSchema",
		ContentType:        "application/merge-patch+json",
	})
}

// Delete deletes a dictionary (`DELETE /v2/api/dictionaries/{resourceId}`).
func (c *DictionariesClient) Delete(ctx context.Context, resourceID string) error {
	if resourceID == "" {
		return invalid("resource ID is required")
	}
	_, err := typedhttp.Do[any](ctx, c.cfg, typedhttp.Options{
		MgmtRequestOptions: internal.MgmtRequestOptions{Method: http.MethodDelete, Path: aisec.RuntimeV2ApiDictionariesPath + "/" + internal.PathSeg(resourceID), ResponsePolicy: internal.AllowEmptyJSON},
		SafeErrors:         true,
	})
	return err
}

// ListAll collects pages of dictionaries with bounded Spring pagination.
func (c *DictionariesClient) ListAll(ctx context.Context, opts ListAllOptions) ([]parity.PageDictionaryResponseContentItem, error) {
	return collectSpring(ctx, opts, func(ctx context.Context, page, size int) (springPage[parity.PageDictionaryResponseContentItem], error) {
		resp, err := c.List(ctx, ListOptions{Page: &page, Size: &size, Sort: opts.Sort, Keywords: opts.Keywords})
		if err != nil {
			return springPage[parity.PageDictionaryResponseContentItem]{}, err
		}
		return springPage[parity.PageDictionaryResponseContentItem]{resp.Content, resp.Last, resp.TotalPages}, nil
	})
}

func safeDictError(err error) error {
	wrapped := aisec.WrapError("dictionary request failed", aisec.ClientSideError, err)
	var sdk *aisec.AISecSDKError
	if errors.As(err, &sdk) {
		wrapped.StatusCode = sdk.StatusCode
		wrapped.ErrorType = sdk.ErrorType
		wrapped.RemoteOutcome = sdk.RemoteOutcome
	}
	return wrapped
}
