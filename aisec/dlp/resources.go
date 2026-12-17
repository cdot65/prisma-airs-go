package dlp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"mime"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"strings"

	"github.com/cdot65/prisma-airs-go/aisec"
	"github.com/cdot65/prisma-airs-go/aisec/dlp/schema"
	"github.com/cdot65/prisma-airs-go/aisec/internal"
	"github.com/cdot65/prisma-airs-go/aisec/internal/typedhttp"
)

// --- PeripheralsClient (5 ops) ---

// PeripheralsClient manages peripheral devices (USB, printer, network share) used by endpoint policies.
type PeripheralsClient struct{ cfg *internal.OAuthServiceConfig }

// List lists peripheral devices (`GET /v2/api/peripherals`).
func (c *PeripheralsClient) List(ctx context.Context, opts PeripheralListOptions) (*schema.PagePeripheralResponse, error) {
	query, err := springQuery(opts.Page, opts.Size, opts.Sort)
	if err != nil {
		return nil, err
	}
	if opts.PeripheralType != "" {
		if err := validateFilter("peripheral-type", opts.PeripheralType); err != nil {
			return nil, err
		}
		query.Set("peripheral-type", opts.PeripheralType)
	}
	if opts.WithGroups != nil {
		query.Set("with-groups", fmt.Sprint(*opts.WithGroups))
	}
	resp, err := internal.DoMgmtRequest[schema.PagePeripheralResponse](ctx, c.cfg, internal.MgmtRequestOptions{
		Method: http.MethodGet,
		Path:   aisec.DLPPeripheralsPath,
		Query:  query,
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// ListAll collects peripheral pages using bounded Spring pagination.
func (c *PeripheralsClient) ListAll(ctx context.Context, filter PeripheralListOptions, bounds ListAllOptions) ([]schema.PeripheralResponse, error) {
	return collectSpring(ctx, bounds, func(ctx context.Context, page, size int) (springPage[schema.PeripheralResponse], error) {
		opts := filter
		opts.Page = &page
		opts.Size = &size
		if len(bounds.Sort) > 0 {
			opts.Sort = bounds.Sort
		}
		resp, err := c.List(ctx, opts)
		if err != nil {
			return springPage[schema.PeripheralResponse]{}, err
		}
		return springPage[schema.PeripheralResponse]{
			items:      derefSlice(resp.Content),
			last:       resp.Last,
			totalPages: int64ToFloatPtr(resp.TotalPages),
		}, nil
	})
}

// Create creates a peripheral device (`POST /v2/api/peripherals`).
func (c *PeripheralsClient) Create(ctx context.Context, body schema.PeripheralRequest) (*schema.PeripheralResponse, error) {
	resp, err := internal.DoMgmtRequest[schema.PeripheralResponse](ctx, c.cfg, internal.MgmtRequestOptions{
		Method: http.MethodPost,
		Path:   aisec.DLPPeripheralsPath,
		Body:   body,
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// Get reads a peripheral device (`GET /v2/api/peripherals/{resourceId}`).
func (c *PeripheralsClient) Get(ctx context.Context, resourceID string) (*schema.PeripheralResponse, error) {
	if resourceID == "" {
		return nil, invalid("resource ID is required")
	}
	resp, err := internal.DoMgmtRequest[schema.PeripheralResponse](ctx, c.cfg, internal.MgmtRequestOptions{
		Method: http.MethodGet,
		Path:   aisec.DLPPeripheralsPath + "/" + internal.PathSeg(resourceID),
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// Replace replaces a peripheral device (`PUT /v2/api/peripherals/{resourceId}`).
func (c *PeripheralsClient) Replace(ctx context.Context, resourceID string, body schema.PeripheralRequest) (*schema.PeripheralResponse, error) {
	if resourceID == "" {
		return nil, invalid("resource ID is required")
	}
	resp, err := internal.DoMgmtRequest[schema.PeripheralResponse](ctx, c.cfg, internal.MgmtRequestOptions{
		Method: http.MethodPut,
		Path:   aisec.DLPPeripheralsPath + "/" + internal.PathSeg(resourceID),
		Body:   body,
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// Delete deletes a peripheral device (`DELETE /v2/api/peripherals/{resourceId}`).
func (c *PeripheralsClient) Delete(ctx context.Context, resourceID string) error {
	if resourceID == "" {
		return invalid("resource ID is required")
	}
	_, err := internal.DoMgmtRequest[any](ctx, c.cfg, internal.MgmtRequestOptions{
		Method:         http.MethodDelete,
		Path:           aisec.DLPPeripheralsPath + "/" + internal.PathSeg(resourceID),
		ResponsePolicy: internal.AllowEmptyJSON,
	})
	return err
}

// --- OcrEnablementClient (2 ops) ---

// OcrEnablementClient manages Optical Character Recognition (OCR) enablement per target service.
type OcrEnablementClient struct{ cfg *internal.OAuthServiceConfig }

// Get reads the OCR enablement configuration, optionally scoped to targetServiceName (`GET /v2/api/ocr`).
// Live Enterprise DLP may return either a single JSON object or a JSON array of
// OcrEnablementResponse items; Get accepts both shapes and returns the matching or first entry.
func (c *OcrEnablementClient) Get(ctx context.Context, targetServiceName string) (*schema.OcrEnablementResponse, error) {
	items, err := c.List(ctx, targetServiceName)
	if err != nil {
		return nil, err
	}
	if len(items) == 0 {
		return &schema.OcrEnablementResponse{}, nil
	}
	if targetServiceName != "" {
		for i := range items {
			if items[i].ServiceName != nil && *items[i].ServiceName == targetServiceName {
				return &items[i], nil
			}
		}
	}
	return &items[0], nil
}

// List reads OCR enablement entries (`GET /v2/api/ocr`), normalizing both single-object
// and array wire responses from Enterprise DLP into a slice.
func (c *OcrEnablementClient) List(ctx context.Context, targetServiceName string) ([]schema.OcrEnablementResponse, error) {
	query := url.Values{}
	if targetServiceName != "" {
		if err := validateFilter("target-service-name", targetServiceName); err != nil {
			return nil, err
		}
		query.Set("target-service-name", targetServiceName)
	}
	raw, err := internal.DoMgmtRaw(ctx, c.cfg, internal.RawMgmtRequestOptions{
		Method: http.MethodGet,
		Path:   aisec.DLPOcrEnablementPath,
		Query:  query,
	})
	if err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(raw.Body)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		decoded, err := internal.DecodeMgmtResponse[[]schema.OcrEnablementResponse](raw, internal.RequireJSON)
		if err != nil {
			return nil, err
		}
		return decoded.Data, nil
	}
	decoded, err := internal.DecodeMgmtResponse[schema.OcrEnablementResponse](raw, internal.RequireJSON)
	if err != nil {
		return nil, err
	}
	return []schema.OcrEnablementResponse{decoded.Data}, nil
}

// Update updates the OCR enablement setting for a target service (`PUT /v2/api/ocr`).
func (c *OcrEnablementClient) Update(ctx context.Context, body schema.OcrEnablementRequest) error {
	_, err := internal.DoMgmtRequest[any](ctx, c.cfg, internal.MgmtRequestOptions{
		Method:         http.MethodPut,
		Path:           aisec.DLPOcrEnablementPath,
		Body:           body,
		ResponsePolicy: internal.AllowEmptyJSON,
	})
	return err
}

// --- EndpointPoliciesClient (6 ops) ---

// EndpointPoliciesClient manages endpoint DLP policies (`/v2/api/endpoint-policies`).
type EndpointPoliciesClient struct{ cfg *internal.OAuthServiceConfig }

// List lists endpoint DLP policies (`GET /v2/api/endpoint-policies`).
func (c *EndpointPoliciesClient) List(ctx context.Context, opts EndpointPolicyListOptions) (*schema.PageEndpointPolicyResponse, error) {
	query, err := springQuery(opts.Page, opts.Size, opts.Sort)
	if err != nil {
		return nil, err
	}
	if opts.Enabled != nil {
		query.Set("enabled", fmt.Sprint(*opts.Enabled))
	}
	resp, err := internal.DoMgmtRequest[schema.PageEndpointPolicyResponse](ctx, c.cfg, internal.MgmtRequestOptions{
		Method: http.MethodGet,
		Path:   aisec.DLPEndpointPoliciesPath,
		Query:  query,
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// ListAll collects endpoint policy pages using bounded Spring pagination.
func (c *EndpointPoliciesClient) ListAll(ctx context.Context, filter EndpointPolicyListOptions, bounds ListAllOptions) ([]schema.EndpointPolicyResponse, error) {
	return collectSpring(ctx, bounds, func(ctx context.Context, page, size int) (springPage[schema.EndpointPolicyResponse], error) {
		opts := filter
		opts.Page = &page
		opts.Size = &size
		if len(bounds.Sort) > 0 {
			opts.Sort = bounds.Sort
		}
		resp, err := c.List(ctx, opts)
		if err != nil {
			return springPage[schema.EndpointPolicyResponse]{}, err
		}
		return springPage[schema.EndpointPolicyResponse]{
			items:      derefSlice(resp.Content),
			last:       resp.Last,
			totalPages: int64ToFloatPtr(resp.TotalPages),
		}, nil
	})
}

// Create creates an endpoint DLP policy (`POST /v2/api/endpoint-policies`).
func (c *EndpointPoliciesClient) Create(ctx context.Context, body schema.EndpointPolicyRequest) (*schema.EndpointPolicyResponse, error) {
	resp, err := internal.DoMgmtRequest[schema.EndpointPolicyResponse](ctx, c.cfg, internal.MgmtRequestOptions{
		Method: http.MethodPost,
		Path:   aisec.DLPEndpointPoliciesPath,
		Body:   body,
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// Get reads an endpoint DLP policy (`GET /v2/api/endpoint-policies/{resourceId}`).
func (c *EndpointPoliciesClient) Get(ctx context.Context, resourceID string) (*schema.EndpointPolicyResponse, error) {
	if resourceID == "" {
		return nil, invalid("resource ID is required")
	}
	resp, err := internal.DoMgmtRequest[schema.EndpointPolicyResponse](ctx, c.cfg, internal.MgmtRequestOptions{
		Method: http.MethodGet,
		Path:   aisec.DLPEndpointPoliciesPath + "/" + internal.PathSeg(resourceID),
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// Replace replaces an endpoint DLP policy (`PUT /v2/api/endpoint-policies/{resourceId}`).
func (c *EndpointPoliciesClient) Replace(ctx context.Context, resourceID string, body schema.EndpointPolicyRequest) (*schema.EndpointPolicyResponse, error) {
	if resourceID == "" {
		return nil, invalid("resource ID is required")
	}
	resp, err := internal.DoMgmtRequest[schema.EndpointPolicyResponse](ctx, c.cfg, internal.MgmtRequestOptions{
		Method: http.MethodPut,
		Path:   aisec.DLPEndpointPoliciesPath + "/" + internal.PathSeg(resourceID),
		Body:   body,
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// Patch partially updates an endpoint DLP policy using JSON Merge Patch (`PATCH /v2/api/endpoint-policies/{resourceId}`).
func (c *EndpointPoliciesClient) Patch(ctx context.Context, resourceID string, body schema.EndpointPolicyPatchRequest) (*schema.EndpointPolicyResponse, error) {
	if resourceID == "" {
		return nil, invalid("resource ID is required")
	}
	return typedhttp.Do[schema.EndpointPolicyResponse](ctx, c.cfg, typedhttp.Options{
		MgmtRequestOptions: internal.MgmtRequestOptions{Method: http.MethodPatch, Path: aisec.DLPEndpointPoliciesPath + "/" + internal.PathSeg(resourceID), Body: body},
		ContentType:        "application/merge-patch+json",
	})
}

// Delete deletes an endpoint DLP policy (`DELETE /v2/api/endpoint-policies/{resourceId}`).
func (c *EndpointPoliciesClient) Delete(ctx context.Context, resourceID string) error {
	if resourceID == "" {
		return invalid("resource ID is required")
	}
	_, err := internal.DoMgmtRequest[any](ctx, c.cfg, internal.MgmtRequestOptions{
		Method:         http.MethodDelete,
		Path:           aisec.DLPEndpointPoliciesPath + "/" + internal.PathSeg(resourceID),
		ResponsePolicy: internal.AllowEmptyJSON,
	})
	return err
}

// --- DocumentTypesClient (6 ops) ---

// DocumentTypesClient manages fingerprint and trainable-classifier document types (`/v2/api/document-types`).
type DocumentTypesClient struct{ cfg *internal.OAuthServiceConfig }

// List lists document types (`GET /v2/api/document-types`).
func (c *DocumentTypesClient) List(ctx context.Context, opts ListOptions) (*schema.PageDocumentTypeResponse, error) {
	query, err := springQuery(opts.Page, opts.Size, opts.Sort)
	if err != nil {
		return nil, err
	}
	resp, err := internal.DoMgmtRequest[schema.PageDocumentTypeResponse](ctx, c.cfg, internal.MgmtRequestOptions{
		Method: http.MethodGet,
		Path:   aisec.DLPDocumentTypesPath,
		Query:  query,
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// ListAll collects document type pages using bounded Spring pagination.
func (c *DocumentTypesClient) ListAll(ctx context.Context, opts ListAllOptions) ([]schema.DocumentTypeResponse, error) {
	return collectSpring(ctx, opts, func(ctx context.Context, page, size int) (springPage[schema.DocumentTypeResponse], error) {
		resp, err := c.List(ctx, ListOptions{Page: &page, Size: &size, Sort: opts.Sort})
		if err != nil {
			return springPage[schema.DocumentTypeResponse]{}, err
		}
		return springPage[schema.DocumentTypeResponse]{
			items:      derefSlice(resp.Content),
			last:       resp.Last,
			totalPages: int64ToFloatPtr(resp.TotalPages),
		}, nil
	})
}

// Create uploads document type metadata and optional training files (`POST /v2/api/document-types`).
func (c *DocumentTypesClient) Create(ctx context.Context, upload DocumentTypeUpload) (*schema.DocumentTypeResponse, error) {
	if strings.TrimSpace(upload.Metadata.Name) == "" {
		return nil, invalid("document type name is required")
	}
	if strings.TrimSpace(upload.Metadata.OriginalFileName) == "" {
		return nil, invalid("document type original_file_name is required")
	}
	metaBytes, err := json.Marshal(upload.Metadata)
	if err != nil {
		return nil, aisec.WrapError("invalid document type metadata", aisec.UserRequestPayloadError, err)
	}
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	writePart := func(fieldName, filename, contentType string, data []byte) error {
		h := textproto.MIMEHeader{}
		h.Set("Content-Disposition", mime.FormatMediaType("form-data", map[string]string{"name": fieldName, "filename": filename}))
		if contentType == "" {
			contentType = "application/octet-stream"
		}
		h.Set("Content-Type", contentType)
		w, err := form.CreatePart(h)
		if err != nil {
			return err
		}
		_, err = w.Write(data)
		return err
	}
	if err := writePart("json", "metadata.json", "application/json", metaBytes); err != nil {
		return nil, err
	}
	if upload.File != nil {
		filename := upload.Metadata.OriginalFileName
		if err := writePart("file", filename, upload.File.ContentType, upload.File.Data); err != nil {
			return nil, err
		}
	}
	for _, sample := range []struct {
		name string
		file *BinaryFile
	}{
		{"positive", upload.Positive},
		{"negative", upload.Negative},
	} {
		if sample.file != nil {
			fn := sample.file.Filename
			if fn == "" {
				fn = sample.name + ".bin"
			}
			if err := writePart(sample.name, fn, sample.file.ContentType, sample.file.Data); err != nil {
				return nil, err
			}
		}
	}
	if err := form.Close(); err != nil {
		return nil, err
	}
	raw, err := internal.DoMgmtRaw(ctx, c.cfg, internal.RawMgmtRequestOptions{
		Method:      http.MethodPost,
		Path:        aisec.DLPDocumentTypesPath,
		Body:        body.Bytes(),
		ContentType: form.FormDataContentType(),
	})
	if err != nil {
		return nil, err
	}
	decoded, err := internal.DecodeMgmtResponse[schema.DocumentTypeResponse](raw, internal.RequireJSON)
	if err != nil {
		return nil, err
	}
	return &decoded.Data, nil
}

// Get reads a document type (`GET /v2/api/document-types/{resourceId}`).
func (c *DocumentTypesClient) Get(ctx context.Context, resourceID string) (*schema.DocumentTypeResponse, error) {
	if resourceID == "" {
		return nil, invalid("resource ID is required")
	}
	resp, err := internal.DoMgmtRequest[schema.DocumentTypeResponse](ctx, c.cfg, internal.MgmtRequestOptions{
		Method: http.MethodGet,
		Path:   aisec.DLPDocumentTypesPath + "/" + internal.PathSeg(resourceID),
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// Replace replaces a document type (`PUT /v2/api/document-types/{resourceId}`).
func (c *DocumentTypesClient) Replace(ctx context.Context, resourceID string, body schema.DocumentTypeRequest) (*schema.DocumentTypeResponse, error) {
	if resourceID == "" {
		return nil, invalid("resource ID is required")
	}
	resp, err := internal.DoMgmtRequest[schema.DocumentTypeResponse](ctx, c.cfg, internal.MgmtRequestOptions{
		Method: http.MethodPut,
		Path:   aisec.DLPDocumentTypesPath + "/" + internal.PathSeg(resourceID),
		Body:   body,
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// Patch partially updates a document type using JSON Merge Patch (`PATCH /v2/api/document-types/{resourceId}`).
func (c *DocumentTypesClient) Patch(ctx context.Context, resourceID string, body schema.DocumentTypePatchRequest) (*schema.DocumentTypeResponse, error) {
	if resourceID == "" {
		return nil, invalid("resource ID is required")
	}
	return typedhttp.Do[schema.DocumentTypeResponse](ctx, c.cfg, typedhttp.Options{
		MgmtRequestOptions: internal.MgmtRequestOptions{Method: http.MethodPatch, Path: aisec.DLPDocumentTypesPath + "/" + internal.PathSeg(resourceID), Body: body},
		ContentType:        "application/merge-patch+json",
	})
}

// Delete deletes a document type (`DELETE /v2/api/document-types/{resourceId}`).
func (c *DocumentTypesClient) Delete(ctx context.Context, resourceID string) error {
	if resourceID == "" {
		return invalid("resource ID is required")
	}
	_, err := internal.DoMgmtRequest[any](ctx, c.cfg, internal.MgmtRequestOptions{
		Method:         http.MethodDelete,
		Path:           aisec.DLPDocumentTypesPath + "/" + internal.PathSeg(resourceID),
		ResponsePolicy: internal.AllowEmptyJSON,
	})
	return err
}

// --- EdmDatasetsClient (3 ops) ---

// EdmDatasetsClient lists, reads, and deletes Exact Data Matching (EDM) datasets (`/v2/api/edm-datasets`).
type EdmDatasetsClient struct{ cfg *internal.OAuthServiceConfig }

// List lists EDM datasets (`GET /v2/api/edm-datasets`).
func (c *EdmDatasetsClient) List(ctx context.Context, opts ListOptions) (*schema.PageEdmDatasetResponse, error) {
	query, err := springQuery(opts.Page, opts.Size, opts.Sort)
	if err != nil {
		return nil, err
	}
	resp, err := internal.DoMgmtRequest[schema.PageEdmDatasetResponse](ctx, c.cfg, internal.MgmtRequestOptions{
		Method: http.MethodGet,
		Path:   aisec.DLPEdmDatasetsPath,
		Query:  query,
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// ListAll collects EDM dataset pages using bounded Spring pagination.
func (c *EdmDatasetsClient) ListAll(ctx context.Context, opts ListAllOptions) ([]schema.EdmDatasetResponse, error) {
	return collectSpring(ctx, opts, func(ctx context.Context, page, size int) (springPage[schema.EdmDatasetResponse], error) {
		resp, err := c.List(ctx, ListOptions{Page: &page, Size: &size, Sort: opts.Sort})
		if err != nil {
			return springPage[schema.EdmDatasetResponse]{}, err
		}
		return springPage[schema.EdmDatasetResponse]{
			items:      derefSlice(resp.Content),
			last:       resp.Last,
			totalPages: int64ToFloatPtr(resp.TotalPages),
		}, nil
	})
}

// Get reads one EDM dataset (`GET /v2/api/edm-datasets/{resourceId}`).
func (c *EdmDatasetsClient) Get(ctx context.Context, resourceID string) (*schema.EdmDatasetResponse, error) {
	if resourceID == "" {
		return nil, invalid("resource ID is required")
	}
	resp, err := internal.DoMgmtRequest[schema.EdmDatasetResponse](ctx, c.cfg, internal.MgmtRequestOptions{
		Method: http.MethodGet,
		Path:   aisec.DLPEdmDatasetsPath + "/" + internal.PathSeg(resourceID),
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// Delete deletes one EDM dataset (`DELETE /v2/api/edm-datasets/{resourceId}`).
func (c *EdmDatasetsClient) Delete(ctx context.Context, resourceID string) error {
	if resourceID == "" {
		return invalid("resource ID is required")
	}
	_, err := internal.DoMgmtRequest[any](ctx, c.cfg, internal.MgmtRequestOptions{
		Method:         http.MethodDelete,
		Path:           aisec.DLPEdmDatasetsPath + "/" + internal.PathSeg(resourceID),
		ResponsePolicy: internal.AllowEmptyJSON,
	})
	return err
}

// --- ReportsClient (1 op) ---

// ReportsClient retrieves DLP content-inspection scan reports (`/v1/public/report/{reportId}`).
type ReportsClient struct{ cfg *internal.OAuthServiceConfig }

// Get reads one scan report (`GET /v1/public/report/{reportId}`).
// Setting fetchSnippets to true requests sensitive matched content snippets from the service.
func (c *ReportsClient) Get(ctx context.Context, reportID string, fetchSnippets *bool) (*schema.ScanContentResponse, error) {
	if reportID == "" {
		return nil, invalid("report ID is required")
	}
	query := url.Values{}
	if fetchSnippets != nil {
		query.Set("fetchSnippets", fmt.Sprint(*fetchSnippets))
	}
	resp, err := internal.DoMgmtRequest[schema.ScanContentResponse](ctx, c.cfg, internal.MgmtRequestOptions{
		Method: http.MethodGet,
		Path:   aisec.DLPReportsPath + "/" + internal.PathSeg(reportID),
		Query:  query,
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}
