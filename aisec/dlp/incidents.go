package dlp

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"

	"github.com/cdot65/prisma-airs-go/aisec"
	"github.com/cdot65/prisma-airs-go/aisec/dlp/schema"
	"github.com/cdot65/prisma-airs-go/aisec/internal"
)

// --- IncidentsClient (v4, 5 ops) ---

// IncidentsClient manages Enterprise DLP incident inventory, detail, export, and bulk updates (`/v4/api/incidents`).
type IncidentsClient struct{ cfg *internal.OAuthServiceConfig }

// Query submits an asynchronous incident inventory query (`POST /v4/api/incidents`).
func (c *IncidentsClient) Query(ctx context.Context, body schema.IncidentInventoryRequest, includeDataProfiles *bool) (*schema.IncidentInventoryResponse, error) {
	query := url.Values{}
	if includeDataProfiles != nil {
		query.Set("include_data_profiles", fmt.Sprint(*includeDataProfiles))
	}
	resp, err := internal.DoMgmtRequest[schema.IncidentInventoryResponse](ctx, c.cfg, internal.MgmtRequestOptions{
		Method: http.MethodPost,
		Path:   aisec.DLPIncidentsPath,
		Query:  query,
		Body:   body,
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// Results reads one page of a submitted incident query (`GET /v4/api/incidents`).
func (c *IncidentsClient) Results(ctx context.Context, opts IncidentResultsOptions) (*schema.IncidentInventoryResponse, error) {
	if opts.Token == "" {
		return nil, invalid("query token is required")
	}
	if opts.Offset < 0 {
		return nil, invalid("offset must be nonnegative")
	}
	if opts.PageSize < 1 {
		return nil, invalid("pageSize must be positive")
	}
	query := url.Values{}
	query.Set("token", opts.Token)
	query.Set("offset", strconv.Itoa(opts.Offset))
	query.Set("pageSize", strconv.Itoa(opts.PageSize))
	if opts.IncludeDataProfiles != nil {
		query.Set("include_data_profiles", fmt.Sprint(*opts.IncludeDataProfiles))
	}
	resp, err := internal.DoMgmtRequest[schema.IncidentInventoryResponse](ctx, c.cfg, internal.MgmtRequestOptions{
		Method: http.MethodGet,
		Path:   aisec.DLPIncidentsPath,
		Query:  query,
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// Export requests an asynchronous incident export (`POST /v4/api/incidents/download`).
// The returned download_url is data; the SDK never fetches it automatically.
func (c *IncidentsClient) Export(ctx context.Context, body schema.ResultsDownloadRequest) (*schema.ResultsDownloadResponse, error) {
	resp, err := internal.DoMgmtRequest[schema.ResultsDownloadResponse](ctx, c.cfg, internal.MgmtRequestOptions{
		Method: http.MethodPost,
		Path:   aisec.DLPIncidentsPath + "/download",
		Body:   body,
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// Update bulk-updates multiple incidents (`POST /v4/api/incidents/management`).
func (c *IncidentsClient) Update(ctx context.Context, body schema.IncidentUpdateRequest) (*schema.IncidentUpdateResults, error) {
	resp, err := internal.DoMgmtRequest[schema.IncidentUpdateResults](ctx, c.cfg, internal.MgmtRequestOptions{
		Method: http.MethodPost,
		Path:   aisec.DLPIncidentsPath + "/management",
		Body:   body,
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// Get retrieves one incident (`GET /v4/api/incidents/{id}`).
// Sibling route names (`"download"`, `"management"`) are rejected before authentication.
func (c *IncidentsClient) Get(ctx context.Context, id string, includeSnippets *bool) (*schema.IncidentDetailResponse, error) {
	if id == "" || id == "download" || id == "management" {
		return nil, invalid("invalid incident ID")
	}
	query := url.Values{}
	if includeSnippets != nil {
		query.Set("includeSnippets", fmt.Sprint(*includeSnippets))
	}
	resp, err := internal.DoMgmtRequest[schema.IncidentDetailResponse](ctx, c.cfg, internal.MgmtRequestOptions{
		Method: http.MethodGet,
		Path:   aisec.DLPIncidentsPath + "/" + internal.PathSeg(id),
		Query:  query,
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// --- LegacyIncidentsClient (v1/v2 deprecated, 9 ops) ---

// LegacyIncidentsClient accesses the deprecated v1/v2 incident routes.
// Prefer IncidentsClient (`/v4/api/incidents`) for new integrations.
type LegacyIncidentsClient struct{ cfg *internal.OAuthServiceConfig }

func regionQuery(region string) (url.Values, error) {
	q := url.Values{}
	if region != "" {
		if err := validateFilter("region", region); err != nil {
			return nil, err
		}
		q.Set("region", region)
	}
	return q, nil
}

func validateLegacyIncidentID(id string) error {
	if id == "" || id == "assignee" {
		return invalid("invalid incident ID")
	}
	return nil
}

// List lists incidents via the deprecated v2 route (`GET /v2/api/incidents`).
func (c *LegacyIncidentsClient) List(ctx context.Context, opts LegacyIncidentListOptions) (*schema.IncidentResponse, error) {
	query := url.Values{}
	if opts.Ascending != nil {
		query.Set("ascending", fmt.Sprint(*opts.Ascending))
	}
	for _, pair := range []struct{ key, val string }{
		{"channel", opts.Channel},
		{"start_time", opts.StartTime},
		{"end_time", opts.EndTime},
		{"file_shas", opts.FileSHAs},
		{"region", opts.Region},
		{"sort_by", opts.SortBy},
	} {
		if pair.val != "" {
			if err := validateFilter(pair.key, pair.val); err != nil {
				return nil, err
			}
			query.Set(pair.key, pair.val)
		}
	}
	if opts.PageNumber != nil {
		if *opts.PageNumber < 0 {
			return nil, invalid("page_number must be nonnegative")
		}
		query.Set("page_number", strconv.Itoa(*opts.PageNumber))
	}
	if opts.PageSize != nil {
		if *opts.PageSize < 1 {
			return nil, invalid("page_size must be positive")
		}
		query.Set("page_size", strconv.Itoa(*opts.PageSize))
	}
	for _, r := range opts.ReportIDs {
		query.Add("report_ids", r)
	}
	for _, u := range opts.UserIDs {
		query.Add("user_ids", u)
	}
	resp, err := internal.DoMgmtRequest[schema.IncidentResponse](ctx, c.cfg, internal.MgmtRequestOptions{
		Method: http.MethodGet,
		Path:   aisec.DLPLegacyIncidentsV2Path,
		Query:  query,
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// Get reads one incident via the deprecated v2 route (`GET /v2/api/incidents/{incidentID}`).
func (c *LegacyIncidentsClient) Get(ctx context.Context, incidentID, region string) (*schema.IncidentResponseDto, error) {
	if incidentID == "" {
		return nil, invalid("incident ID is required")
	}
	q, err := regionQuery(region)
	if err != nil {
		return nil, err
	}
	resp, err := internal.DoMgmtRequest[schema.IncidentResponseDto](ctx, c.cfg, internal.MgmtRequestOptions{
		Method: http.MethodGet,
		Path:   aisec.DLPLegacyIncidentsV2Path + "/" + internal.PathSeg(incidentID),
		Query:  q,
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// SetAssignee assigns an incident (`PUT /v1/api/incidents/{incidentID}/assignee`).
// The request body is encoded as a JSON string.
func (c *LegacyIncidentsClient) SetAssignee(ctx context.Context, incidentID, assignee, region string) error {
	if err := validateLegacyIncidentID(incidentID); err != nil {
		return err
	}
	q, err := regionQuery(region)
	if err != nil {
		return err
	}
	_, err = internal.DoMgmtRequest[any](ctx, c.cfg, internal.MgmtRequestOptions{
		Method:         http.MethodPut,
		Path:           aisec.DLPLegacyIncidentsV1Path + "/" + internal.PathSeg(incidentID) + "/assignee",
		Query:          q,
		Body:           assignee,
		ResponsePolicy: internal.AllowEmptyJSON,
	})
	return err
}

// SetNotes replaces an incident's notes (`PUT /v1/api/incidents/{incidentID}/notes`).
// The request body is encoded as a JSON string.
func (c *LegacyIncidentsClient) SetNotes(ctx context.Context, incidentID, notes, region string) error {
	if err := validateLegacyIncidentID(incidentID); err != nil {
		return err
	}
	q, err := regionQuery(region)
	if err != nil {
		return err
	}
	_, err = internal.DoMgmtRequest[any](ctx, c.cfg, internal.MgmtRequestOptions{
		Method:         http.MethodPut,
		Path:           aisec.DLPLegacyIncidentsV1Path + "/" + internal.PathSeg(incidentID) + "/notes",
		Query:          q,
		Body:           notes,
		ResponsePolicy: internal.AllowEmptyJSON,
	})
	return err
}

// DeleteNotes removes an incident's notes (`DELETE /v1/api/incidents/{incidentID}/notes`).
func (c *LegacyIncidentsClient) DeleteNotes(ctx context.Context, incidentID, region string) error {
	if err := validateLegacyIncidentID(incidentID); err != nil {
		return err
	}
	q, err := regionQuery(region)
	if err != nil {
		return err
	}
	_, err = internal.DoMgmtRequest[any](ctx, c.cfg, internal.MgmtRequestOptions{
		Method:         http.MethodDelete,
		Path:           aisec.DLPLegacyIncidentsV1Path + "/" + internal.PathSeg(incidentID) + "/notes",
		Query:          q,
		ResponsePolicy: internal.AllowEmptyJSON,
	})
	return err
}

// SetResolutionStatus updates an incident's resolution status (`PUT /v1/api/incidents/{incidentID}/resolution-status`).
// The request body is encoded as a JSON string.
func (c *LegacyIncidentsClient) SetResolutionStatus(ctx context.Context, incidentID, status, region string) error {
	if err := validateLegacyIncidentID(incidentID); err != nil {
		return err
	}
	q, err := regionQuery(region)
	if err != nil {
		return err
	}
	_, err = internal.DoMgmtRequest[any](ctx, c.cfg, internal.MgmtRequestOptions{
		Method:         http.MethodPut,
		Path:           aisec.DLPLegacyIncidentsV1Path + "/" + internal.PathSeg(incidentID) + "/resolution-status",
		Query:          q,
		Body:           status,
		ResponsePolicy: internal.AllowEmptyJSON,
	})
	return err
}

// ListAssignees lists incident assignees (`GET /v1/api/incidents/assignee`).
func (c *LegacyIncidentsClient) ListAssignees(ctx context.Context) ([]schema.IncidentAssignee, error) {
	resp, err := internal.DoMgmtRequest[[]schema.IncidentAssignee](ctx, c.cfg, internal.MgmtRequestOptions{
		Method: http.MethodGet,
		Path:   aisec.DLPLegacyIncidentsV1Path + "/assignee",
	})
	if err != nil {
		return nil, err
	}
	return resp.Data, nil
}

// SaveAssignee creates or updates an incident assignee (`PUT /v1/api/incidents/assignee`).
func (c *LegacyIncidentsClient) SaveAssignee(ctx context.Context, body schema.IncidentAssigneeDto) error {
	_, err := internal.DoMgmtRequest[any](ctx, c.cfg, internal.MgmtRequestOptions{
		Method:         http.MethodPut,
		Path:           aisec.DLPLegacyIncidentsV1Path + "/assignee",
		Body:           body,
		ResponsePolicy: internal.AllowEmptyJSON,
	})
	return err
}

// GetAssignee retrieves one incident assignee (`GET /v1/api/incidents/assignee/{assigneeId}`).
func (c *LegacyIncidentsClient) GetAssignee(ctx context.Context, assigneeID string) (*schema.IncidentAssignee, error) {
	if assigneeID == "" {
		return nil, invalid("assignee ID is required")
	}
	resp, err := internal.DoMgmtRequest[schema.IncidentAssignee](ctx, c.cfg, internal.MgmtRequestOptions{
		Method: http.MethodGet,
		Path:   aisec.DLPLegacyIncidentsV1Path + "/assignee/" + internal.PathSeg(assigneeID),
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}
