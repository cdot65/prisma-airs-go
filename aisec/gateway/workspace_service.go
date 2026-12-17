package gateway

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/cdot65/prisma-airs-go/aisec"
	"github.com/cdot65/prisma-airs-go/aisec/iam"
	"github.com/cdot65/prisma-airs-go/aisec/internal"
)

// WorkspaceServiceWorkspace represents a workspace returned by the AIRS Workspace Service
// (/airs/workspace/v1/workspaces). Workspace IDs returned here are the workspace_id UUIDs
// expected by the AI Gateway control plane, Runtime Security, and Red Team.
type WorkspaceServiceWorkspace struct {
	ID               string                     `json:"id"`
	Name             string                     `json:"name"`
	Description      *string                    `json:"description"`
	ScopeName        string                     `json:"scope_name"`
	IsDefault        bool                       `json:"is_default"`
	Status           string                     `json:"status"`
	TSGID            string                     `json:"tsg_id"`
	CreatedAt        string                     `json:"created_at"`
	UpdatedAt        *string                    `json:"updated_at"`
	CreatedBy        string                     `json:"created_by"`
	AdditionalFields map[string]json.RawMessage `json:"-"`
}

// WorkspaceServiceListOptions configures optional pagination and name filters for
// GET /airs/workspace/v1/workspaces. Zero values are omitted.
type WorkspaceServiceListOptions struct {
	// Limit must be between 1 and 100 when supplied; zero uses the service default (20).
	Limit     int
	Offset    int
	Name      string
	ExactName string
}

// WorkspaceServiceListResponse preserves the paginated workspace list returned by
// GET /airs/workspace/v1/workspaces.
type WorkspaceServiceListResponse struct {
	Workspaces       []WorkspaceServiceWorkspace `json:"workspaces"`
	TotalCount       int                         `json:"total_count"`
	Limit            int                         `json:"limit"`
	Offset           int                         `json:"offset"`
	AdditionalFields map[string]json.RawMessage  `json:"-"`
}

// WorkspaceServiceCreateRequest creates a workspace via POST /airs/workspace/v1/workspaces.
// ScopeName must already exist in SCM IAM before calling Create directly; use Provision
// for orchestrated 4-step creation.
type WorkspaceServiceCreateRequest struct {
	Name             string                     `json:"name"`
	Description      aisec.Optional[string]     `json:"description,omitempty"`
	ScopeName        string                     `json:"scope_name"`
	AdditionalFields map[string]json.RawMessage `json:"-"`
}

// WorkspaceServiceUpdateRequest replaces a workspace's name and nullable description
// via PUT /airs/workspace/v1/workspaces/{id}. Pass `aisec.Null[string]()` (or leave
// Description unset) to clear the description.
type WorkspaceServiceUpdateRequest struct {
	Name             string                     `json:"name"`
	Description      aisec.Optional[string]     `json:"description"`
	AdditionalFields map[string]json.RawMessage `json:"-"`
}

// WorkspaceServiceClient manages AIRS workspaces through the dedicated AIRS Workspace
// Service (https://api.sase.paloaltonetworks.com/airs/workspace/v1).
//
// Requests authenticate with SCM OAuth2 bearer tokens and intentionally omit the
// x-tsg-id header. The AIRS Workspace Service does not support hard-delete (DELETE
// returns HTTP 405 Method Not Allowed); workspaces are non-deletable once created.
type WorkspaceServiceClient struct {
	cfg            *internal.OAuthServiceConfig
	scopes         *iam.ScopesClient
	accessPolicies *iam.AccessPoliciesClient
	tsgID          string
}

var (
	wsWorkspaceKnownKeys     = []string{"id", "name", "description", "scope_name", "is_default", "status", "tsg_id", "created_at", "updated_at", "created_by"}
	wsListResponseKnownKeys  = []string{"workspaces", "total_count", "limit", "offset"}
	wsCreateRequestKnownKeys = []string{"name", "description", "scope_name"}
	wsUpdateRequestKnownKeys = []string{"name", "description"}
)

// List reads workspaces from GET /workspaces.
func (c *WorkspaceServiceClient) List(ctx context.Context, opts WorkspaceServiceListOptions) (*WorkspaceServiceListResponse, error) {
	if opts.Limit < 0 || opts.Limit > 100 {
		return nil, invalidInput("workspace list limit must be between 1 and 100")
	}
	if opts.Offset < 0 {
		return nil, invalidInput("workspace list offset must be non-negative")
	}
	params := map[string]string{}
	if opts.Limit > 0 {
		params["limit"] = strconv.Itoa(opts.Limit)
	}
	if opts.Offset > 0 {
		params["offset"] = strconv.Itoa(opts.Offset)
	}
	if opts.Name != "" {
		params["name"] = opts.Name
	}
	if opts.ExactName != "" {
		params["exact_name"] = opts.ExactName
	}
	resp, err := internal.DoMgmtRequest[WorkspaceServiceListResponse](ctx, c.cfg, internal.MgmtRequestOptions{
		Method: http.MethodGet,
		Path:   aisec.WorkspaceServiceWorkspacesPath,
		Params: params,
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// Create creates a workspace (POST /workspaces) without automatic retries and verifies
// that the returned workspace contains a valid UUID ID.
// Note: Workspace Service workspaces cannot be hard-deleted (DELETE returns HTTP 405).
func (c *WorkspaceServiceClient) Create(ctx context.Context, req WorkspaceServiceCreateRequest) (*WorkspaceServiceWorkspace, error) {
	if strings.TrimSpace(req.Name) == "" {
		return nil, invalidInput("workspace name is required")
	}
	if err := validateScopeName(req.ScopeName); err != nil {
		return nil, err
	}
	if err := checkNoCollision(req.AdditionalFields, wsCreateRequestKnownKeys); err != nil {
		return nil, err
	}
	cfg := *c.cfg
	cfg.NumRetries = 0
	resp, err := internal.DoMgmtRequest[WorkspaceServiceWorkspace](ctx, &cfg, internal.MgmtRequestOptions{
		Method: http.MethodPost,
		Path:   aisec.WorkspaceServiceWorkspacesPath,
		Body:   req,
	})
	if err != nil {
		return nil, err
	}
	if !aisec.IsValidUUID(resp.Data.ID) {
		return nil, aisec.NewAISecSDKError("workspace creation response lacks a valid UUID; creation outcome is uncertain", aisec.AISecSDKInternalError)
	}
	return &resp.Data, nil
}

// Get fetches a single workspace by UUID (GET /workspaces/{id}).
func (c *WorkspaceServiceClient) Get(ctx context.Context, workspaceID string) (*WorkspaceServiceWorkspace, error) {
	if !aisec.IsValidUUID(workspaceID) {
		return nil, invalidInput("workspace ID must be a valid UUID")
	}
	resp, err := internal.DoMgmtRequest[WorkspaceServiceWorkspace](ctx, c.cfg, internal.MgmtRequestOptions{
		Method: http.MethodGet,
		Path:   aisec.WorkspaceServiceWorkspacesPath + "/" + seg(workspaceID),
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// Update replaces a workspace's name and description (PUT /workspaces/{id}) without
// automatic retries.
func (c *WorkspaceServiceClient) Update(ctx context.Context, workspaceID string, req WorkspaceServiceUpdateRequest) (*WorkspaceServiceWorkspace, error) {
	if !aisec.IsValidUUID(workspaceID) {
		return nil, invalidInput("workspace ID must be a valid UUID")
	}
	if strings.TrimSpace(req.Name) == "" {
		return nil, invalidInput("workspace name is required")
	}
	if err := checkNoCollision(req.AdditionalFields, wsUpdateRequestKnownKeys); err != nil {
		return nil, err
	}
	cfg := *c.cfg
	cfg.NumRetries = 0
	resp, err := internal.DoMgmtRequest[WorkspaceServiceWorkspace](ctx, &cfg, internal.MgmtRequestOptions{
		Method: http.MethodPut,
		Path:   aisec.WorkspaceServiceWorkspacesPath + "/" + seg(workspaceID),
		Body:   req,
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// MarshalJSON encodes WorkspaceServiceWorkspace alongside unknown AdditionalFields.
func (x WorkspaceServiceWorkspace) MarshalJSON() ([]byte, error) {
	type plain WorkspaceServiceWorkspace
	return marshalExtraFields(plain(x), x.AdditionalFields, wsWorkspaceKnownKeys)
}

// UnmarshalJSON decodes WorkspaceServiceWorkspace while retaining unknown keys in AdditionalFields.
func (x *WorkspaceServiceWorkspace) UnmarshalJSON(data []byte) error {
	type plain WorkspaceServiceWorkspace
	var value plain
	extra, err := unmarshalExtraFields(data, &value, wsWorkspaceKnownKeys)
	if err != nil {
		return err
	}
	value.AdditionalFields = extra
	*x = WorkspaceServiceWorkspace(value)
	return nil
}

// MarshalJSON encodes WorkspaceServiceListResponse alongside unknown AdditionalFields.
func (x WorkspaceServiceListResponse) MarshalJSON() ([]byte, error) {
	type plain WorkspaceServiceListResponse
	return marshalExtraFields(plain(x), x.AdditionalFields, wsListResponseKnownKeys)
}

// UnmarshalJSON decodes WorkspaceServiceListResponse while retaining unknown keys in AdditionalFields.
func (x *WorkspaceServiceListResponse) UnmarshalJSON(data []byte) error {
	type plain WorkspaceServiceListResponse
	var value plain
	extra, err := unmarshalExtraFields(data, &value, wsListResponseKnownKeys)
	if err != nil {
		return err
	}
	value.AdditionalFields = extra
	*x = WorkspaceServiceListResponse(value)
	return nil
}

// MarshalJSON encodes WorkspaceServiceCreateRequest, omitting unset Description while
// preserving explicit null or string values and AdditionalFields.
func (x WorkspaceServiceCreateRequest) MarshalJSON() ([]byte, error) {
	type plain WorkspaceServiceCreateRequest
	base, err := internal.MarshalOptionalFields(plain(x))
	if err != nil {
		return nil, err
	}
	return mergeExtraRaw(base, x.AdditionalFields, wsCreateRequestKnownKeys)
}

// UnmarshalJSON decodes WorkspaceServiceCreateRequest while retaining unknown keys.
func (x *WorkspaceServiceCreateRequest) UnmarshalJSON(data []byte) error {
	type plain WorkspaceServiceCreateRequest
	var value plain
	extra, err := unmarshalExtraFields(data, &value, wsCreateRequestKnownKeys)
	if err != nil {
		return err
	}
	value.AdditionalFields = extra
	*x = WorkspaceServiceCreateRequest(value)
	return nil
}

// MarshalJSON encodes WorkspaceServiceUpdateRequest, always including nullable Description
// (string or null) alongside AdditionalFields.
func (x WorkspaceServiceUpdateRequest) MarshalJSON() ([]byte, error) {
	type plain WorkspaceServiceUpdateRequest
	return marshalExtraFields(plain(x), x.AdditionalFields, wsUpdateRequestKnownKeys)
}

// UnmarshalJSON decodes WorkspaceServiceUpdateRequest while retaining unknown keys.
func (x *WorkspaceServiceUpdateRequest) UnmarshalJSON(data []byte) error {
	type plain WorkspaceServiceUpdateRequest
	var value plain
	extra, err := unmarshalExtraFields(data, &value, wsUpdateRequestKnownKeys)
	if err != nil {
		return err
	}
	value.AdditionalFields = extra
	*x = WorkspaceServiceUpdateRequest(value)
	return nil
}

func checkNoCollision(extra map[string]json.RawMessage, known []string) error {
	for k := range extra {
		for _, name := range known {
			if k == name {
				return invalidInput("additional field collides with a known workspace field")
			}
		}
	}
	return nil
}

func marshalExtraFields(value any, extra map[string]json.RawMessage, keys []string) ([]byte, error) {
	base, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	return mergeExtraRaw(base, extra, keys)
}

func mergeExtraRaw(base []byte, extra map[string]json.RawMessage, keys []string) ([]byte, error) {
	if len(extra) == 0 {
		return base, nil
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(base, &fields); err != nil {
		return nil, err
	}
	for k, v := range extra {
		known := false
		for _, key := range keys {
			if k == key {
				known = true
				break
			}
		}
		if !known {
			fields[k] = v
		}
	}
	return json.Marshal(fields)
}

func unmarshalExtraFields(data []byte, value any, keys []string) (map[string]json.RawMessage, error) {
	if err := json.Unmarshal(data, value); err != nil {
		return nil, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return nil, err
	}
	for _, k := range keys {
		delete(fields, k)
	}
	return fields, nil
}
