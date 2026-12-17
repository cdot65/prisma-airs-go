package runtime

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/cdot65/prisma-airs-go/aisec"
	"github.com/cdot65/prisma-airs-go/aisec/dlp"
	"github.com/cdot65/prisma-airs-go/aisec/internal"
)

// Opts are options for creating a ManagementClient.
type Opts struct {
	ClientID          string
	ClientSecret      string
	TsgID             string
	APIEndpoint       string
	TokenEndpoint     string
	DashboardEndpoint string
	DLPEndpoint       string
	// WorkspaceID sets the x-workspace-id header on workspace-scoped Runtime management
	// sub-clients (Profiles, Topics, ApiKeys, CustomerApps, ScanLogs, ExceptionPatterns).
	// When omitted, requests default to aisec.DefaultWorkspaceID ("workspace_default").
	WorkspaceID string
	NumRetries  int
	// HTTPClient overrides the HTTP client used for API and token requests
	// (timeouts, proxies, transports, tracing). Defaults to the SDK client.
	HTTPClient *http.Client
	// DestinationPolicy optionally restricts API, OAuth, DLP, Dashboard, and redirect hosts.
	DestinationPolicy *aisec.DestinationPolicy
	// WithoutResponseDefaults preserves wire field omission for drift-accurate decoding.
	WithoutResponseDefaults bool
}

// String formats Opts with ClientSecret redacted.
func (o Opts) String() string {
	return fmt.Sprintf("runtime.Opts{ClientID:%q, ClientSecret:%q, TsgID:%q, APIEndpoint:%q, TokenEndpoint:%q, DashboardEndpoint:%q, DLPEndpoint:%q, WorkspaceID:%q, NumRetries:%d}",
		o.ClientID, internal.RedactSecret(o.ClientSecret), o.TsgID, o.APIEndpoint, o.TokenEndpoint, o.DashboardEndpoint, o.DLPEndpoint, o.WorkspaceID, o.NumRetries)
}

// GoString implements fmt.GoStringer with ClientSecret redacted.
func (o Opts) GoString() string { return o.String() }

// Client is the Management API client.
type Client struct {
	Profiles           *ProfilesClient
	Topics             *TopicsClient
	ApiKeys            *ApiKeysClient
	CustomerApps       *CustomerAppsClient
	DlpProfiles        *DlpProfilesClient
	DeploymentProfiles *DeploymentProfilesClient
	ScanLogs           *ScanLogsClient
	OAuth              *OAuthManagementClient
	ExceptionPatterns  *ExceptionPatternsClient
	DLP                *DLPClient
	Dashboard          *DashboardClient

	svcCfg      *internal.OAuthServiceConfig
	scopedCfg   *internal.OAuthServiceConfig
	workspaceID string
}

func validateWorkspaceID(workspaceID string) error {
	if len(workspaceID) == 0 || len(workspaceID) > 256 {
		return aisec.NewAISecSDKError("workspace ID must be a non-empty visible ASCII token (1-256 bytes)", aisec.UserRequestPayloadError)
	}
	for i := 0; i < len(workspaceID); i++ {
		if workspaceID[i] < 0x21 || workspaceID[i] > 0x7e {
			return aisec.NewAISecSDKError("workspace ID must be a non-empty visible ASCII token (1-256 bytes)", aisec.UserRequestPayloadError)
		}
	}
	return nil
}

func newScopedConfig(base *internal.OAuthServiceConfig, workspaceID string, preSendErr error) *internal.OAuthServiceConfig {
	cfg := *base
	cfg.Headers = base.Headers.Clone()
	if cfg.Headers == nil {
		cfg.Headers = http.Header{}
	}
	if preSendErr != nil {
		cfg.PreSendErr = preSendErr
		cfg.Headers.Del(aisec.HeaderWorkspaceID)
	} else {
		cfg.PreSendErr = nil
		cfg.Headers.Set(aisec.HeaderWorkspaceID, workspaceID)
	}
	return &cfg
}

// NewClient creates a new Management API client.
func NewClient(opts Opts) (*Client, error) {
	workspaceID := aisec.DefaultWorkspaceID
	if opts.WorkspaceID != "" {
		if err := validateWorkspaceID(opts.WorkspaceID); err != nil {
			return nil, err
		}
		workspaceID = opts.WorkspaceID
	}

	// Base URL: option -> PANW_MGMT_ENDPOINT -> default.
	endpoint := internal.ResolveEndpoint(opts.APIEndpoint, aisec.EnvMgmtEndpoint, aisec.DefaultMgmtEndpoint)

	svcCfg, err := internal.ResolveOAuthConfig(internal.ResolveOAuthConfigOpts{
		ClientID:                opts.ClientID,
		ClientSecret:            opts.ClientSecret,
		TsgID:                   opts.TsgID,
		BaseURL:                 endpoint,
		NumRetries:              opts.NumRetries,
		TokenEndpoint:           opts.TokenEndpoint,
		PrimaryEnvPrefix:        "PANW_MGMT",
		HTTPClient:              opts.HTTPClient,
		DestinationPolicy:       opts.DestinationPolicy,
		WithoutResponseDefaults: opts.WithoutResponseDefaults,
	})
	if err != nil {
		return nil, err
	}

	scopedCfg := newScopedConfig(svcCfg, workspaceID, nil)
	c := &Client{svcCfg: svcCfg, scopedCfg: scopedCfg, workspaceID: workspaceID}
	c.Profiles = &ProfilesClient{svcCfg: scopedCfg, tsgID: svcCfg.TsgID}
	c.Topics = &TopicsClient{svcCfg: scopedCfg, tsgID: svcCfg.TsgID}
	c.ApiKeys = &ApiKeysClient{svcCfg: scopedCfg, tsgID: svcCfg.TsgID}
	c.CustomerApps = &CustomerAppsClient{svcCfg: scopedCfg, tsgID: svcCfg.TsgID}
	c.ScanLogs = &ScanLogsClient{svcCfg: scopedCfg}
	c.ExceptionPatterns = &ExceptionPatternsClient{svcCfg: scopedCfg}
	// Unscoped sub-clients never send x-workspace-id.
	c.DlpProfiles = &DlpProfilesClient{svcCfg: svcCfg}
	c.DeploymentProfiles = &DeploymentProfilesClient{svcCfg: svcCfg}
	c.OAuth = &OAuthManagementClient{svcCfg: svcCfg}
	dlpCfg := *svcCfg
	dlpEndpoint := opts.DLPEndpoint
	if dlpEndpoint == "" {
		dlpEndpoint = internal.ResolveEndpoint("", aisec.EnvDLPAPIEndpoint, "")
	}
	dlpCfg.BaseURL = internal.ResolveEndpoint(dlpEndpoint, aisec.EnvDLPEndpoint, aisec.DefaultDLPEndpoint)
	if err := internal.ValidateEndpointWithPolicy(dlpCfg.BaseURL, opts.DestinationPolicy); err != nil {
		return nil, err
	}
	canonicalDLP := internal.NewDLPClientFromConfig(&dlpCfg).(*dlp.Client)
	c.DLP = &DLPClient{
		DataFilteringProfiles: &DataFilteringProfilesClient{inner: canonicalDLP.DataFilteringProfiles},
		DataPatterns:          &DataPatternsClient{inner: canonicalDLP.DataPatterns},
		DataProfiles:          &DataProfilesClient{inner: canonicalDLP.DataProfiles},
		Dictionaries:          &DictionariesClient{inner: canonicalDLP.Dictionaries},
		canonical:             canonicalDLP,
	}
	dashboard := *svcCfg
	dashboard.BaseURL = internal.ResolveEndpoint(opts.DashboardEndpoint, aisec.EnvDashboardEndpoint, svcCfg.BaseURL)
	if err := internal.ValidateEndpointWithPolicy(dashboard.BaseURL, opts.DestinationPolicy); err != nil {
		return nil, err
	}
	dashboard.Headers = svcCfg.Headers.Clone()
	if dashboard.Headers == nil {
		dashboard.Headers = http.Header{}
	}
	dashboard.Headers.Set(aisec.HeaderTsgID, svcCfg.TsgID)
	c.Dashboard = &DashboardClient{cfg: &dashboard}

	return c, nil
}

// WorkspaceID returns the active workspace identifier sent via x-workspace-id on
// workspace-scoped Runtime management requests.
func (c *Client) WorkspaceID() string {
	return c.workspaceID
}

// WithWorkspace returns an immutable derived Client targeting workspaceID on
// workspace-scoped sub-clients (Profiles, Topics, ApiKeys, CustomerApps, ScanLogs,
// ExceptionPatterns), sharing the parent's OAuth token cache and HTTPClient.
// Invalid workspace IDs fail closed before OAuth or HTTP dispatch with UserRequestPayloadError.
func (c *Client) WithWorkspace(workspaceID string) *Client {
	err := validateWorkspaceID(workspaceID)
	scopedCfg := newScopedConfig(c.svcCfg, workspaceID, err)
	derived := *c
	derived.scopedCfg = scopedCfg
	derived.workspaceID = workspaceID
	derived.Profiles = &ProfilesClient{svcCfg: scopedCfg, tsgID: c.svcCfg.TsgID}
	derived.Topics = &TopicsClient{svcCfg: scopedCfg, tsgID: c.svcCfg.TsgID}
	derived.ApiKeys = &ApiKeysClient{svcCfg: scopedCfg, tsgID: c.svcCfg.TsgID}
	derived.CustomerApps = &CustomerAppsClient{svcCfg: scopedCfg, tsgID: c.svcCfg.TsgID}
	derived.ScanLogs = &ScanLogsClient{svcCfg: scopedCfg}
	derived.ExceptionPatterns = &ExceptionPatternsClient{svcCfg: scopedCfg}
	return &derived
}

// WithDefaultWorkspace returns a derived Client targeting aisec.DefaultWorkspaceID ("workspace_default").
func (c *Client) WithDefaultWorkspace() *Client {
	return c.WithWorkspace(aisec.DefaultWorkspaceID)
}

// ResponseDefaultsDisabled reports whether drift-accurate response decoding (omitted fields
// kept nil/unset without client-side default synthesis) is enabled on this client.
func (c *Client) ResponseDefaultsDisabled() bool {
	return c.svcCfg != nil && c.svcCfg.WithoutResponseDefaults
}

// WithoutResponseDefaults returns an immutable derived Client with WithoutResponseDefaults
// enabled while sharing the parent's OAuth token cache, HTTP client, and workspace scope.
func (c *Client) WithoutResponseDefaults() *Client {
	svcCopy := *c.svcCfg
	svcCopy.WithoutResponseDefaults = true
	scopedCopy := *c.scopedCfg
	scopedCopy.WithoutResponseDefaults = true
	derived := *c
	derived.svcCfg = &svcCopy
	derived.scopedCfg = &scopedCopy
	derived.Profiles = &ProfilesClient{svcCfg: &scopedCopy, tsgID: svcCopy.TsgID}
	derived.Topics = &TopicsClient{svcCfg: &scopedCopy, tsgID: svcCopy.TsgID}
	derived.ApiKeys = &ApiKeysClient{svcCfg: &scopedCopy, tsgID: svcCopy.TsgID}
	derived.CustomerApps = &CustomerAppsClient{svcCfg: &scopedCopy, tsgID: svcCopy.TsgID}
	derived.ScanLogs = &ScanLogsClient{svcCfg: &scopedCopy}
	derived.ExceptionPatterns = &ExceptionPatternsClient{svcCfg: &scopedCopy}
	derived.DlpProfiles = &DlpProfilesClient{svcCfg: &svcCopy}
	derived.DeploymentProfiles = &DeploymentProfilesClient{svcCfg: &svcCopy}
	derived.OAuth = &OAuthManagementClient{svcCfg: &svcCopy}
	if c.DLP != nil && c.DLP.canonical != nil {
		canon := c.DLP.canonical.WithoutResponseDefaults()
		derived.DLP = &DLPClient{
			DataFilteringProfiles: &DataFilteringProfilesClient{inner: canon.DataFilteringProfiles},
			DataPatterns:          &DataPatternsClient{inner: canon.DataPatterns},
			DataProfiles:          &DataProfilesClient{inner: canon.DataProfiles},
			Dictionaries:          &DictionariesClient{inner: canon.Dictionaries},
			canonical:             canon,
		}
	}
	if c.Dashboard != nil && c.Dashboard.cfg != nil {
		dashCopy := *c.Dashboard.cfg
		dashCopy.WithoutResponseDefaults = true
		derived.Dashboard = &DashboardClient{cfg: &dashCopy}
	}
	return &derived
}

func buildListParams(opts ListOpts) map[string]string {
	params := map[string]string{}
	if opts.Limit > 0 {
		params["limit"] = fmt.Sprintf("%d", opts.Limit)
	}
	// Always include offset — the API requires the query parameter even when 0.
	params["offset"] = fmt.Sprintf("%d", opts.Offset)
	return params
}

// ProfilesClient provides CRUD for security profiles.
type ProfilesClient struct {
	svcCfg *internal.OAuthServiceConfig
	tsgID  string
}

func (c *ProfilesClient) Create(ctx context.Context, req CreateProfileRequest) (*SecurityProfile, error) {
	body, err := marshalProfileRequest(req)
	if err != nil {
		return nil, aisec.WrapError("invalid profile payload", aisec.UserRequestPayloadError, err)
	}
	resp, err := internal.DoMgmtRequest[SecurityProfile](ctx, c.svcCfg, internal.MgmtRequestOptions{
		Method: http.MethodPost, Path: aisec.MgmtProfilePath, Body: body,
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

func (c *ProfilesClient) List(ctx context.Context, opts ListOpts) (*SecurityProfileListResponse, error) {
	return c.ListWithOptions(ctx, ProfileListOpts{ListOpts: opts})
}

func (c *ProfilesClient) Update(ctx context.Context, profileID string, req UpdateProfileRequest) (*SecurityProfile, error) {
	body, err := marshalProfileRequest(req)
	if err != nil {
		return nil, aisec.WrapError("invalid profile payload", aisec.UserRequestPayloadError, err)
	}
	resp, err := internal.DoMgmtRequest[SecurityProfile](ctx, c.svcCfg, internal.MgmtRequestOptions{
		Method: http.MethodPut, Path: aisec.MgmtProfilePath + "/uuid/" + seg(profileID), Body: body,
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

func (c *ProfilesClient) Delete(ctx context.Context, profileID string) (*DeleteProfileResponse, error) {
	// Live 2026-10-01: JSON string rather than the documented message object.
	resp, err := internal.DoMgmtRequest[deleteMessageResponse[PolicyPayload]](ctx, c.svcCfg, internal.MgmtRequestOptions{
		Method: http.MethodDelete, Path: aisec.MgmtProfilePath + "/" + seg(profileID),
	})
	if err != nil {
		return nil, err
	}
	return &DeleteProfileResponse{Message: resp.Data.Message, Payload: resp.Data.Payload}, nil
}

// lookupPageSize is the page size used by the client-side lookups below.
const lookupPageSize = 1000

// maxLookupPages bounds client-side lookups so a misbehaving server that never
// ends its pagination cannot loop forever.
const maxLookupPages = 1000

// paginate walks a list endpoint page by page, calling visit for every item
// until visit returns true or the pages run out. fetch returns the page items
// and the server's next offset (0 when it does not provide one).
func paginate[T any](fetch func(opts ListOpts) ([]T, int, error), visit func(T) (stop bool)) error {
	offset := 0
	for page := 0; page < maxLookupPages; page++ {
		items, next, err := fetch(ListOpts{Limit: lookupPageSize, Offset: offset})
		if err != nil {
			return err
		}
		for _, item := range items {
			if visit(item) {
				return nil
			}
		}
		switch {
		case next > offset:
			offset = next
		case len(items) >= lookupPageSize:
			offset += len(items)
		default:
			return nil
		}
	}
	return nil
}

// notFound builds a client-side "not found" error. It carries HTTP 404 so that
// errors.Is(err, aisec.ErrNotFound) behaves the same as for a server 404.
func notFound(what, key string) error {
	return aisec.NewHTTPError(what+" not found: "+key, aisec.ClientSideError, http.StatusNotFound)
}

// GetByID retrieves a single profile by UUID. No dedicated API endpoint exists,
// so this pages through the profile list and filters client-side.
func (c *ProfilesClient) GetByID(ctx context.Context, profileID string) (*SecurityProfile, error) {
	var found *SecurityProfile
	err := paginate(func(o ListOpts) ([]SecurityProfile, int, error) {
		resp, err := c.List(ctx, o)
		if err != nil {
			return nil, 0, err
		}
		return resp.Items, resp.NextOffset, nil
	}, func(p SecurityProfile) bool {
		if p.ProfileID == profileID {
			match := p
			found = &match
			return true
		}
		return false
	})
	if err != nil {
		return nil, err
	}
	if found == nil {
		return nil, notFound("profile", profileID)
	}
	return found, nil
}

// GetByName retrieves a profile by name. When multiple revisions exist for the
// same name, the one with the highest revision is returned. No dedicated API
// endpoint exists, so this pages through the whole profile list and filters
// client-side.
func (c *ProfilesClient) GetByName(ctx context.Context, name string) (*SecurityProfile, error) {
	var best *SecurityProfile
	err := paginate(func(o ListOpts) ([]SecurityProfile, int, error) {
		resp, err := c.List(ctx, o)
		if err != nil {
			return nil, 0, err
		}
		return resp.Items, resp.NextOffset, nil
	}, func(p SecurityProfile) bool {
		if p.ProfileName == name && (best == nil || p.Revision > best.Revision) {
			match := p
			best = &match
		}
		return false
	})
	if err != nil {
		return nil, err
	}
	if best == nil {
		return nil, notFound("profile", name)
	}
	return best, nil
}

// ForceDelete force-deletes a profile: DELETE /v1/mgmt/profile/{profile_id}/force?updated_by=
func (c *ProfilesClient) ForceDelete(ctx context.Context, profileID string, updatedBy string) (*DeleteProfileResponse, error) {
	resp, err := internal.DoMgmtRequest[deleteMessageResponse[PolicyPayload]](ctx, c.svcCfg, internal.MgmtRequestOptions{
		Method: http.MethodDelete,
		Path:   aisec.MgmtProfileForcePath + "/" + seg(profileID) + "/force",
		Params: map[string]string{"updated_by": updatedBy},
		// This endpoint can return plain text on success.
		ResponsePolicy: internal.AllowTextOrEmpty,
	})
	if err != nil {
		return nil, err
	}
	result := DeleteProfileResponse{Message: resp.Data.Message, Payload: resp.Data.Payload}
	return &result, nil
}

// TopicsClient provides CRUD for custom detection topics.
type TopicsClient struct {
	svcCfg *internal.OAuthServiceConfig
	tsgID  string
}

func (c *TopicsClient) Create(ctx context.Context, req CreateTopicRequest) (*CustomTopic, error) {
	resp, err := internal.DoMgmtRequest[CustomTopic](ctx, c.svcCfg, internal.MgmtRequestOptions{
		Method: http.MethodPost, Path: aisec.MgmtTopicPath, Body: req,
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

func (c *TopicsClient) List(ctx context.Context, opts ListOpts) (*CustomTopicListResponse, error) {
	resp, err := internal.DoMgmtRequest[CustomTopicListResponse](ctx, c.svcCfg, internal.MgmtRequestOptions{
		Method: http.MethodGet, Path: aisec.MgmtTopicsTsgPath + "/" + c.tsgID, Params: buildListParams(opts),
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

func (c *TopicsClient) Update(ctx context.Context, topicID string, req UpdateTopicRequest) (*CustomTopic, error) {
	resp, err := internal.DoMgmtRequest[CustomTopic](ctx, c.svcCfg, internal.MgmtRequestOptions{
		Method: http.MethodPut, Path: aisec.MgmtTopicPath + "/uuid/" + seg(topicID), Body: req,
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// deleteMessageResponse adapts a JSON string or message object for runtime
// deletions without changing their public response types.
type deleteMessageResponse[T any] struct {
	Message string `json:"message,omitempty"`
	Payload []T    `json:"payload,omitempty"`
}

func (r *deleteMessageResponse[T]) UnmarshalJSON(data []byte) error {
	if len(data) > 0 && data[0] == '"' {
		return json.Unmarshal(data, &r.Message)
	}
	// The local type has no UnmarshalJSON method, avoiding recursive decoding.
	type messageObject deleteMessageResponse[T]
	return json.Unmarshal(data, (*messageObject)(r))
}

func (c *TopicsClient) Delete(ctx context.Context, topicID string) (*DeleteTopicResponse, error) {
	resp, err := internal.DoMgmtRequest[deleteMessageResponse[ProfilePayload]](ctx, c.svcCfg, internal.MgmtRequestOptions{
		Method: http.MethodDelete, Path: aisec.MgmtTopicPath + "/" + seg(topicID),
		// Preserve the legacy non-JSON success exception; API_ISSUES.md records
		// a parse failure but does not establish the original body's format.
		ResponsePolicy: internal.AllowTextOrEmpty,
	})
	if err != nil {
		return nil, err
	}
	result := DeleteTopicResponse{Message: resp.Data.Message, Payload: resp.Data.Payload}
	return &result, nil
}

// ForceDelete force-deletes a topic: DELETE /v1/mgmt/topic/{topic_id}/force?updated_by=
func (c *TopicsClient) ForceDelete(ctx context.Context, topicID string, updatedBy string) (*DeleteTopicResponse, error) {
	resp, err := internal.DoMgmtRequest[deleteMessageResponse[ProfilePayload]](ctx, c.svcCfg, internal.MgmtRequestOptions{
		Method:         http.MethodDelete,
		Path:           aisec.MgmtTopicForcePath + "/" + seg(topicID) + "/force",
		Params:         map[string]string{"updated_by": updatedBy},
		ResponsePolicy: internal.AllowTextOrEmpty,
	})
	if err != nil {
		return nil, err
	}
	result := DeleteTopicResponse{Message: resp.Data.Message, Payload: resp.Data.Payload}
	return &result, nil
}

// ApiKeysClient provides API key lifecycle operations.
type ApiKeysClient struct {
	svcCfg *internal.OAuthServiceConfig
	tsgID  string
}

func (c *ApiKeysClient) Create(ctx context.Context, req CreateApiKeyRequest) (*ApiKey, error) {
	resp, err := internal.DoMgmtRequest[ApiKey](ctx, c.svcCfg, internal.MgmtRequestOptions{
		Method: http.MethodPost, Path: aisec.MgmtAPIKeyPath, Body: req,
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

func (c *ApiKeysClient) List(ctx context.Context, opts ListOpts) (*ApiKeyListResponse, error) {
	resp, err := internal.DoMgmtRequest[ApiKeyListResponse](ctx, c.svcCfg, internal.MgmtRequestOptions{
		Method: http.MethodGet, Path: aisec.MgmtAPIKeysTsgPath + "/" + c.tsgID, Params: buildListParams(opts),
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

func (c *ApiKeysClient) Delete(ctx context.Context, keyName, updatedBy string) (*ApiKeyDeleteResponse, error) {
	// Live 2026-10-01: JSON string, despite the spec's message object.
	resp, err := internal.DoMgmtRequest[deleteMessageResponse[json.RawMessage]](ctx, c.svcCfg, internal.MgmtRequestOptions{
		Method: http.MethodDelete, Path: aisec.MgmtAPIKeyPath + "/delete/" + seg(keyName),
		Params: map[string]string{"updated_by": updatedBy},
	})
	if err != nil {
		return nil, err
	}
	return &ApiKeyDeleteResponse{Message: resp.Data.Message}, nil
}

func (c *ApiKeysClient) Regenerate(ctx context.Context, keyID string, req RegenerateKeyRequest) (*ApiKey, error) {
	resp, err := internal.DoMgmtRequest[ApiKey](ctx, c.svcCfg, internal.MgmtRequestOptions{
		Method: http.MethodPost, Path: aisec.MgmtAPIKeyPath + "/regenerate/" + seg(keyID), Body: req,
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// CustomerAppsClient provides customer app management.
type CustomerAppsClient struct {
	svcCfg *internal.OAuthServiceConfig
	tsgID  string
}

func (c *CustomerAppsClient) List(ctx context.Context, opts ListOpts) (*CustomerAppListResponse, error) {
	resp, err := internal.DoMgmtRequest[CustomerAppListResponse](ctx, c.svcCfg, internal.MgmtRequestOptions{
		Method: http.MethodGet, Path: aisec.MgmtCustomerAppsPath, Params: buildListParams(opts),
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// Get retrieves a customer app by name: GET /v1/mgmt/customerapp?app_name=
// The live service may reject this legacy route with 403; use List for inventory.
func (c *CustomerAppsClient) Get(ctx context.Context, appName string) (*CustomerApp, error) {
	resp, err := internal.DoMgmtRequest[CustomerApp](ctx, c.svcCfg, internal.MgmtRequestOptions{
		Method: http.MethodGet, Path: aisec.MgmtCustomerAppPath,
		Params: map[string]string{"app_name": appName},
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// Update updates a customer app: PUT /v1/mgmt/customerapp?customer_app_id=
func (c *CustomerAppsClient) Update(ctx context.Context, customerAppID string, req UpdateAppRequest) (*CustomerApp, error) {
	if req.AuthCode == "" {
		code, err := c.existingAppAuthCode(ctx, customerAppID)
		if err != nil {
			return nil, err
		}
		req.AuthCode = code
	}
	resp, err := internal.DoMgmtRequest[CustomerApp](ctx, c.svcCfg, internal.MgmtRequestOptions{
		Method: http.MethodPut, Path: aisec.MgmtCustomerAppPath,
		Params: map[string]string{"customer_app_id": customerAppID},
		Body:   req,
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// Delete deletes a customer app: DELETE /v1/mgmt/customerapp?app_name=&updated_by=
func (c *CustomerAppsClient) Delete(ctx context.Context, appName string, updatedBy string) (*DeleteAppResponse, error) {
	resp, err := internal.DoMgmtRequest[DeleteAppResponse](ctx, c.svcCfg, internal.MgmtRequestOptions{
		Method: http.MethodDelete, Path: aisec.MgmtCustomerAppPath,
		Params: map[string]string{"app_name": appName, "updated_by": updatedBy},
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// DlpProfilesClient provides read-only access to DLP profiles.
type DlpProfilesClient struct {
	svcCfg *internal.OAuthServiceConfig
}

func (c *DlpProfilesClient) List(ctx context.Context, opts ListOpts) (*DlpProfileListResponse, error) {
	resp, err := internal.DoMgmtRequest[DlpProfileListResponse](ctx, c.svcCfg, internal.MgmtRequestOptions{
		Method: http.MethodGet, Path: aisec.MgmtDLPProfilesPath, Params: buildListParams(opts),
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

func (c *DlpProfilesClient) Get(ctx context.Context, profileID string) (*DlpProfile, error) {
	// No dedicated get-by-ID endpoint in the API spec.
	// The list endpoint takes no pagination parameters in the spec (it returns
	// every profile), so one call is enough; filter client-side.
	resp, err := c.List(ctx, ListOpts{})
	if err != nil {
		return nil, err
	}
	for _, p := range resp.Items {
		if p.ID == profileID {
			return &p, nil
		}
	}
	return nil, notFound("DLP profile", profileID)
}

// DeploymentProfilesClient provides read-only access to deployment profiles.
type DeploymentProfilesClient struct {
	svcCfg *internal.OAuthServiceConfig
}

func (c *DeploymentProfilesClient) List(ctx context.Context, opts ListOpts) (*DeploymentProfileListResponse, error) {
	resp, err := internal.DoMgmtRequest[DeploymentProfileListResponse](ctx, c.svcCfg, internal.MgmtRequestOptions{
		Method: http.MethodGet, Path: aisec.MgmtDeploymentProfilesPath, Params: buildListParams(opts),
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

func (c *DeploymentProfilesClient) Get(ctx context.Context, profileID string) (*DeploymentProfile, error) {
	resp, err := internal.DoMgmtRequest[DeploymentProfile](ctx, c.svcCfg, internal.MgmtRequestOptions{
		Method: http.MethodGet, Path: aisec.MgmtDeploymentProfilesPath + "/" + seg(profileID),
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// ScanLogsClient provides access to scan logs.
type ScanLogsClient struct {
	svcCfg *internal.OAuthServiceConfig
}

// List retrieves scan logs: POST /v1/mgmt/scanlogs with required query params and optional body.
func (c *ScanLogsClient) List(ctx context.Context, opts ScanLogListOpts) (*ScanLogListResponse, error) {
	params := map[string]string{
		"time_interval": fmt.Sprintf("%d", opts.TimeInterval),
		"time_unit":     opts.TimeUnit,
		"pageNumber":    fmt.Sprintf("%d", opts.PageNumber),
		"pageSize":      fmt.Sprintf("%d", opts.PageSize),
		"filter":        opts.Filter,
	}

	var body any
	if opts.PageToken != "" {
		body = PageTokenRequest{PageToken: opts.PageToken}
	}

	resp, err := internal.DoMgmtRequest[ScanLogListResponse](ctx, c.svcCfg, internal.MgmtRequestOptions{
		Method: http.MethodPost, Path: aisec.MgmtScanLogsPath, Params: params, Body: body,
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// OAuthManagementClient provides OAuth token management operations.
type OAuthManagementClient struct {
	svcCfg *internal.OAuthServiceConfig
}

func (c *OAuthManagementClient) GetToken(ctx context.Context, req OAuthTokenRequest) (*OAuthToken, error) {
	return c.GetTokenWithTTL(ctx, req, TokenTTLOpts{})
}

func (c *OAuthManagementClient) InvalidateToken(ctx context.Context) (*InvalidateTokenResponse, error) {
	resp, err := internal.DoMgmtRequest[InvalidateTokenResponse](ctx, c.svcCfg, internal.MgmtRequestOptions{
		Method: http.MethodPost, Path: aisec.MgmtOAuthInvalidatePath,
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// seg escapes a caller-supplied identifier for use as a single URL path segment.
func seg(s string) string { return internal.PathSeg(s) }

// existingAppAuthCode uses the supported list route, since the legacy single-app
// GET is rejected by the live service. Never choose silently between deployments.
func (c *CustomerAppsClient) existingAppAuthCode(ctx context.Context, id string) (string, error) {
	var found *CustomerApp
	err := paginate(func(opts ListOpts) ([]CustomerApp, int, error) {
		page, err := c.List(ctx, opts)
		if err != nil {
			return nil, 0, err
		}
		return page.Items, page.NextOffset, nil
	}, func(app CustomerApp) bool {
		if app.CustomerAppID == id {
			found = &app
			return true
		}
		return false
	})
	if err != nil {
		return "", err
	}
	if found == nil {
		return "", notFound("customer app", id)
	}
	code := ""
	for _, info := range found.ApiKeysDPInfo {
		if info.AuthCode == "" {
			continue
		}
		if code != "" && code != info.AuthCode {
			return "", aisec.NewAISecSDKError("customer app has multiple deployment auth codes; supply UpdateAppRequest.AuthCode explicitly", aisec.UserRequestPayloadError)
		}
		code = info.AuthCode
	}
	if code == "" {
		return "", aisec.NewAISecSDKError("customer app deployment auth code unavailable; supply UpdateAppRequest.AuthCode explicitly", aisec.MissingVariableError)
	}
	return code, nil
}
