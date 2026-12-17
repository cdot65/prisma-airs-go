package modelsecurity

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/cdot65/prisma-airs-go/aisec"
	"github.com/cdot65/prisma-airs-go/aisec/internal"
	"github.com/cdot65/prisma-airs-go/aisec/modelsecurity/schema"
)

// --- Supply Chain List Options ---

// ArtifactScanListOpts filters supply chain artifact scans (`GET /v1/artifact-scans`).
type ArtifactScanListOpts struct {
	Skip          int
	Limit         int
	SortField     string
	SortOrder     string
	ParentUUID    string
	Statuses      []string
	ArtifactTypes []string
	Fingerprint   string
	SearchQuery   string
	StartTime     string
	EndTime       string
}

// ArtifactScanEvaluationListOpts filters evaluations of one artifact scan.
type ArtifactScanEvaluationListOpts struct {
	Skip             int
	Limit            int
	SortField        string
	SortOrder        string
	Result           string
	RuleInstanceUUID string
}

// ArtifactScanViolationListOpts controls offset pagination for artifact scan violations.
type ArtifactScanViolationListOpts struct {
	Skip  int
	Limit int
}

// ArtifactListOpts filters scanned supply chain artifacts (`GET /v1/artifacts`).
// ArtifactType is required by the service (for example `"SKILL"`).
type ArtifactListOpts struct {
	ArtifactType             string
	Skip                     int
	Limit                    int
	SearchQuery              string
	Fingerprint              string
	LatestVersionOutcomes    []string
	LatestVersionSourceTypes []string
	LatestVersionChannels    []string
	SortField                string
	SortOrder                string
	StartTime                string
	EndTime                  string
}

// SupplyChainGroupListOpts filters supply chain security groups (`GET /v1/supply-chain-security-groups`).
type SupplyChainGroupListOpts struct {
	Skip        int
	Limit       int
	SortField   string
	SortDir     string
	SearchQuery string
	SourceTypes []string
}

// SupplyChainRuleInstanceListOpts filters rule instances of a supply chain security group.
// Use a non-nil IsCustom pointer to send an explicit false filter.
type SupplyChainRuleInstanceListOpts struct {
	Skip             int
	Limit            int
	ArtifactType     string
	SecurityRuleUUID string
	State            string
	IsCustom         *bool
}

// ArtifactOverrideListOpts filters artifact trust overrides (`GET /v1/artifact-overrides`).
type ArtifactOverrideListOpts struct {
	Skip         int
	Limit        int
	SortField    string
	SortDir      string
	ArtifactType string
	ArtifactName string
	Fingerprint  string
	TrustedBy    string
	Q            string
}

// --- ArtifactScansClient (data plane) ---

// ArtifactScansClient manages supply chain artifact scans on the Model Security data plane.
type ArtifactScansClient struct {
	dataCfg *internal.OAuthServiceConfig
}

// List lists artifact scans (`GET /v1/artifact-scans`).
func (c *ArtifactScansClient) List(ctx context.Context, opts ArtifactScanListOpts) (*schema.ArtifactScanList, error) {
	q, err := artifactScanListQuery(opts)
	if err != nil {
		return nil, err
	}
	resp, err := internal.DoMgmtRequest[schema.ArtifactScanList](ctx, c.dataCfg, internal.MgmtRequestOptions{
		Method: http.MethodGet,
		Path:   aisec.ModelSecArtifactScansPath,
		Query:  q,
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// Create starts a supply chain artifact scan (`POST /v1/artifact-scans`).
func (c *ArtifactScansClient) Create(ctx context.Context, req schema.ArtifactScanCreateRequest) (*schema.ArtifactScanDetailResponse, error) {
	resp, err := internal.DoMgmtRequest[schema.ArtifactScanDetailResponse](ctx, c.dataCfg, internal.MgmtRequestOptions{
		Method: http.MethodPost,
		Path:   aisec.ModelSecArtifactScansPath,
		Body:   req,
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// Lookup looks up or registers an artifact scan by content fingerprint (`POST /v1/artifact-scans/lookup`).
func (c *ArtifactScansClient) Lookup(ctx context.Context, req schema.ArtifactScanLookupRequest) (*schema.ArtifactScanDetailResponse, error) {
	resp, err := internal.DoMgmtRequest[schema.ArtifactScanDetailResponse](ctx, c.dataCfg, internal.MgmtRequestOptions{
		Method: http.MethodPost,
		Path:   aisec.ModelSecArtifactScansPath + "/lookup",
		Body:   req,
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// CreateUploadURL requests a signed upload location (`POST /v1/artifact-scans/upload-url`).
// The returned URL is data; the SDK never uploads to it or follows it.
func (c *ArtifactScansClient) CreateUploadURL(ctx context.Context) (*schema.ArtifactScanUploadURLResponse, error) {
	resp, err := internal.DoMgmtRequest[schema.ArtifactScanUploadURLResponse](ctx, c.dataCfg, internal.MgmtRequestOptions{
		Method: http.MethodPost,
		Path:   aisec.ModelSecArtifactScansPath + "/upload-url",
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// Get retrieves a single artifact scan (`GET /v1/artifact-scans/{scan_uuid}`).
func (c *ArtifactScansClient) Get(ctx context.Context, scanUUID string) (*schema.ArtifactScanDetailResponse, error) {
	if !aisec.IsValidUUID(scanUUID) {
		return nil, aisec.NewAISecSDKError(fmt.Sprintf("invalid artifact scan uuid: %s", scanUUID), aisec.UserRequestPayloadError)
	}
	resp, err := internal.DoMgmtRequest[schema.ArtifactScanDetailResponse](ctx, c.dataCfg, internal.MgmtRequestOptions{
		Method: http.MethodGet,
		Path:   aisec.ModelSecArtifactScansPath + "/" + internal.PathSeg(scanUUID),
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// ListEvaluations lists rule evaluations for an artifact scan (`GET /v1/artifact-scans/{scan_uuid}/evaluations`).
func (c *ArtifactScansClient) ListEvaluations(ctx context.Context, scanUUID string, opts ArtifactScanEvaluationListOpts) (*schema.RuleEvaluationList, error) {
	if !aisec.IsValidUUID(scanUUID) {
		return nil, aisec.NewAISecSDKError(fmt.Sprintf("invalid artifact scan uuid: %s", scanUUID), aisec.UserRequestPayloadError)
	}
	q, err := artifactScanEvalListQuery(opts)
	if err != nil {
		return nil, err
	}
	resp, err := internal.DoMgmtRequest[schema.RuleEvaluationList](ctx, c.dataCfg, internal.MgmtRequestOptions{
		Method: http.MethodGet,
		Path:   aisec.ModelSecArtifactScansPath + "/" + internal.PathSeg(scanUUID) + "/evaluations",
		Query:  q,
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// ListViolations lists rule violations for an artifact scan (`GET /v1/artifact-scans/{scan_uuid}/rule-violations`).
func (c *ArtifactScansClient) ListViolations(ctx context.Context, scanUUID string, opts ArtifactScanViolationListOpts) (*schema.ViolationList, error) {
	if !aisec.IsValidUUID(scanUUID) {
		return nil, aisec.NewAISecSDKError(fmt.Sprintf("invalid artifact scan uuid: %s", scanUUID), aisec.UserRequestPayloadError)
	}
	if opts.Limit < 0 || opts.Skip < 0 {
		return nil, aisec.NewAISecSDKError("invalid pagination bounds", aisec.UserRequestPayloadError)
	}
	resp, err := internal.DoMgmtRequest[schema.ViolationList](ctx, c.dataCfg, internal.MgmtRequestOptions{
		Method: http.MethodGet,
		Path:   aisec.ModelSecArtifactScansPath + "/" + internal.PathSeg(scanUUID) + "/rule-violations",
		Query:  pageQuery(opts.Limit, opts.Skip),
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// --- ArtifactsClient (data plane) ---

// ArtifactsClient provides read-only access to scanned supply chain artifacts on the data plane.
type ArtifactsClient struct {
	dataCfg *internal.OAuthServiceConfig
}

// List lists scanned artifacts of one type (`GET /v1/artifacts`).
func (c *ArtifactsClient) List(ctx context.Context, opts ArtifactListOpts) (*schema.ArtifactList, error) {
	q, err := artifactListQuery(opts)
	if err != nil {
		return nil, err
	}
	resp, err := internal.DoMgmtRequest[schema.ArtifactList](ctx, c.dataCfg, internal.MgmtRequestOptions{
		Method: http.MethodGet,
		Path:   aisec.ModelSecArtifactsPath,
		Query:  q,
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// Get retrieves a single supply chain artifact (`GET /v1/artifacts/{uuid}`).
func (c *ArtifactsClient) Get(ctx context.Context, artifactUUID string) (*schema.ArtifactResponse, error) {
	if !aisec.IsValidUUID(artifactUUID) {
		return nil, aisec.NewAISecSDKError(fmt.Sprintf("invalid artifact uuid: %s", artifactUUID), aisec.UserRequestPayloadError)
	}
	resp, err := internal.DoMgmtRequest[schema.ArtifactResponse](ctx, c.dataCfg, internal.MgmtRequestOptions{
		Method: http.MethodGet,
		Path:   aisec.ModelSecArtifactsPath + "/" + internal.PathSeg(artifactUUID),
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// --- SupplyChainGroupsClient (management plane) ---

// SupplyChainGroupsClient manages supply chain security groups and their rule instances
// on the Model Security management plane.
type SupplyChainGroupsClient struct {
	mgmtCfg *internal.OAuthServiceConfig
}

// List lists supply chain security groups (`GET /v1/supply-chain-security-groups`).
func (c *SupplyChainGroupsClient) List(ctx context.Context, opts SupplyChainGroupListOpts) (*schema.ListSupplyChainSecurityGroupsResponse, error) {
	q, err := supplyChainGroupListQuery(opts)
	if err != nil {
		return nil, err
	}
	resp, err := internal.DoMgmtRequest[schema.ListSupplyChainSecurityGroupsResponse](ctx, c.mgmtCfg, internal.MgmtRequestOptions{
		Method: http.MethodGet,
		Path:   aisec.ModelSecSupplyChainSecurityGroupsPath,
		Query:  q,
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// Create creates a supply chain security group (`POST /v1/supply-chain-security-groups`).
func (c *SupplyChainGroupsClient) Create(ctx context.Context, req schema.SupplyChainSecurityGroupCreateRequest) (*schema.SupplyChainSecurityGroupResponse, error) {
	resp, err := internal.DoMgmtRequest[schema.SupplyChainSecurityGroupResponse](ctx, c.mgmtCfg, internal.MgmtRequestOptions{
		Method: http.MethodPost,
		Path:   aisec.ModelSecSupplyChainSecurityGroupsPath,
		Body:   req,
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// Get retrieves a supply chain security group (`GET /v1/supply-chain-security-groups/{scsg_uuid}`).
func (c *SupplyChainGroupsClient) Get(ctx context.Context, scsgUUID string) (*schema.SupplyChainSecurityGroupResponse, error) {
	if !aisec.IsValidUUID(scsgUUID) {
		return nil, aisec.NewAISecSDKError(fmt.Sprintf("invalid supply chain security group uuid: %s", scsgUUID), aisec.UserRequestPayloadError)
	}
	resp, err := internal.DoMgmtRequest[schema.SupplyChainSecurityGroupResponse](ctx, c.mgmtCfg, internal.MgmtRequestOptions{
		Method: http.MethodGet,
		Path:   aisec.ModelSecSupplyChainSecurityGroupsPath + "/" + internal.PathSeg(scsgUUID),
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// Update updates selected fields or child artifact security groups of a supply chain security group
// (`PATCH /v1/supply-chain-security-groups/{scsg_uuid}`).
func (c *SupplyChainGroupsClient) Update(ctx context.Context, scsgUUID string, req schema.SupplyChainSecurityGroupPatchRequest) (*schema.SupplyChainSecurityGroupResponse, error) {
	if !aisec.IsValidUUID(scsgUUID) {
		return nil, aisec.NewAISecSDKError(fmt.Sprintf("invalid supply chain security group uuid: %s", scsgUUID), aisec.UserRequestPayloadError)
	}
	resp, err := internal.DoMgmtRequest[schema.SupplyChainSecurityGroupResponse](ctx, c.mgmtCfg, internal.MgmtRequestOptions{
		Method: http.MethodPatch,
		Path:   aisec.ModelSecSupplyChainSecurityGroupsPath + "/" + internal.PathSeg(scsgUUID),
		Body:   req,
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// Delete deletes a supply chain security group (`DELETE /v1/supply-chain-security-groups/{scsg_uuid}`).
func (c *SupplyChainGroupsClient) Delete(ctx context.Context, scsgUUID string) error {
	if !aisec.IsValidUUID(scsgUUID) {
		return aisec.NewAISecSDKError(fmt.Sprintf("invalid supply chain security group uuid: %s", scsgUUID), aisec.UserRequestPayloadError)
	}
	_, err := internal.DoMgmtRequest[any](ctx, c.mgmtCfg, internal.MgmtRequestOptions{
		Method:         http.MethodDelete,
		Path:           aisec.ModelSecSupplyChainSecurityGroupsPath + "/" + internal.PathSeg(scsgUUID),
		ResponsePolicy: internal.AllowEmptyJSON,
	})
	return err
}

// ListRuleInstances lists rule instances under a supply chain security group
// (`GET /v1/supply-chain-security-groups/{scsg_uuid}/rule-instances`).
func (c *SupplyChainGroupsClient) ListRuleInstances(ctx context.Context, scsgUUID string, opts SupplyChainRuleInstanceListOpts) (*schema.ScsgRuleInstanceListResponse, error) {
	if !aisec.IsValidUUID(scsgUUID) {
		return nil, aisec.NewAISecSDKError(fmt.Sprintf("invalid supply chain security group uuid: %s", scsgUUID), aisec.UserRequestPayloadError)
	}
	q, err := supplyChainRuleInstanceListQuery(opts)
	if err != nil {
		return nil, err
	}
	resp, err := internal.DoMgmtRequest[schema.ScsgRuleInstanceListResponse](ctx, c.mgmtCfg, internal.MgmtRequestOptions{
		Method: http.MethodGet,
		Path:   aisec.ModelSecSupplyChainSecurityGroupsPath + "/" + internal.PathSeg(scsgUUID) + "/rule-instances",
		Query:  q,
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// UpdateRuleInstances bulk-updates rule instances of a supply chain security group keyed by rule instance UUID
// (`PATCH /v1/supply-chain-security-groups/{scsg_uuid}/rule-instances`).
func (c *SupplyChainGroupsClient) UpdateRuleInstances(ctx context.Context, scsgUUID string, req schema.ScsgRuleInstancesBulkPatchRequest) (*schema.ScsgRuleInstancesBulkPatchResponse, error) {
	if !aisec.IsValidUUID(scsgUUID) {
		return nil, aisec.NewAISecSDKError(fmt.Sprintf("invalid supply chain security group uuid: %s", scsgUUID), aisec.UserRequestPayloadError)
	}
	resp, err := internal.DoMgmtRequest[schema.ScsgRuleInstancesBulkPatchResponse](ctx, c.mgmtCfg, internal.MgmtRequestOptions{
		Method: http.MethodPatch,
		Path:   aisec.ModelSecSupplyChainSecurityGroupsPath + "/" + internal.PathSeg(scsgUUID) + "/rule-instances",
		Body:   req,
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// GetRuleInstance retrieves one rule instance of a supply chain security group
// (`GET /v1/supply-chain-security-groups/{scsg_uuid}/rule-instances/{rule_instance_uuid}`).
func (c *SupplyChainGroupsClient) GetRuleInstance(ctx context.Context, scsgUUID, ruleInstanceUUID string) (*schema.ScsgRuleInstanceResponse, error) {
	if !aisec.IsValidUUID(scsgUUID) {
		return nil, aisec.NewAISecSDKError(fmt.Sprintf("invalid supply chain security group uuid: %s", scsgUUID), aisec.UserRequestPayloadError)
	}
	if !aisec.IsValidUUID(ruleInstanceUUID) {
		return nil, aisec.NewAISecSDKError(fmt.Sprintf("invalid rule instance uuid: %s", ruleInstanceUUID), aisec.UserRequestPayloadError)
	}
	resp, err := internal.DoMgmtRequest[schema.ScsgRuleInstanceResponse](ctx, c.mgmtCfg, internal.MgmtRequestOptions{
		Method: http.MethodGet,
		Path:   aisec.ModelSecSupplyChainSecurityGroupsPath + "/" + internal.PathSeg(scsgUUID) + "/rule-instances/" + internal.PathSeg(ruleInstanceUUID),
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// --- ArtifactOverridesClient (management plane) ---

// ArtifactOverridesClient manages artifact trust overrides on the Model Security management plane.
type ArtifactOverridesClient struct {
	mgmtCfg *internal.OAuthServiceConfig
}

// List lists artifact overrides (`GET /v1/artifact-overrides`).
func (c *ArtifactOverridesClient) List(ctx context.Context, opts ArtifactOverrideListOpts) (*schema.ListArtifactOverridesResponse, error) {
	q, err := artifactOverrideListQuery(opts)
	if err != nil {
		return nil, err
	}
	resp, err := internal.DoMgmtRequest[schema.ListArtifactOverridesResponse](ctx, c.mgmtCfg, internal.MgmtRequestOptions{
		Method: http.MethodGet,
		Path:   aisec.ModelSecArtifactOverridesPath,
		Query:  q,
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// Create records a trust override for an artifact (`POST /v1/artifact-overrides`).
func (c *ArtifactOverridesClient) Create(ctx context.Context, req schema.ArtifactOverrideCreateRequest) (*schema.ArtifactOverrideResponse, error) {
	resp, err := internal.DoMgmtRequest[schema.ArtifactOverrideResponse](ctx, c.mgmtCfg, internal.MgmtRequestOptions{
		Method: http.MethodPost,
		Path:   aisec.ModelSecArtifactOverridesPath,
		Body:   req,
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// Get retrieves an artifact override (`GET /v1/artifact-overrides/{override_uuid}`).
func (c *ArtifactOverridesClient) Get(ctx context.Context, overrideUUID string) (*schema.ArtifactOverrideResponse, error) {
	if !aisec.IsValidUUID(overrideUUID) {
		return nil, aisec.NewAISecSDKError(fmt.Sprintf("invalid artifact override uuid: %s", overrideUUID), aisec.UserRequestPayloadError)
	}
	resp, err := internal.DoMgmtRequest[schema.ArtifactOverrideResponse](ctx, c.mgmtCfg, internal.MgmtRequestOptions{
		Method: http.MethodGet,
		Path:   aisec.ModelSecArtifactOverridesPath + "/" + internal.PathSeg(overrideUUID),
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// Delete removes an artifact override (`DELETE /v1/artifact-overrides/{override_uuid}`).
func (c *ArtifactOverridesClient) Delete(ctx context.Context, overrideUUID string) error {
	if !aisec.IsValidUUID(overrideUUID) {
		return aisec.NewAISecSDKError(fmt.Sprintf("invalid artifact override uuid: %s", overrideUUID), aisec.UserRequestPayloadError)
	}
	_, err := internal.DoMgmtRequest[any](ctx, c.mgmtCfg, internal.MgmtRequestOptions{
		Method:         http.MethodDelete,
		Path:           aisec.ModelSecArtifactOverridesPath + "/" + internal.PathSeg(overrideUUID),
		ResponsePolicy: internal.AllowEmptyJSON,
	})
	return err
}

// --- Supply Chain Query Builders ---

func artifactScanListQuery(opts ArtifactScanListOpts) (url.Values, error) {
	if opts.Limit < 0 || opts.Skip < 0 {
		return nil, aisec.NewAISecSDKError("invalid pagination bounds", aisec.UserRequestPayloadError)
	}
	if opts.ParentUUID != "" && !aisec.IsValidUUID(opts.ParentUUID) {
		return nil, aisec.NewAISecSDKError(fmt.Sprintf("invalid parent_uuid: %s", opts.ParentUUID), aisec.UserRequestPayloadError)
	}
	q := pageQuery(opts.Limit, opts.Skip)
	setQuery(q, "sort_field", opts.SortField)
	setQuery(q, "sort_order", opts.SortOrder)
	setQuery(q, "parent_uuid", opts.ParentUUID)
	for _, s := range opts.Statuses {
		q.Add("statuses", s)
	}
	for _, t := range opts.ArtifactTypes {
		q.Add("artifact_types", t)
	}
	setQuery(q, "fingerprint", opts.Fingerprint)
	setQuery(q, "search_query", opts.SearchQuery)
	setQuery(q, "start_time", opts.StartTime)
	setQuery(q, "end_time", opts.EndTime)
	return q, nil
}

func artifactScanEvalListQuery(opts ArtifactScanEvaluationListOpts) (url.Values, error) {
	if opts.Limit < 0 || opts.Skip < 0 {
		return nil, aisec.NewAISecSDKError("invalid pagination bounds", aisec.UserRequestPayloadError)
	}
	if opts.RuleInstanceUUID != "" && !aisec.IsValidUUID(opts.RuleInstanceUUID) {
		return nil, aisec.NewAISecSDKError(fmt.Sprintf("invalid rule_instance_uuid: %s", opts.RuleInstanceUUID), aisec.UserRequestPayloadError)
	}
	q := pageQuery(opts.Limit, opts.Skip)
	setQuery(q, "sort_field", opts.SortField)
	setQuery(q, "sort_order", opts.SortOrder)
	setQuery(q, "result", opts.Result)
	setQuery(q, "rule_instance_uuid", opts.RuleInstanceUUID)
	return q, nil
}

func artifactListQuery(opts ArtifactListOpts) (url.Values, error) {
	if strings.TrimSpace(opts.ArtifactType) == "" {
		return nil, aisec.NewAISecSDKError("artifact_type is required when listing artifacts", aisec.UserRequestPayloadError)
	}
	if opts.Limit < 0 || opts.Skip < 0 {
		return nil, aisec.NewAISecSDKError("invalid pagination bounds", aisec.UserRequestPayloadError)
	}
	q := pageQuery(opts.Limit, opts.Skip)
	q.Set("artifact_type", opts.ArtifactType)
	setQuery(q, "search_query", opts.SearchQuery)
	setQuery(q, "fingerprint", opts.Fingerprint)
	for _, v := range opts.LatestVersionOutcomes {
		q.Add("latest_version_outcomes", v)
	}
	for _, v := range opts.LatestVersionSourceTypes {
		q.Add("latest_version_source_types", v)
	}
	for _, v := range opts.LatestVersionChannels {
		q.Add("latest_version_channels", v)
	}
	setQuery(q, "sort_field", opts.SortField)
	setQuery(q, "sort_order", opts.SortOrder)
	setQuery(q, "start_time", opts.StartTime)
	setQuery(q, "end_time", opts.EndTime)
	return q, nil
}

func supplyChainGroupListQuery(opts SupplyChainGroupListOpts) (url.Values, error) {
	if opts.Limit < 0 || opts.Skip < 0 {
		return nil, aisec.NewAISecSDKError("invalid pagination bounds", aisec.UserRequestPayloadError)
	}
	q := pageQuery(opts.Limit, opts.Skip)
	setQuery(q, "sort_field", opts.SortField)
	setQuery(q, "sort_dir", opts.SortDir)
	setQuery(q, "search_query", opts.SearchQuery)
	for _, v := range opts.SourceTypes {
		q.Add("source_types", v)
	}
	return q, nil
}

func supplyChainRuleInstanceListQuery(opts SupplyChainRuleInstanceListOpts) (url.Values, error) {
	if opts.Limit < 0 || opts.Skip < 0 {
		return nil, aisec.NewAISecSDKError("invalid pagination bounds", aisec.UserRequestPayloadError)
	}
	if opts.SecurityRuleUUID != "" && !aisec.IsValidUUID(opts.SecurityRuleUUID) {
		return nil, aisec.NewAISecSDKError(fmt.Sprintf("invalid security_rule_uuid: %s", opts.SecurityRuleUUID), aisec.UserRequestPayloadError)
	}
	q := pageQuery(opts.Limit, opts.Skip)
	setQuery(q, "artifact_type", opts.ArtifactType)
	setQuery(q, "security_rule_uuid", opts.SecurityRuleUUID)
	setQuery(q, "state", opts.State)
	if opts.IsCustom != nil {
		q.Set("is_custom", strconv.FormatBool(*opts.IsCustom))
	}
	return q, nil
}

func artifactOverrideListQuery(opts ArtifactOverrideListOpts) (url.Values, error) {
	if opts.Limit < 0 || opts.Skip < 0 {
		return nil, aisec.NewAISecSDKError("invalid pagination bounds", aisec.UserRequestPayloadError)
	}
	q := pageQuery(opts.Limit, opts.Skip)
	setQuery(q, "sort_field", opts.SortField)
	setQuery(q, "sort_dir", opts.SortDir)
	setQuery(q, "artifact_type", opts.ArtifactType)
	setQuery(q, "artifact_name", opts.ArtifactName)
	setQuery(q, "fingerprint", opts.Fingerprint)
	setQuery(q, "trusted_by", opts.TrustedBy)
	setQuery(q, "q", opts.Q)
	return q, nil
}
