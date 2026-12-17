package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/cdot65/prisma-airs-go/aisec"
	"github.com/cdot65/prisma-airs-go/aisec/internal"
)

// Experimental Portkey-plane AI Gateway access-policy constants.
//
// These policies target the Portkey-compatible `/policies/access` route and are
// distinct from canonical Strata Cloud Manager IAM access policies in package
// `aisec/iam` (`/iam/v1/access_policies`).
const (
	AccessPolicyEffectAllow AccessPolicyEffect = "allow"
	AccessPolicyEffectDeny  AccessPolicyEffect = "deny"

	AccessPolicySubjectKindUser  AccessPolicySubjectKind = "user"
	AccessPolicySubjectKindGroup AccessPolicySubjectKind = "group"
	AccessPolicySubjectKindAgent AccessPolicySubjectKind = "agent"

	AccessPolicyTargetTypeMCPServer = "mcp_server"
	AccessPolicyTargetTypeProvider  = "provider"
)

// AccessPolicyExtensions holds optional upstream extension fields.
// Known field names on the enclosing struct cannot be overridden.
type AccessPolicyExtensions map[string]any

// AccessPolicyEffect is the allow/deny decision for an experimental Portkey access policy.
type AccessPolicyEffect string

// AccessPolicySubjectKind identifies whether a policy subject is a user, group, or agent.
type AccessPolicySubjectKind string

// AccessPolicySubject binds a user, group, or agent (or wildcard `"ANY"` for user/agent)
// to an experimental Portkey access policy.
type AccessPolicySubject struct {
	Type  AccessPolicySubjectKind `json:"type"`
	ID    string                  `json:"id"`
	Extra AccessPolicyExtensions  `json:"-"`
}

func (s AccessPolicySubject) MarshalJSON() ([]byte, error) {
	return marshalWithExtensions(map[string]any{
		"type": s.Type,
		"id":   s.ID,
	}, s.Extra, []string{"type", "id"})
}

func (s *AccessPolicySubject) UnmarshalJSON(data []byte) error {
	type alias struct {
		Type AccessPolicySubjectKind `json:"type"`
		ID   string                  `json:"id"`
	}
	var a alias
	extra, err := unmarshalWithExtensions(data, &a, []string{"type", "id"})
	if err != nil {
		return err
	}
	s.Type, s.ID, s.Extra = a.Type, a.ID, extra
	return nil
}

// AccessPolicySelection represents `"ALL"` or a non-empty list of non-empty tool/model names.
type AccessPolicySelection struct {
	All   bool
	Names []string
}

// AccessPolicySelectionAll selects `"ALL"` tools or models.
func AccessPolicySelectionAll() AccessPolicySelection {
	return AccessPolicySelection{All: true}
}

// AccessPolicySelectionNames selects an explicit non-empty list of tool or model names.
func AccessPolicySelectionNames(names ...string) AccessPolicySelection {
	cp := make([]string, len(names))
	copy(cp, names)
	return AccessPolicySelection{Names: cp}
}

func (s AccessPolicySelection) MarshalJSON() ([]byte, error) {
	if s.All {
		return json.Marshal("ALL")
	}
	if len(s.Names) > 0 {
		return json.Marshal(s.Names)
	}
	return json.Marshal([]string{})
}

func (s *AccessPolicySelection) UnmarshalJSON(data []byte) error {
	var str string
	if err := json.Unmarshal(data, &str); err == nil {
		if str != "ALL" {
			return fmt.Errorf("invalid access policy selection string")
		}
		*s = AccessPolicySelection{All: true}
		return nil
	}
	var names []string
	if err := json.Unmarshal(data, &names); err == nil && len(names) > 0 {
		for _, n := range names {
			if n == "" {
				return fmt.Errorf("invalid empty access policy selection name")
			}
		}
		*s = AccessPolicySelection{Names: names}
		return nil
	}
	return fmt.Errorf("invalid access policy selection")
}

// AccessPolicyTarget represents a tagged target (`mcp_server` or `provider`).
type AccessPolicyTarget struct {
	Type       string                 `json:"type"`
	ServerID   string                 `json:"server_id,omitempty"`
	Tools      *AccessPolicySelection `json:"tools,omitempty"`
	ProviderID string                 `json:"provider_id,omitempty"`
	Models     *AccessPolicySelection `json:"models,omitempty"`
	Extra      AccessPolicyExtensions `json:"-"`
}

// NewMCPServerAccessPolicyTarget constructs an `mcp_server` target with the given tools selection.
func NewMCPServerAccessPolicyTarget(serverID string, tools AccessPolicySelection) AccessPolicyTarget {
	t := tools
	return AccessPolicyTarget{
		Type:     AccessPolicyTargetTypeMCPServer,
		ServerID: serverID,
		Tools:    &t,
	}
}

// NewProviderAccessPolicyTarget constructs a `provider` target with an optional models selection.
func NewProviderAccessPolicyTarget(providerID string, models *AccessPolicySelection) AccessPolicyTarget {
	return AccessPolicyTarget{
		Type:       AccessPolicyTargetTypeProvider,
		ProviderID: providerID,
		Models:     models,
	}
}

func (t AccessPolicyTarget) MarshalJSON() ([]byte, error) {
	switch t.Type {
	case AccessPolicyTargetTypeMCPServer:
		m := map[string]any{
			"type":      t.Type,
			"server_id": t.ServerID,
		}
		if t.Tools != nil {
			m["tools"] = t.Tools
		}
		return marshalWithExtensions(m, t.Extra, []string{"type", "server_id", "tools"})
	case AccessPolicyTargetTypeProvider:
		m := map[string]any{
			"type":        t.Type,
			"provider_id": t.ProviderID,
		}
		if t.Models != nil {
			m["models"] = t.Models
		}
		return marshalWithExtensions(m, t.Extra, []string{"type", "provider_id", "models"})
	default:
		return nil, fmt.Errorf("unsupported access policy target type %q", t.Type)
	}
}

func (t *AccessPolicyTarget) UnmarshalJSON(data []byte) error {
	type alias struct {
		Type       string                 `json:"type"`
		ServerID   string                 `json:"server_id,omitempty"`
		Tools      *AccessPolicySelection `json:"tools,omitempty"`
		ProviderID string                 `json:"provider_id,omitempty"`
		Models     *AccessPolicySelection `json:"models,omitempty"`
	}
	var a alias
	var known []string
	var peek struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(data, &peek); err != nil {
		return err
	}
	switch peek.Type {
	case AccessPolicyTargetTypeMCPServer:
		known = []string{"type", "server_id", "tools"}
	case AccessPolicyTargetTypeProvider:
		known = []string{"type", "provider_id", "models"}
	default:
		return fmt.Errorf("unsupported access policy target type %q", peek.Type)
	}
	extra, err := unmarshalWithExtensions(data, &a, known)
	if err != nil {
		return err
	}
	t.Type, t.ServerID, t.Tools, t.ProviderID, t.Models, t.Extra = a.Type, a.ServerID, a.Tools, a.ProviderID, a.Models, extra
	return nil
}

// CreateAccessPolicy creates an experimental Portkey access policy.
// Omitted `Effect` and `Enabled` fields are left for the service defaults.
type CreateAccessPolicy struct {
	Name        string                 `json:"name"`
	Subjects    []AccessPolicySubject  `json:"subjects"`
	Targets     []AccessPolicyTarget   `json:"targets"`
	WorkspaceID *string                `json:"workspace_id,omitempty"`
	Description aisec.Optional[string] `json:"description,omitempty"`
	Effect      *AccessPolicyEffect    `json:"effect,omitempty"`
	Enabled     *bool                  `json:"enabled,omitempty"`
	Extra       AccessPolicyExtensions `json:"-"`
}

var createAccessPolicyKnown = []string{"name", "subjects", "targets", "workspace_id", "description", "effect", "enabled"}

func (p CreateAccessPolicy) MarshalJSON() ([]byte, error) {
	m := map[string]any{
		"name":     p.Name,
		"subjects": p.Subjects,
		"targets":  p.Targets,
	}
	if p.WorkspaceID != nil {
		m["workspace_id"] = *p.WorkspaceID
	}
	if p.Description.IsSet() {
		if p.Description.IsNull() {
			m["description"] = nil
		} else if v, ok := p.Description.Get(); ok {
			m["description"] = v
		}
	}
	if p.Effect != nil {
		m["effect"] = *p.Effect
	}
	if p.Enabled != nil {
		m["enabled"] = *p.Enabled
	}
	return marshalWithExtensions(m, p.Extra, createAccessPolicyKnown)
}

// UpdateAccessPolicy replaces subjects and targets at the optimistic-locking `Version`.
// Omitted optional fields retain their stored values on the service.
type UpdateAccessPolicy struct {
	Version     uint64                 `json:"version"`
	Subjects    []AccessPolicySubject  `json:"subjects"`
	Targets     []AccessPolicyTarget   `json:"targets"`
	Name        *string                `json:"name,omitempty"`
	Description aisec.Optional[string] `json:"description,omitempty"`
	Effect      *AccessPolicyEffect    `json:"effect,omitempty"`
	Enabled     *bool                  `json:"enabled,omitempty"`
	Extra       AccessPolicyExtensions `json:"-"`
}

var updateAccessPolicyKnown = []string{"version", "name", "subjects", "targets", "description", "effect", "enabled"}

func (p UpdateAccessPolicy) MarshalJSON() ([]byte, error) {
	m := map[string]any{
		"version":  p.Version,
		"subjects": p.Subjects,
		"targets":  p.Targets,
	}
	if p.Name != nil {
		m["name"] = *p.Name
	}
	if p.Description.IsSet() {
		if p.Description.IsNull() {
			m["description"] = nil
		} else if v, ok := p.Description.Get(); ok {
			m["description"] = v
		}
	}
	if p.Effect != nil {
		m["effect"] = *p.Effect
	}
	if p.Enabled != nil {
		m["enabled"] = *p.Enabled
	}
	return marshalWithExtensions(m, p.Extra, updateAccessPolicyKnown)
}

// AccessPolicyListOptions filters and paginates experimental Portkey access policies.
// Absent pagination fields remain absent on the wire.
type AccessPolicyListOptions struct {
	WorkspaceID *string             `json:"workspace_id,omitempty"`
	Effect      *AccessPolicyEffect `json:"effect,omitempty"`
	Enabled     *bool               `json:"enabled,omitempty"`
	UserID      *string             `json:"user_id,omitempty"`
	AgentID     *string             `json:"agent_id,omitempty"`
	ServerID    *string             `json:"server_id,omitempty"`
	Search      *string             `json:"search,omitempty"`
	CreatedBy   *string             `json:"created_by,omitempty"`
	StartTime   *string             `json:"start_time,omitempty"`
	EndTime     *string             `json:"end_time,omitempty"`
	PageSize    *uint64             `json:"page_size,omitempty"`
	CurrentPage *uint64             `json:"current_page,omitempty"`
}

// AccessPolicyCreated is returned when creating an experimental Portkey access policy.
type AccessPolicyCreated struct {
	ID     *string                `json:"id,omitempty"`
	Object *string                `json:"object,omitempty"`
	Extra  AccessPolicyExtensions `json:"-"`
}

func (r *AccessPolicyCreated) UnmarshalJSON(data []byte) error {
	type alias struct {
		ID     *string `json:"id,omitempty"`
		Object *string `json:"object,omitempty"`
	}
	var a alias
	extra, err := unmarshalWithExtensions(data, &a, []string{"id", "object"})
	if err != nil {
		return err
	}
	r.ID, r.Object, r.Extra = a.ID, a.Object, extra
	return nil
}

// AccessPolicySubjectDetails describes a subject returned from GET /policies/access/{id}.
// Subject kinds remain open strings rather than authorization decisions.
type AccessPolicySubjectDetails struct {
	Type  *string                `json:"type,omitempty"`
	ID    *string                `json:"id,omitempty"`
	Name  aisec.Optional[string] `json:"name,omitempty"`
	Email aisec.Optional[string] `json:"email,omitempty"`
	Extra AccessPolicyExtensions `json:"-"`
}

func (r *AccessPolicySubjectDetails) UnmarshalJSON(data []byte) error {
	type alias struct {
		Type  *string                `json:"type,omitempty"`
		ID    *string                `json:"id,omitempty"`
		Name  aisec.Optional[string] `json:"name,omitempty"`
		Email aisec.Optional[string] `json:"email,omitempty"`
	}
	var a alias
	extra, err := unmarshalWithExtensions(data, &a, []string{"type", "id", "name", "email"})
	if err != nil {
		return err
	}
	r.Type, r.ID, r.Name, r.Email, r.Extra = a.Type, a.ID, a.Name, a.Email, extra
	return nil
}

// AccessPolicyReturnedSelection preserves open selector values returned by future service versions.
type AccessPolicyReturnedSelection struct {
	Value *string
	Names []string
}

func (r AccessPolicyReturnedSelection) MarshalJSON() ([]byte, error) {
	if r.Value != nil {
		return json.Marshal(*r.Value)
	}
	return json.Marshal(r.Names)
}

func (r *AccessPolicyReturnedSelection) UnmarshalJSON(data []byte) error {
	var str string
	if err := json.Unmarshal(data, &str); err == nil {
		*r = AccessPolicyReturnedSelection{Value: &str}
		return nil
	}
	var names []string
	if err := json.Unmarshal(data, &names); err == nil {
		*r = AccessPolicyReturnedSelection{Names: names}
		return nil
	}
	return fmt.Errorf("invalid returned selection")
}

// AccessPolicyMCPServerDetails is a decoded `mcp_server` target returned by the service.
type AccessPolicyMCPServerDetails struct {
	Type     string                        `json:"type"`
	ServerID string                        `json:"server_id"`
	Tools    AccessPolicyReturnedSelection `json:"tools"`
	Extra    AccessPolicyExtensions        `json:"-"`
}

func (r *AccessPolicyMCPServerDetails) UnmarshalJSON(data []byte) error {
	type alias struct {
		Type     string                        `json:"type"`
		ServerID string                        `json:"server_id"`
		Tools    AccessPolicyReturnedSelection `json:"tools"`
	}
	var a alias
	extra, err := unmarshalWithExtensions(data, &a, []string{"type", "server_id", "tools"})
	if err != nil {
		return err
	}
	r.Type, r.ServerID, r.Tools, r.Extra = a.Type, a.ServerID, a.Tools, extra
	return nil
}

// AccessPolicyProviderDetails is a decoded `provider` target returned by the service.
type AccessPolicyProviderDetails struct {
	Type       string                         `json:"type"`
	ProviderID string                         `json:"provider_id"`
	Models     *AccessPolicyReturnedSelection `json:"models,omitempty"`
	Extra      AccessPolicyExtensions         `json:"-"`
}

func (r *AccessPolicyProviderDetails) UnmarshalJSON(data []byte) error {
	type alias struct {
		Type       string                         `json:"type"`
		ProviderID string                         `json:"provider_id"`
		Models     *AccessPolicyReturnedSelection `json:"models,omitempty"`
	}
	var a alias
	extra, err := unmarshalWithExtensions(data, &a, []string{"type", "provider_id", "models"})
	if err != nil {
		return err
	}
	r.Type, r.ProviderID, r.Models, r.Extra = a.Type, a.ProviderID, a.Models, extra
	return nil
}

// AccessPolicyTargetDetails preserves known target variants and unknown future target kinds.
type AccessPolicyTargetDetails struct {
	Type      string
	MCPServer *AccessPolicyMCPServerDetails
	Provider  *AccessPolicyProviderDetails
	Unknown   map[string]any
}

func (r *AccessPolicyTargetDetails) UnmarshalJSON(data []byte) error {
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	kind, ok := raw["type"].(string)
	if !ok {
		return fmt.Errorf("invalid target kind")
	}
	switch kind {
	case AccessPolicyTargetTypeMCPServer:
		var m AccessPolicyMCPServerDetails
		if err := json.Unmarshal(data, &m); err != nil {
			return err
		}
		*r = AccessPolicyTargetDetails{Type: kind, MCPServer: &m}
	case AccessPolicyTargetTypeProvider:
		var p AccessPolicyProviderDetails
		if err := json.Unmarshal(data, &p); err != nil {
			return err
		}
		*r = AccessPolicyTargetDetails{Type: kind, Provider: &p}
	default:
		*r = AccessPolicyTargetDetails{Type: kind, Unknown: raw}
	}
	return nil
}

// AccessPolicy is an experimental Portkey access policy returned by GET /policies/access/{id}.
type AccessPolicy struct {
	ID             *string                       `json:"id,omitempty"`
	Name           *string                       `json:"name,omitempty"`
	Description    aisec.Optional[string]        `json:"description,omitempty"`
	Enabled        *bool                         `json:"enabled,omitempty"`
	Effect         *string                       `json:"effect,omitempty"`
	Subjects       *[]AccessPolicySubjectDetails `json:"subjects,omitempty"`
	Targets        *[]AccessPolicyTargetDetails  `json:"targets,omitempty"`
	Version        *int64                        `json:"version,omitempty"`
	Status         *string                       `json:"status,omitempty"`
	WorkspaceID    *string                       `json:"workspace_id,omitempty"`
	OrganisationID *string                       `json:"organisation_id,omitempty"`
	CreatedBy      aisec.Optional[string]        `json:"created_by,omitempty"`
	CreatedAt      *string                       `json:"created_at,omitempty"`
	LastUpdatedAt  *string                       `json:"last_updated_at,omitempty"`
	Object         *string                       `json:"object,omitempty"`
	Extra          AccessPolicyExtensions        `json:"-"`
}

var accessPolicyKnown = []string{
	"id", "name", "description", "enabled", "effect", "subjects", "targets",
	"version", "status", "workspace_id", "organisation_id", "created_by",
	"created_at", "last_updated_at", "object",
}

func (r *AccessPolicy) UnmarshalJSON(data []byte) error {
	type alias struct {
		ID             *string                       `json:"id,omitempty"`
		Name           *string                       `json:"name,omitempty"`
		Description    aisec.Optional[string]        `json:"description,omitempty"`
		Enabled        *bool                         `json:"enabled,omitempty"`
		Effect         *string                       `json:"effect,omitempty"`
		Subjects       *[]AccessPolicySubjectDetails `json:"subjects,omitempty"`
		Targets        *[]AccessPolicyTargetDetails  `json:"targets,omitempty"`
		Version        *int64                        `json:"version,omitempty"`
		Status         *string                       `json:"status,omitempty"`
		WorkspaceID    *string                       `json:"workspace_id,omitempty"`
		OrganisationID *string                       `json:"organisation_id,omitempty"`
		CreatedBy      aisec.Optional[string]        `json:"created_by,omitempty"`
		CreatedAt      *string                       `json:"created_at,omitempty"`
		LastUpdatedAt  *string                       `json:"last_updated_at,omitempty"`
		Object         *string                       `json:"object,omitempty"`
	}
	var a alias
	extra, err := unmarshalWithExtensions(data, &a, accessPolicyKnown)
	if err != nil {
		return err
	}
	*r = AccessPolicy{
		ID: a.ID, Name: a.Name, Description: a.Description, Enabled: a.Enabled,
		Effect: a.Effect, Subjects: a.Subjects, Targets: a.Targets, Version: a.Version,
		Status: a.Status, WorkspaceID: a.WorkspaceID, OrganisationID: a.OrganisationID,
		CreatedBy: a.CreatedBy, CreatedAt: a.CreatedAt, LastUpdatedAt: a.LastUpdatedAt,
		Object: a.Object, Extra: extra,
	}
	return nil
}

// AccessPolicyListItem is a summary item in an experimental Portkey access-policy page.
type AccessPolicyListItem struct {
	ID                  *string                `json:"id,omitempty"`
	Name                *string                `json:"name,omitempty"`
	Description         aisec.Optional[string] `json:"description,omitempty"`
	Enabled             *bool                  `json:"enabled,omitempty"`
	Effect              *string                `json:"effect,omitempty"`
	AllowAllUsers       *bool                  `json:"allow_all_users,omitempty"`
	AllowAllAgents      *bool                  `json:"allow_all_agents,omitempty"`
	TargetServerCount   *int64                 `json:"target_server_count,omitempty"`
	TargetProviderCount *int64                 `json:"target_provider_count,omitempty"`
	Version             *int64                 `json:"version,omitempty"`
	Status              *string                `json:"status,omitempty"`
	WorkspaceID         *string                `json:"workspace_id,omitempty"`
	OrganisationID      *string                `json:"organisation_id,omitempty"`
	CreatedBy           aisec.Optional[string] `json:"created_by,omitempty"`
	CreatedAt           *string                `json:"created_at,omitempty"`
	LastUpdatedAt       *string                `json:"last_updated_at,omitempty"`
	Object              *string                `json:"object,omitempty"`
	Extra               AccessPolicyExtensions `json:"-"`
}

var accessPolicyListItemKnown = []string{
	"id", "name", "description", "enabled", "effect", "allow_all_users",
	"allow_all_agents", "target_server_count", "target_provider_count",
	"version", "status", "workspace_id", "organisation_id", "created_by",
	"created_at", "last_updated_at", "object",
}

func (r *AccessPolicyListItem) UnmarshalJSON(data []byte) error {
	type alias struct {
		ID                  *string                `json:"id,omitempty"`
		Name                *string                `json:"name,omitempty"`
		Description         aisec.Optional[string] `json:"description,omitempty"`
		Enabled             *bool                  `json:"enabled,omitempty"`
		Effect              *string                `json:"effect,omitempty"`
		AllowAllUsers       *bool                  `json:"allow_all_users,omitempty"`
		AllowAllAgents      *bool                  `json:"allow_all_agents,omitempty"`
		TargetServerCount   *int64                 `json:"target_server_count,omitempty"`
		TargetProviderCount *int64                 `json:"target_provider_count,omitempty"`
		Version             *int64                 `json:"version,omitempty"`
		Status              *string                `json:"status,omitempty"`
		WorkspaceID         *string                `json:"workspace_id,omitempty"`
		OrganisationID      *string                `json:"organisation_id,omitempty"`
		CreatedBy           aisec.Optional[string] `json:"created_by,omitempty"`
		CreatedAt           *string                `json:"created_at,omitempty"`
		LastUpdatedAt       *string                `json:"last_updated_at,omitempty"`
		Object              *string                `json:"object,omitempty"`
	}
	var a alias
	extra, err := unmarshalWithExtensions(data, &a, accessPolicyListItemKnown)
	if err != nil {
		return err
	}
	*r = AccessPolicyListItem{
		ID: a.ID, Name: a.Name, Description: a.Description, Enabled: a.Enabled,
		Effect: a.Effect, AllowAllUsers: a.AllowAllUsers, AllowAllAgents: a.AllowAllAgents,
		TargetServerCount: a.TargetServerCount, TargetProviderCount: a.TargetProviderCount,
		Version: a.Version, Status: a.Status, WorkspaceID: a.WorkspaceID,
		OrganisationID: a.OrganisationID, CreatedBy: a.CreatedBy, CreatedAt: a.CreatedAt,
		LastUpdatedAt: a.LastUpdatedAt, Object: a.Object, Extra: extra,
	}
	return nil
}

// AccessPolicyPage is a page returned by GET /policies/access.
type AccessPolicyPage struct {
	Object *string                 `json:"object,omitempty"`
	Total  *int64                  `json:"total,omitempty"`
	Data   *[]AccessPolicyListItem `json:"data,omitempty"`
	Extra  AccessPolicyExtensions  `json:"-"`
}

func (r *AccessPolicyPage) UnmarshalJSON(data []byte) error {
	type alias struct {
		Object *string                 `json:"object,omitempty"`
		Total  *int64                  `json:"total,omitempty"`
		Data   *[]AccessPolicyListItem `json:"data,omitempty"`
	}
	var a alias
	extra, err := unmarshalWithExtensions(data, &a, []string{"object", "total", "data"})
	if err != nil {
		return err
	}
	r.Object, r.Total, r.Data, r.Extra = a.Object, a.Total, a.Data, extra
	return nil
}

// AccessPoliciesOpts configures a standalone key-authenticated experimental Portkey
// access-policies client (`x-portkey-api-key`). Callers must supply an explicit
// control-plane endpoint and key; no default Portkey or SCM origin is assumed.
type AccessPoliciesOpts struct {
	Endpoint          string
	APIKey            string
	Timeout           time.Duration
	NumRetries        int
	HTTPClient        *http.Client
	DestinationPolicy *aisec.DestinationPolicy
}

// String formats AccessPoliciesOpts with APIKey redacted.
func (o AccessPoliciesOpts) String() string {
	return fmt.Sprintf("gateway.AccessPoliciesOpts{Endpoint:%q, APIKey:%q, Timeout:%s, NumRetries:%d}",
		o.Endpoint, internal.RedactSecret(o.APIKey), o.Timeout, o.NumRetries)
}

// GoString implements fmt.GoStringer with APIKey redacted.
func (o AccessPoliciesOpts) GoString() string { return o.String() }

type accessPoliciesKeyTransport struct {
	baseURL    string
	apiKey     string
	client     *http.Client
	timeout    time.Duration
	numRetries int
}

// AccessPoliciesClient manages experimental Portkey-compatible access policies at
// `/policies/access`.
//
// EXPERIMENTAL: This client covers Portkey-plane MCP/provider access policies and is
// distinct from canonical Strata Cloud Manager IAM access policies in
// `aisec/iam.AccessPoliciesClient` (`/iam/v1/access_policies`). Mutations never replay,
// and HTTP 409 conflicts are returned unchanged without fetching or merging.
//
// Use `gateway.Client.AccessPolicies` when calling through SCM OAuth (`Authorization` +
// `x-tsg-id`), or `NewAccessPoliciesClient` when calling an explicit Portkey
// control-plane endpoint authenticated with `x-portkey-api-key`.
type AccessPoliciesClient struct {
	cfg    *internal.OAuthServiceConfig
	keyCfg *accessPoliciesKeyTransport
}

// NewAccessPoliciesClient constructs a standalone experimental Portkey access-policies
// client authenticated with an explicit `x-portkey-api-key` and control-plane endpoint.
// Redirects are disabled and mutating calls never automatically retry.
func NewAccessPoliciesClient(opts AccessPoliciesOpts) (*AccessPoliciesClient, error) {
	if strings.TrimSpace(opts.Endpoint) == "" || strings.TrimSpace(opts.APIKey) == "" {
		return nil, aisec.NewAISecSDKError("experimental access policies client requires an explicit endpoint and API key", aisec.MissingVariableError)
	}
	if err := internal.ValidateEndpointWithPolicy(opts.Endpoint, opts.DestinationPolicy); err != nil {
		return nil, err
	}
	if strings.ContainsAny(opts.APIKey, "\r\n") {
		return nil, invalidInput("API key must be a valid header value")
	}
	if opts.Timeout < 0 || opts.NumRetries < 0 || opts.NumRetries > 5 {
		return nil, invalidInput("invalid timeout or retry count")
	}
	timeout := opts.Timeout
	if timeout == 0 {
		timeout = time.Minute
	}
	client := internal.DefaultHTTPClient()
	if opts.HTTPClient != nil {
		client = opts.HTTPClient
	}
	copyClient := *client
	copyClient.CheckRedirect = func(*http.Request, []*http.Request) error {
		return fmt.Errorf("access policies redirects are disabled")
	}
	return &AccessPoliciesClient{
		keyCfg: &accessPoliciesKeyTransport{
			baseURL:    strings.TrimRight(opts.Endpoint, "/"),
			apiKey:     opts.APIKey,
			client:     &copyClient,
			timeout:    timeout,
			numRetries: opts.NumRetries,
		},
	}, nil
}

// Create creates an experimental Portkey access policy (`POST /policies/access`).
// Omitted `Effect` and `Enabled` fields are left for the service defaults.
func (c *AccessPoliciesClient) Create(ctx context.Context, body CreateAccessPolicy) (*AccessPolicyCreated, error) {
	if err := validateCreateAccessPolicy(body); err != nil {
		return nil, err
	}
	return doAccessPolicyRequest[AccessPolicyCreated](ctx, c, http.MethodPost, aisec.GatewayAccessPoliciesPath, nil, body)
}

// List returns one explicitly numbered page of experimental Portkey access policies (`GET /policies/access`).
func (c *AccessPoliciesClient) List(ctx context.Context, opts *AccessPolicyListOptions) (*AccessPolicyPage, error) {
	query, err := buildAccessPolicyListQuery(opts)
	if err != nil {
		return nil, err
	}
	return doAccessPolicyRequest[AccessPolicyPage](ctx, c, http.MethodGet, aisec.GatewayAccessPoliciesPath, query, nil)
}

// Get fetches an experimental Portkey access policy by UUID (`GET /policies/access/{id}`).
func (c *AccessPoliciesClient) Get(ctx context.Context, id string) (*AccessPolicy, error) {
	if !aisec.IsValidUUID(id) {
		return nil, invalidInput("access policy ID must be a valid UUID")
	}
	return doAccessPolicyRequest[AccessPolicy](ctx, c, http.MethodGet, aisec.GatewayAccessPoliciesPath+"/"+seg(id), nil, nil)
}

// Update replaces subjects and targets at the specified version (`PUT /policies/access/{id}`).
// HTTP 409 conflicts are returned unchanged without fetching or merging.
func (c *AccessPoliciesClient) Update(ctx context.Context, id string, body UpdateAccessPolicy) (map[string]any, error) {
	if !aisec.IsValidUUID(id) {
		return nil, invalidInput("access policy ID must be a valid UUID")
	}
	if err := validateUpdateAccessPolicy(body); err != nil {
		return nil, err
	}
	res, err := doAccessPolicyRequest[map[string]any](ctx, c, http.MethodPut, aisec.GatewayAccessPoliciesPath+"/"+seg(id), nil, body)
	if err != nil {
		return nil, err
	}
	if res == nil {
		return map[string]any{}, nil
	}
	return *res, nil
}

// Delete removes an experimental Portkey access policy by UUID (`DELETE /policies/access/{id}`).
func (c *AccessPoliciesClient) Delete(ctx context.Context, id string) (map[string]any, error) {
	if !aisec.IsValidUUID(id) {
		return nil, invalidInput("access policy ID must be a valid UUID")
	}
	res, err := doAccessPolicyRequest[map[string]any](ctx, c, http.MethodDelete, aisec.GatewayAccessPoliciesPath+"/"+seg(id), nil, nil)
	if err != nil {
		return nil, err
	}
	if res == nil {
		return map[string]any{}, nil
	}
	return *res, nil
}

func doAccessPolicyRequest[T any](ctx context.Context, c *AccessPoliciesClient, method, path string, query url.Values, body any) (*T, error) {
	if c.cfg != nil {
		var params map[string]string
		if len(query) > 0 {
			params = make(map[string]string, len(query))
			for k, vals := range query {
				if len(vals) > 0 {
					params[k] = vals[0]
				}
			}
		}
		resp, err := internal.DoMgmtRequest[T](ctx, c.cfg, internal.MgmtRequestOptions{
			Method: method,
			Path:   path,
			Params: params,
			Body:   body,
		})
		if err != nil {
			return nil, err
		}
		return &resp.Data, nil
	}
	if c.keyCfg == nil {
		return nil, aisec.NewAISecSDKError("access policies client is not configured", aisec.MissingVariableError)
	}
	var encoded []byte
	if body != nil {
		var err error
		encoded, err = json.Marshal(body)
		if err != nil {
			return nil, aisec.WrapError("invalid access policy JSON", aisec.UserRequestPayloadError, err)
		}
	}
	retries := 0
	if internal.IsSafeHTTPMethod(method) {
		retries = c.keyCfg.numRetries
	}
	callCtx, cancel := context.WithTimeout(ctx, c.keyCfg.timeout)
	defer cancel()

	u, err := url.Parse(c.keyCfg.baseURL + path)
	if err != nil {
		return nil, invalidInput("invalid access policies path")
	}
	u.RawQuery = query.Encode()

	resp, err := internal.ExecuteWithRetry(internal.RetryOptions{
		Ctx:        callCtx,
		MaxRetries: retries,
		Execute: func(int) (*http.Response, error) {
			var reader io.Reader
			if encoded != nil {
				reader = bytes.NewReader(encoded)
			}
			req, reqErr := http.NewRequestWithContext(callCtx, method, u.String(), reader)
			if reqErr != nil {
				return nil, reqErr
			}
			req.Header.Set("User-Agent", aisec.UserAgent)
			req.Header.Set("Accept", "application/json")
			req.Header.Set("x-portkey-api-key", c.keyCfg.apiKey)
			if encoded != nil {
				req.Header.Set("Content-Type", "application/json")
			}
			return c.keyCfg.client.Do(req)
		},
	})
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	data, err := internal.ReadBoundedResponse(resp.Body)
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(data)) == 0 {
		var zero T
		return &zero, nil
	}
	var result T
	if err := json.Unmarshal(data, &result); err != nil {
		return nil, aisec.WrapError("invalid access policies JSON response", aisec.AISecSDKInternalError, err)
	}
	return &result, nil
}

func validateCreateAccessPolicy(body CreateAccessPolicy) error {
	if err := checkExtensionCollisions(body.Extra, createAccessPolicyKnown); err != nil {
		return err
	}
	if n := utf8.RuneCountInString(body.Name); n < 1 || n > 64 {
		return invalidInput("access policy name must be between 1 and 64 characters")
	}
	return validateAccessPolicyCommon(body.Description, body.Subjects, body.Targets, body.Effect, false)
}

func validateUpdateAccessPolicy(body UpdateAccessPolicy) error {
	if err := checkExtensionCollisions(body.Extra, updateAccessPolicyKnown); err != nil {
		return err
	}
	if body.Version < 1 {
		return invalidInput("access policy update version must be >= 1")
	}
	if body.Name != nil {
		if n := utf8.RuneCountInString(*body.Name); n < 1 || n > 64 {
			return invalidInput("access policy name must be between 1 and 64 characters")
		}
	}
	return validateAccessPolicyCommon(body.Description, body.Subjects, body.Targets, body.Effect, true)
}

func validateAccessPolicyCommon(description aisec.Optional[string], subjects []AccessPolicySubject, targets []AccessPolicyTarget, effect *AccessPolicyEffect, update bool) error {
	if desc, ok := description.Get(); ok {
		if utf8.RuneCountInString(desc) > 256 {
			return invalidInput("access policy description must be at most 256 characters")
		}
	}
	if len(subjects) == 0 {
		return invalidInput("access policy subjects must be non-empty")
	}
	if len(targets) == 0 {
		return invalidInput("access policy targets must be non-empty")
	}
	if effect != nil && *effect != AccessPolicyEffectAllow && *effect != AccessPolicyEffectDeny {
		return invalidInput("access policy effect must be allow or deny")
	}
	var specific, allUsers, allAgents bool
	for _, s := range subjects {
		if err := checkExtensionCollisions(s.Extra, []string{"type", "id"}); err != nil {
			return err
		}
		switch s.Type {
		case AccessPolicySubjectKindUser, AccessPolicySubjectKindGroup, AccessPolicySubjectKindAgent:
		default:
			return invalidInput("subject type must be user, group, or agent")
		}
		if s.ID == "" {
			return invalidInput("subject id must be non-empty")
		}
		if s.ID == "ANY" {
			switch s.Type {
			case AccessPolicySubjectKindUser:
				allUsers = true
			case AccessPolicySubjectKindAgent:
				allAgents = true
			default:
				return invalidInput("wildcard subject id ANY is only allowed for user or agent")
			}
		} else {
			specific = true
		}
	}
	isAllow := (effect != nil && *effect == AccessPolicyEffectAllow) || (!update && effect == nil && !(allUsers && allAgents))
	if isAllow && !specific {
		return invalidInput("allow access policy requires at least one specific subject")
	}
	for _, t := range targets {
		switch t.Type {
		case AccessPolicyTargetTypeMCPServer:
			if err := checkExtensionCollisions(t.Extra, []string{"type", "server_id", "tools"}); err != nil {
				return err
			}
			if t.ServerID == "" {
				return invalidInput("mcp_server target requires server_id")
			}
			if t.Tools == nil || !validSelection(*t.Tools) {
				return invalidInput("mcp_server target requires ALL or non-empty tool names")
			}
		case AccessPolicyTargetTypeProvider:
			if err := checkExtensionCollisions(t.Extra, []string{"type", "provider_id", "models"}); err != nil {
				return err
			}
			if t.ProviderID == "" {
				return invalidInput("provider target requires provider_id")
			}
			if t.Models != nil && !validSelection(*t.Models) {
				return invalidInput("provider target models must be ALL or non-empty model names")
			}
		default:
			return invalidInput("target type must be mcp_server or provider")
		}
	}
	return nil
}

func validSelection(s AccessPolicySelection) bool {
	if s.All {
		return len(s.Names) == 0
	}
	if len(s.Names) == 0 {
		return false
	}
	for _, n := range s.Names {
		if utf8.RuneCountInString(n) < 1 {
			return false
		}
	}
	return true
}

func buildAccessPolicyListQuery(opts *AccessPolicyListOptions) (url.Values, error) {
	if opts == nil {
		return nil, nil
	}
	q := url.Values{}
	if opts.WorkspaceID != nil {
		q.Set("workspace_id", *opts.WorkspaceID)
	}
	if opts.Effect != nil {
		if *opts.Effect != AccessPolicyEffectAllow && *opts.Effect != AccessPolicyEffectDeny {
			return nil, invalidInput("effect must be allow or deny")
		}
		q.Set("effect", string(*opts.Effect))
	}
	if opts.Enabled != nil {
		q.Set("enabled", strconv.FormatBool(*opts.Enabled))
	}
	for _, check := range []struct {
		name string
		val  *string
		max  int
	}{
		{"user_id", opts.UserID, 36},
		{"agent_id", opts.AgentID, 36},
		{"server_id", opts.ServerID, 100},
		{"search", opts.Search, 64},
		{"created_by", opts.CreatedBy, 255},
	} {
		if check.val != nil {
			if utf8.RuneCountInString(*check.val) > check.max {
				return nil, invalidInput(fmt.Sprintf("%s exceeds max length %d", check.name, check.max))
			}
			q.Set(check.name, *check.val)
		}
	}
	for _, ts := range []struct {
		name string
		val  *string
	}{
		{"start_time", opts.StartTime},
		{"end_time", opts.EndTime},
	} {
		if ts.val != nil {
			if _, err := time.Parse(time.RFC3339Nano, *ts.val); err != nil {
				return nil, invalidInput(fmt.Sprintf("%s must be a valid RFC3339 timestamp", ts.name))
			}
			q.Set(ts.name, *ts.val)
		}
	}
	if opts.PageSize != nil {
		q.Set("page_size", strconv.FormatUint(*opts.PageSize, 10))
	}
	if opts.CurrentPage != nil {
		q.Set("current_page", strconv.FormatUint(*opts.CurrentPage, 10))
	}
	return q, nil
}

func checkExtensionCollisions(extra AccessPolicyExtensions, known []string) error {
	for _, k := range known {
		if _, exists := extra[k]; exists {
			return invalidInput(fmt.Sprintf("extension field %q conflicts with known field", k))
		}
	}
	return nil
}

func marshalWithExtensions(base map[string]any, extra AccessPolicyExtensions, known []string) ([]byte, error) {
	if err := checkExtensionCollisions(extra, known); err != nil {
		return nil, err
	}
	for k, v := range extra {
		base[k] = v
	}
	return json.Marshal(base)
}

func unmarshalWithExtensions(data []byte, dst any, known []string) (AccessPolicyExtensions, error) {
	if err := json.Unmarshal(data, dst); err != nil {
		return nil, err
	}
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	knownSet := make(map[string]struct{}, len(known))
	for _, k := range known {
		knownSet[k] = struct{}{}
	}
	var extra AccessPolicyExtensions
	for k, v := range raw {
		if _, ok := knownSet[k]; !ok {
			if extra == nil {
				extra = AccessPolicyExtensions{}
			}
			extra[k] = v
		}
	}
	return extra, nil
}
