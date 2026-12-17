package iam

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"math/big"
	"net/http"
	"regexp"
	"strings"

	"github.com/cdot65/prisma-airs-go/aisec"
	"github.com/cdot65/prisma-airs-go/aisec/internal"
	"github.com/cdot65/prisma-airs-go/aisec/internal/typedhttp"
)

// IAMScopeResourceType identifies the SCM resource type bound to an IAM scope.
type IAMScopeResourceType string

// ResourceTypeAIRSWorkspace is the canonical wire resource_type for Prisma AIRS workspaces.
const ResourceTypeAIRSWorkspace IAMScopeResourceType = "airs_workspace"

// String returns the wire string representation of the resource type.
func (t IAMScopeResourceType) String() string {
	return string(t)
}

// IAMScopeResource binds a resource to an SCM IAM scope.
// For Prisma AIRS workspaces, ResourceType is "airs_workspace" and ResourceID is the workspace UUID.
// Metadata is omitted on the wire when nil and preserved when non-nil (including an empty slice).
type IAMScopeResource struct {
	ResourceType     string                     `json:"resource_type"`
	ResourceID       string                     `json:"resource_id"`
	Metadata         []any                      `json:"metadata,omitempty"`
	AdditionalFields map[string]json.RawMessage `json:"-"`
}

// IAMScope is keyed by Name; ID (name:tsg) is display-only.
type IAMScope struct {
	Name             string                     `json:"name"`
	Description      string                     `json:"description"`
	Resources        []IAMScopeResource         `json:"resources"`
	TSGID            string                     `json:"tsg_id"`
	ID               string                     `json:"id"`
	AdditionalFields map[string]json.RawMessage `json:"-"`
}

// IAMScopeListResponse preserves the observed, unpaginated list envelope.
type IAMScopeListResponse struct {
	Count            int                        `json:"count"`
	Items            []IAMScope                 `json:"items"`
	AdditionalFields map[string]json.RawMessage `json:"-"`
}

// IAMScopeCreateInput defaults Description and Resources to empty values on the wire.
type IAMScopeCreateInput struct {
	Name        string
	Description string
	Resources   []IAMScopeResource
}

// IAMScopeUpdateInput replaces both description and all resource bindings; omitted Resources clears them.
type IAMScopeUpdateInput struct {
	Description string
	Resources   []IAMScopeResource
}

// ScopesClient manages SCM IAM scopes (/iam/v1/scopes).
type ScopesClient struct {
	cfg *internal.OAuthServiceConfig
}

var workspaceStemPattern = regexp.MustCompile(`[^a-z0-9]+`)

func scopeBody(name, description string, resources []IAMScopeResource) (IAMScope, error) {
	if err := ValidateScopeName(name); err != nil {
		return IAMScope{}, err
	}
	normalized := make([]IAMScopeResource, len(resources))
	for i, r := range resources {
		if r.ResourceType == "" || r.ResourceID == "" {
			return IAMScope{}, invalidInput("scope resource type and ID must be nonempty")
		}
		normalized[i] = IAMScopeResource{
			ResourceType: r.ResourceType,
			ResourceID:   r.ResourceID,
			Metadata:     r.Metadata,
		}
	}
	return IAMScope{Name: name, Description: description, Resources: normalized}, nil
}

// GenerateWorkspaceScopeName creates ws_<normalized-name>_<six random alphanumerics> without contacting SCM.
func GenerateWorkspaceScopeName(workspaceName string) (string, error) {
	stem := strings.Trim(workspaceStemPattern.ReplaceAllString(strings.ToLower(workspaceName), "_"), "_")
	if stem == "" {
		stem = "workspace"
	}
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
	suffix := make([]byte, 6)
	for i := range suffix {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
		if err != nil {
			return "", aisec.WrapError("could not generate scope name", aisec.AISecSDKInternalError, err)
		}
		suffix[i] = alphabet[n.Int64()]
	}
	return "ws_" + stem + "_" + string(suffix), nil
}

// List reads all scopes returned by GET /scopes.
func (c *ScopesClient) List(ctx context.Context) (*IAMScopeListResponse, error) {
	return typedhttp.Do[IAMScopeListResponse](ctx, c.cfg, typedhttp.Options{
		MgmtRequestOptions: internal.MgmtRequestOptions{
			Method: http.MethodGet,
			Path:   aisec.IAMScopesPath,
		},
		ResponseSchema: "IamScopeListResponseSchema",
	})
}

// Get reads a scope by name (GET /scopes/{name}), never by its composite display ID.
func (c *ScopesClient) Get(ctx context.Context, name string) (*IAMScope, error) {
	if err := ValidateScopeName(name); err != nil {
		return nil, err
	}
	return typedhttp.Do[IAMScope](ctx, c.cfg, typedhttp.Options{
		MgmtRequestOptions: internal.MgmtRequestOptions{
			Method: http.MethodGet,
			Path:   aisec.IAMScopesPath + "/" + internal.PathSeg(name),
		},
		ResponseSchema: "IamScopeSchema",
	})
}

// Create creates a scope (POST /scopes), defaulting to unbound when Resources is empty.
func (c *ScopesClient) Create(ctx context.Context, input IAMScopeCreateInput) (*IAMScope, error) {
	body, err := scopeBody(input.Name, input.Description, input.Resources)
	if err != nil {
		return nil, err
	}
	return c.write(ctx, http.MethodPost, aisec.IAMScopesPath, body)
}

// Update replaces a scope's description and all resource bindings (PUT /scopes/{name}).
// Use BindWorkspace or BindResource for additive bindings.
func (c *ScopesClient) Update(ctx context.Context, name string, input IAMScopeUpdateInput) (*IAMScope, error) {
	body, err := scopeBody(name, input.Description, input.Resources)
	if err != nil {
		return nil, err
	}
	return c.write(ctx, http.MethodPut, aisec.IAMScopesPath+"/"+internal.PathSeg(name), body)
}

func (c *ScopesClient) write(ctx context.Context, method, path string, body IAMScope) (*IAMScope, error) {
	// Do not send display-only ID or tenant fields back to IAM.
	input := struct {
		Name        string             `json:"name"`
		Description string             `json:"description"`
		Resources   []IAMScopeResource `json:"resources"`
	}{body.Name, body.Description, body.Resources}
	cfg := *c.cfg
	cfg.NumRetries = 0
	requestSchema := "IamScopeCreateRequestSchema"
	if method == http.MethodPut {
		requestSchema = "IamScopeUpdateRequestSchema"
	}
	return typedhttp.Do[IAMScope](ctx, &cfg, typedhttp.Options{
		MgmtRequestOptions: internal.MgmtRequestOptions{
			Method: method,
			Path:   path,
			Body:   input,
		},
		RequestSchema:  requestSchema,
		ResponseSchema: "IamScopeSchema",
	})
}

// BindWorkspace validates workspaceUUID, reads the scope, appends an airs_workspace
// binding if absent (omitting metadata), and PUTs the updated scope while preserving
// existing resources and description.
func (c *ScopesClient) BindWorkspace(ctx context.Context, name, workspaceUUID string) (*IAMScope, error) {
	return c.BindResource(ctx, name, IAMScopeResource{
		ResourceType: string(ResourceTypeAIRSWorkspace),
		ResourceID:   workspaceUUID,
	})
}

// BindResource reads the scope, idempotently appends resource if no matching
// (resource_type, resource_id) binding exists, and PUTs the updated scope while
// preserving existing bindings, metadata, and description.
func (c *ScopesClient) BindResource(ctx context.Context, name string, resource IAMScopeResource) (*IAMScope, error) {
	if err := ValidateScopeName(name); err != nil {
		return nil, err
	}
	if err := validateResourceBinding(resource.ResourceType, resource.ResourceID); err != nil {
		return nil, err
	}
	current, err := c.Get(ctx, name)
	if err != nil {
		return nil, err
	}
	resources := append([]IAMScopeResource(nil), current.Resources...)
	found := false
	for _, r := range resources {
		if r.ResourceType == resource.ResourceType && r.ResourceID == resource.ResourceID {
			found = true
			break
		}
	}
	if !found {
		resources = append(resources, IAMScopeResource{
			ResourceType: resource.ResourceType,
			ResourceID:   resource.ResourceID,
			Metadata:     resource.Metadata,
		})
	}
	return c.Update(ctx, name, IAMScopeUpdateInput{
		Description: current.Description,
		Resources:   resources,
	})
}

// UnbindWorkspace validates workspaceUUID and idempotently removes the matching
// airs_workspace binding while preserving other resources and scope description.
func (c *ScopesClient) UnbindWorkspace(ctx context.Context, name, workspaceUUID string) (*IAMScope, error) {
	return c.UnbindResource(ctx, name, ResourceTypeAIRSWorkspace, workspaceUUID)
}

// UnbindResource idempotently removes any binding matching (resourceType, resourceID)
// while preserving other resources, metadata, and scope description.
func (c *ScopesClient) UnbindResource(ctx context.Context, name string, resourceType IAMScopeResourceType, resourceID string) (*IAMScope, error) {
	if err := ValidateScopeName(name); err != nil {
		return nil, err
	}
	rt := string(resourceType)
	if err := validateResourceBinding(rt, resourceID); err != nil {
		return nil, err
	}
	current, err := c.Get(ctx, name)
	if err != nil {
		return nil, err
	}
	resources := make([]IAMScopeResource, 0, len(current.Resources))
	for _, r := range current.Resources {
		if r.ResourceType == rt && r.ResourceID == resourceID {
			continue
		}
		resources = append(resources, r)
	}
	return c.Update(ctx, name, IAMScopeUpdateInput{
		Description: current.Description,
		Resources:   resources,
	})
}

// Delete removes an IAM scope (DELETE /scopes/{name}) with automatic retries disabled.
func (c *ScopesClient) Delete(ctx context.Context, name string) error {
	if err := ValidateScopeName(name); err != nil {
		return err
	}
	cfg := *c.cfg
	cfg.NumRetries = 0
	_, err := internal.DoMgmtRequest[any](ctx, &cfg, internal.MgmtRequestOptions{
		Method:         http.MethodDelete,
		Path:           aisec.IAMScopesPath + "/" + internal.PathSeg(name),
		ResponsePolicy: internal.AllowEmptyJSON,
	})
	return err
}

// MarshalJSON omits "metadata" when Metadata is nil, preserves non-nil empty slices
// as "metadata": [], and round-trips AdditionalFields without overwriting known keys.
func (x IAMScopeResource) MarshalJSON() ([]byte, error) {
	fields := make(map[string]json.RawMessage, 3+len(x.AdditionalFields))
	for k, v := range x.AdditionalFields {
		if k == "resource_type" || k == "resource_id" || k == "metadata" {
			continue
		}
		fields[k] = v
	}
	var err error
	if fields["resource_type"], err = json.Marshal(x.ResourceType); err != nil {
		return nil, err
	}
	if fields["resource_id"], err = json.Marshal(x.ResourceID); err != nil {
		return nil, err
	}
	if x.Metadata != nil {
		if fields["metadata"], err = json.Marshal(x.Metadata); err != nil {
			return nil, err
		}
	}
	return json.Marshal(fields)
}

// UnmarshalJSON decodes known fields while retaining unknown keys in AdditionalFields
// and distinguishing absent metadata (nil) from explicit empty slices ([]any{}).
func (x *IAMScopeResource) UnmarshalJSON(data []byte) error {
	type plain IAMScopeResource
	var value plain
	extra, err := unmarshalExtra(data, &value, []string{"resource_type", "resource_id", "metadata"})
	if err != nil {
		return err
	}
	value.AdditionalFields = extra
	*x = IAMScopeResource(value)
	return nil
}

// MarshalJSON encodes known IAMScope fields alongside unknown AdditionalFields.
func (x IAMScope) MarshalJSON() ([]byte, error) {
	type plain IAMScope
	return marshalExtra(plain(x), x.AdditionalFields, []string{"name", "description", "resources", "tsg_id", "id"})
}

// UnmarshalJSON decodes known IAMScope fields and retains unknown keys in AdditionalFields.
func (x *IAMScope) UnmarshalJSON(data []byte) error {
	type plain IAMScope
	var value plain
	extra, err := unmarshalExtra(data, &value, []string{"name", "description", "resources", "tsg_id", "id"})
	if err != nil {
		return err
	}
	value.AdditionalFields = extra
	*x = IAMScope(value)
	return nil
}

// MarshalJSON encodes IAMScopeListResponse alongside unknown AdditionalFields.
func (x IAMScopeListResponse) MarshalJSON() ([]byte, error) {
	type plain IAMScopeListResponse
	return marshalExtra(plain(x), x.AdditionalFields, []string{"count", "items"})
}

// UnmarshalJSON decodes IAMScopeListResponse and retains unknown keys in AdditionalFields.
func (x *IAMScopeListResponse) UnmarshalJSON(data []byte) error {
	type plain IAMScopeListResponse
	var value plain
	extra, err := unmarshalExtra(data, &value, []string{"count", "items"})
	if err != nil {
		return err
	}
	value.AdditionalFields = extra
	*x = IAMScopeListResponse(value)
	return nil
}

func marshalExtra(value any, extra map[string]json.RawMessage, keys []string) ([]byte, error) {
	b, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	var fields map[string]json.RawMessage
	if err = json.Unmarshal(b, &fields); err != nil {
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

func unmarshalExtra(data []byte, value any, keys []string) (map[string]json.RawMessage, error) {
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
