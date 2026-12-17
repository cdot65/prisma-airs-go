package gateway

import (
	"context"

	"github.com/cdot65/prisma-airs-go/aisec"
	"github.com/cdot65/prisma-airs-go/aisec/iam"
)

// IAMScopeResourceType aliases the canonical aisec/iam.IAMScopeResourceType.
type IAMScopeResourceType = iam.IAMScopeResourceType

// ResourceTypeAIRSWorkspace is the canonical wire resource_type for Prisma AIRS workspaces.
const ResourceTypeAIRSWorkspace = iam.ResourceTypeAIRSWorkspace

// IAMScopeResource aliases the canonical aisec/iam.IAMScopeResource.
type IAMScopeResource = iam.IAMScopeResource

// IAMScope aliases the canonical aisec/iam.IAMScope.
type IAMScope = iam.IAMScope

// IAMScopeListResponse aliases the canonical aisec/iam.IAMScopeListResponse.
type IAMScopeListResponse = iam.IAMScopeListResponse

// IAMScopeCreateInput aliases the canonical aisec/iam.IAMScopeCreateInput.
type IAMScopeCreateInput = iam.IAMScopeCreateInput

// IAMScopeUpdateInput aliases the canonical aisec/iam.IAMScopeUpdateInput.
type IAMScopeUpdateInput = iam.IAMScopeUpdateInput

// IAMScopesClient manages SCM IAM scopes by delegating to the canonical aisec/iam.ScopesClient.
type IAMScopesClient struct {
	scopes *iam.ScopesClient
}

func invalidInput(message string) error {
	return aisec.NewAISecSDKError(message, aisec.UserRequestPayloadError)
}

func validateScopeName(name string) error {
	return iam.ValidateScopeName(name)
}

// GenerateWorkspaceScopeName creates ws_<normalized-name>_<six random alphanumerics>, without contacting SCM.
func GenerateWorkspaceScopeName(workspaceName string) (string, error) {
	return iam.GenerateWorkspaceScopeName(workspaceName)
}

// List reads all scopes returned by the observed IAM list contract.
func (c *IAMScopesClient) List(ctx context.Context) (*IAMScopeListResponse, error) {
	return c.scopes.List(ctx)
}

// Get reads a scope by name, never by its composite ID.
func (c *IAMScopesClient) Get(ctx context.Context, name string) (*IAMScope, error) {
	return c.scopes.Get(ctx, name)
}

// Create creates an unbound scope unless explicit resource bindings are supplied.
func (c *IAMScopesClient) Create(ctx context.Context, input IAMScopeCreateInput) (*IAMScope, error) {
	return c.scopes.Create(ctx, input)
}

// Update fully replaces a scope; use BindWorkspace or BindResource for additive bindings.
func (c *IAMScopesClient) Update(ctx context.Context, name string, input IAMScopeUpdateInput) (*IAMScope, error) {
	return c.scopes.Update(ctx, name, input)
}

// BindWorkspace preserves existing bindings and description, then PUTs an airs_workspace binding by workspace UUID.
// This read/replace operation is idempotent, but is not atomic with concurrent scope updates.
// It does not assign a service-account role or access policy.
func (c *IAMScopesClient) BindWorkspace(ctx context.Context, name, workspaceUUID string) (*IAMScope, error) {
	return c.scopes.BindWorkspace(ctx, name, workspaceUUID)
}

// BindResource preserves existing bindings and description, then idempotently adds resource.
func (c *IAMScopesClient) BindResource(ctx context.Context, name string, resource IAMScopeResource) (*IAMScope, error) {
	return c.scopes.BindResource(ctx, name, resource)
}

// UnbindWorkspace idempotently removes the matching airs_workspace binding by workspace UUID.
func (c *IAMScopesClient) UnbindWorkspace(ctx context.Context, name, workspaceUUID string) (*IAMScope, error) {
	return c.scopes.UnbindWorkspace(ctx, name, workspaceUUID)
}

// UnbindResource idempotently removes any binding matching (resourceType, resourceID).
func (c *IAMScopesClient) UnbindResource(ctx context.Context, name string, resourceType IAMScopeResourceType, resourceID string) (*IAMScope, error) {
	return c.scopes.UnbindResource(ctx, name, resourceType, resourceID)
}

// Delete removes an IAM scope without automatic retries.
// A 404/405 is returned as an error, not interpreted as successful cleanup.
func (c *IAMScopesClient) Delete(ctx context.Context, name string) error {
	return c.scopes.Delete(ctx, name)
}
