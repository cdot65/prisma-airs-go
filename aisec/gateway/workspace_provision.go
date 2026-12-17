package gateway

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"unicode"

	"github.com/cdot65/prisma-airs-go/aisec"
	"github.com/cdot65/prisma-airs-go/aisec/iam"
)

// Stage identifiers reported by WorkspaceServiceProvisionError.Stage.
const (
	WorkspaceProvisionStagePreflight          = "preflight"
	WorkspaceProvisionStageScopeCreate        = "scope_create"
	WorkspaceProvisionStageScopeReuse         = "scope_reuse"
	WorkspaceProvisionStageWorkspaceCreate    = "workspace_create"
	WorkspaceProvisionStageScopeBind          = "scope_bind"
	WorkspaceProvisionStageScopeBindVerify    = "scope_bind_verify"
	WorkspaceProvisionStageAccessPolicyAssign = "access_policy_assign"
)

// WorkspaceScopeRoleAssignment describes a principal-to-role IAM access policy
// to create on the provisioned workspace's scope during Stage 4 of Provision.
type WorkspaceScopeRoleAssignment struct {
	Principal string
	Role      string
}

// WorkspaceServiceProvisionRequest configures the 4-step Workspace Service provisioning flow:
// 1. Create or reuse an IAM scope
// 2. Create the workspace via POST /airs/workspace/v1/workspaces
// 3. Bind resource_type "airs_workspace" + workspace UUID to the scope and verify presence
// 4. Optionally assign principals/roles to the scope PRN via POST /iam/v1/access_policies
type WorkspaceServiceProvisionRequest struct {
	Name            string
	ScopeName       string
	Description     aisec.Optional[string]
	RoleAssignments []WorkspaceScopeRoleAssignment
}

// WorkspaceServiceProvisionOptions controls optional reuse behavior during Provision.
type WorkspaceServiceProvisionOptions struct {
	// ExistingScope reuses a caller-owned IAM scope (verifying its existence) instead of creating one.
	// When true, Request.ScopeName must be supplied explicitly.
	ExistingScope bool
}

// WorkspaceServiceProvisionResult retains every created or verified identity, even on partial failure.
type WorkspaceServiceProvisionResult struct {
	ScopeName      string
	ScopeCreated   bool
	ScopeDeleted   bool
	Scope          *iam.IAMScope
	Workspace      *WorkspaceServiceWorkspace
	AccessPolicies []iam.AccessPolicy
}

// WorkspaceServiceProvisionError identifies the failed stage, partial identities, and
// best-effort scope cleanup outcome. Unwrap preserves errors.Is and errors.As for the cause.
type WorkspaceServiceProvisionError struct {
	Stage                 string
	Result                *WorkspaceServiceProvisionResult
	Cause                 error
	CleanupAttempted      bool
	CleanupError          error
	FailedAssignmentIndex *int
}

// Error returns a concise stage-annotated failure description.
func (e *WorkspaceServiceProvisionError) Error() string {
	scope := ""
	if e.Result != nil {
		scope = e.Result.ScopeName
	}
	return fmt.Sprintf("workspace service provisioning failed at %s (scope %s): %v", e.Stage, scope, e.Cause)
}

// Unwrap exposes the underlying error for errors.Is and errors.As matching.
func (e *WorkspaceServiceProvisionError) Unwrap() error {
	return e.Cause
}

// Provision orchestrates the 4-step AIRS Workspace Service workflow:
//
//  1. Create a new IAM scope (or verify an existing scope when opts.ExistingScope is true).
//  2. Create the workspace via POST /airs/workspace/v1/workspaces (omitting x-tsg-id).
//     On an explicit 4xx rejection (excluding 408/425/429), a newly created scope is
//     cleaned up best-effort; ambiguous 5xx/transport failures and existing scopes are
//     always retained.
//  3. Bind resource_type "airs_workspace" and the workspace UUID to the scope, then
//     verify the binding is present on the scope.
//  4. When RoleAssignments are supplied, assign each principal/role on the scope PRN via
//     POST /iam/v1/access_policies, retaining all succeeded policy receipts on partial failure.
//
// Workspace Service does not support workspace deletion (DELETE returns HTTP 405). Once
// Stage 2 succeeds, both the workspace and its scope are retained in Result for recovery.
func (c *WorkspaceServiceClient) Provision(ctx context.Context, req WorkspaceServiceProvisionRequest, opts WorkspaceServiceProvisionOptions) (*WorkspaceServiceProvisionResult, error) {
	if strings.TrimSpace(req.Name) == "" {
		return nil, invalidInput("workspace name is required")
	}
	if c.scopes == nil {
		return nil, aisec.NewAISecSDKError("workspace provisioning requires an IAM scopes client", aisec.MissingVariableError)
	}
	if len(req.RoleAssignments) > 0 && c.accessPolicies == nil {
		return nil, aisec.NewAISecSDKError("access policy assignment requires an IAM access policies client", aisec.MissingVariableError)
	}

	scopeName := req.ScopeName
	if scopeName == "" {
		if opts.ExistingScope {
			return nil, invalidInput("existing scope requires ScopeName")
		}
		var err error
		scopeName, err = iam.GenerateWorkspaceScopeName(req.Name)
		if err != nil {
			return nil, err
		}
	}
	if err := iam.ValidateScopeName(scopeName); err != nil {
		return nil, err
	}
	if len(req.RoleAssignments) > 0 {
		if _, err := iam.ScopeResourcePRN(c.tsgID, scopeName); err != nil {
			return nil, err
		}
		for _, a := range req.RoleAssignments {
			if err := validateProvisionToken(a.Principal, "role assignment principal must be non-blank"); err != nil {
				return nil, err
			}
			if err := validateProvisionToken(a.Role, "role assignment role must be non-blank"); err != nil {
				return nil, err
			}
		}
	}

	result := &WorkspaceServiceProvisionResult{ScopeName: scopeName}
	fail := func(stage string, cause error) *WorkspaceServiceProvisionError {
		return &WorkspaceServiceProvisionError{Stage: stage, Result: result, Cause: cause}
	}

	// Stage 1: Create or verify existing IAM scope.
	if !opts.ExistingScope {
		desc, _ := req.Description.Get()
		scope, err := c.scopes.Create(ctx, iam.IAMScopeCreateInput{
			Name:        scopeName,
			Description: desc,
		})
		if err != nil {
			return result, fail(WorkspaceProvisionStageScopeCreate, err)
		}
		result.Scope = scope
		result.ScopeCreated = true
	} else {
		scope, err := c.scopes.Get(ctx, scopeName)
		if err != nil {
			return result, fail(WorkspaceProvisionStageScopeReuse, err)
		}
		result.Scope = scope
	}

	// Stage 2: Create workspace via Workspace Service.
	workspace, err := c.Create(ctx, WorkspaceServiceCreateRequest{
		Name:        req.Name,
		Description: req.Description,
		ScopeName:   scopeName,
	})
	if err != nil {
		failure := fail(WorkspaceProvisionStageWorkspaceCreate, err)
		var httpErr *aisec.AISecSDKError
		if result.ScopeCreated && errors.As(err, &httpErr) &&
			httpErr.StatusCode >= 400 && httpErr.StatusCode < 500 &&
			httpErr.StatusCode != 408 && httpErr.StatusCode != 425 && httpErr.StatusCode != 429 {
			failure.CleanupAttempted = true
			failure.CleanupError = c.scopes.Delete(ctx, scopeName)
			if failure.CleanupError == nil {
				result.Scope = nil
				result.ScopeDeleted = true
			}
		}
		return result, failure
	}
	result.Workspace = workspace

	// Stage 3: Bind airs_workspace + UUID and verify binding presence.
	boundScope, err := c.scopes.BindWorkspace(ctx, scopeName, workspace.ID)
	if err != nil {
		return result, fail(WorkspaceProvisionStageScopeBind, err)
	}
	if !scopeHasWorkspaceBinding(boundScope, scopeName, workspace.ID) {
		verifiedScope, verifyErr := c.scopes.Get(ctx, scopeName)
		if verifyErr != nil {
			return result, fail(WorkspaceProvisionStageScopeBindVerify, verifyErr)
		}
		if !scopeHasWorkspaceBinding(verifiedScope, scopeName, workspace.ID) {
			return result, fail(
				WorkspaceProvisionStageScopeBindVerify,
				aisec.NewAISecSDKError("workspace binding could not be verified on IAM scope", aisec.AISecSDKInternalError),
			)
		}
		boundScope = verifiedScope
	}
	result.Scope = boundScope

	// Stage 4: Optional IAM access policy assignments.
	for i, assignment := range req.RoleAssignments {
		policy, err := c.accessPolicies.AssignScope(ctx, iam.AssignScopeInput{
			Principal: assignment.Principal,
			Role:      assignment.Role,
			ScopeName: scopeName,
		})
		if err != nil {
			idx := i
			failure := fail(WorkspaceProvisionStageAccessPolicyAssign, err)
			failure.FailedAssignmentIndex = &idx
			return result, failure
		}
		result.AccessPolicies = append(result.AccessPolicies, *policy)
	}

	return result, nil
}

func scopeHasWorkspaceBinding(scope *iam.IAMScope, scopeName, workspaceUUID string) bool {
	if scope == nil || scope.Name != scopeName {
		return false
	}
	for _, r := range scope.Resources {
		if r.ResourceType == string(iam.ResourceTypeAIRSWorkspace) && r.ResourceID == workspaceUUID {
			return true
		}
	}
	return false
}

func validateProvisionToken(value, message string) error {
	if value == "" || strings.TrimSpace(value) != value {
		return invalidInput(message)
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return invalidInput(message)
		}
	}
	return nil
}
