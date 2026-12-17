package iam

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/cdot65/prisma-airs-go/aisec"
	"github.com/cdot65/prisma-airs-go/aisec/internal"
)

// AccessPolicy represents an SCM IAM access policy binding a principal and role to a resource PRN.
type AccessPolicy struct {
	ID                   string                     `json:"id,omitempty"`
	Role                 string                     `json:"role,omitempty"`
	Principal            string                     `json:"principal,omitempty"`
	Resource             string                     `json:"resource,omitempty"`
	PrincipalType        *string                    `json:"principal_type,omitempty"`
	PrincipalDisplayName *string                    `json:"principal_display_name,omitempty"`
	AdditionalFields     map[string]json.RawMessage `json:"-"`
}

// AccessPolicyCreateRequest assigns Role to Principal on Resource (a tenant or scope PRN).
type AccessPolicyCreateRequest struct {
	Principal        string                     `json:"principal"`
	Role             string                     `json:"role"`
	Resource         string                     `json:"resource"`
	AdditionalFields map[string]json.RawMessage `json:"-"`
}

// AccessPolicyListOptions optionally filters GET /access_policies by role and/or principal.
type AccessPolicyListOptions struct {
	Role      string
	Principal string
}

// AccessPolicyListResponse preserves the collection envelope returned by GET /access_policies.
type AccessPolicyListResponse struct {
	Count            int                        `json:"count,omitempty"`
	Items            []AccessPolicy             `json:"items"`
	AdditionalFields map[string]json.RawMessage `json:"-"`
}

// AssignScopeInput configures assigning Role to Principal on ScopeName within the client's TSG.
type AssignScopeInput struct {
	Principal string
	Role      string
	ScopeName string
}

// AccessPoliciesClient manages SCM IAM access policies (/iam/v1/access_policies).
type AccessPoliciesClient struct {
	cfg *internal.OAuthServiceConfig
}

var (
	accessPolicyKnownKeys       = []string{"id", "role", "principal", "resource", "principal_type", "principal_display_name"}
	accessPolicyCreateKnownKeys = []string{"principal", "role", "resource"}
	accessPolicyListKnownKeys   = []string{"count", "items"}
)

func (req AccessPolicyCreateRequest) validate() error {
	if err := validateNonBlankToken(req.Principal, "principal must be a non-blank token"); err != nil {
		return err
	}
	if err := validateNonBlankToken(req.Role, "role must be a non-blank token"); err != nil {
		return err
	}
	if err := validateNonBlankToken(req.Resource, "resource must be a non-blank token"); err != nil {
		return err
	}
	for k := range req.AdditionalFields {
		for _, known := range accessPolicyCreateKnownKeys {
			if k == known {
				return invalidInput("additional field collides with a known access policy field")
			}
		}
	}
	return nil
}

// List reads access policies (GET /access_policies), optionally filtered by role and/or principal.
func (c *AccessPoliciesClient) List(ctx context.Context, opts AccessPolicyListOptions) (*AccessPolicyListResponse, error) {
	params := map[string]string{}
	if opts.Role != "" {
		if err := validateNonBlankToken(opts.Role, "role filter must be a non-blank token"); err != nil {
			return nil, err
		}
		params["role"] = opts.Role
	}
	if opts.Principal != "" {
		if err := validateNonBlankToken(opts.Principal, "principal filter must be a non-blank token"); err != nil {
			return nil, err
		}
		params["principal"] = opts.Principal
	}
	resp, err := internal.DoMgmtRequest[AccessPolicyListResponse](ctx, c.cfg, internal.MgmtRequestOptions{
		Method: http.MethodGet,
		Path:   aisec.IAMAccessPoliciesPath,
		Params: params,
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// Get fetches a single access policy by identifier (GET /access_policies/{id}).
func (c *AccessPoliciesClient) Get(ctx context.Context, policyID string) (*AccessPolicy, error) {
	if err := ValidateAccessPolicyID(policyID); err != nil {
		return nil, err
	}
	resp, err := internal.DoMgmtRequest[AccessPolicy](ctx, c.cfg, internal.MgmtRequestOptions{
		Method: http.MethodGet,
		Path:   aisec.IAMAccessPoliciesPath + "/" + internal.PathSeg(policyID),
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// Create assigns an access policy (POST /access_policies) with automatic retries disabled.
func (c *AccessPoliciesClient) Create(ctx context.Context, req AccessPolicyCreateRequest) (*AccessPolicy, error) {
	if err := req.validate(); err != nil {
		return nil, err
	}
	cfg := *c.cfg
	cfg.NumRetries = 0
	resp, err := internal.DoMgmtRequest[AccessPolicy](ctx, &cfg, internal.MgmtRequestOptions{
		Method: http.MethodPost,
		Path:   aisec.IAMAccessPoliciesPath,
		Body:   req,
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// AssignScope constructs the scope PRN (prn:<tsgID>::::<scopeName>) for the client's
// configured TSG and creates the access policy via POST /access_policies.
func (c *AccessPoliciesClient) AssignScope(ctx context.Context, input AssignScopeInput) (*AccessPolicy, error) {
	resource, err := ScopeResourcePRN(c.cfg.TsgID, input.ScopeName)
	if err != nil {
		return nil, err
	}
	return c.Create(ctx, AccessPolicyCreateRequest{
		Principal: input.Principal,
		Role:      input.Role,
		Resource:  resource,
	})
}

// Delete removes an access policy by identifier (DELETE /access_policies/{id})
// with automatic retries disabled.
func (c *AccessPoliciesClient) Delete(ctx context.Context, policyID string) error {
	if err := ValidateAccessPolicyID(policyID); err != nil {
		return err
	}
	cfg := *c.cfg
	cfg.NumRetries = 0
	_, err := internal.DoMgmtRequest[any](ctx, &cfg, internal.MgmtRequestOptions{
		Method:         http.MethodDelete,
		Path:           aisec.IAMAccessPoliciesPath + "/" + internal.PathSeg(policyID),
		ResponsePolicy: internal.AllowEmptyJSON,
	})
	return err
}

// MarshalJSON encodes AccessPolicy alongside unknown AdditionalFields.
func (x AccessPolicy) MarshalJSON() ([]byte, error) {
	type plain AccessPolicy
	return marshalExtra(plain(x), x.AdditionalFields, accessPolicyKnownKeys)
}

// UnmarshalJSON decodes AccessPolicy and retains unknown keys in AdditionalFields.
func (x *AccessPolicy) UnmarshalJSON(data []byte) error {
	type plain AccessPolicy
	var value plain
	extra, err := unmarshalExtra(data, &value, accessPolicyKnownKeys)
	if err != nil {
		return err
	}
	value.AdditionalFields = extra
	*x = AccessPolicy(value)
	return nil
}

// MarshalJSON encodes AccessPolicyCreateRequest alongside forward-compatible AdditionalFields.
func (x AccessPolicyCreateRequest) MarshalJSON() ([]byte, error) {
	type plain AccessPolicyCreateRequest
	return marshalExtra(plain(x), x.AdditionalFields, accessPolicyCreateKnownKeys)
}

// UnmarshalJSON decodes AccessPolicyCreateRequest and retains unknown keys in AdditionalFields.
func (x *AccessPolicyCreateRequest) UnmarshalJSON(data []byte) error {
	type plain AccessPolicyCreateRequest
	var value plain
	extra, err := unmarshalExtra(data, &value, accessPolicyCreateKnownKeys)
	if err != nil {
		return err
	}
	value.AdditionalFields = extra
	*x = AccessPolicyCreateRequest(value)
	return nil
}

// MarshalJSON encodes AccessPolicyListResponse alongside unknown AdditionalFields.
func (x AccessPolicyListResponse) MarshalJSON() ([]byte, error) {
	type plain AccessPolicyListResponse
	return marshalExtra(plain(x), x.AdditionalFields, accessPolicyListKnownKeys)
}

// UnmarshalJSON decodes AccessPolicyListResponse and retains unknown keys in AdditionalFields.
func (x *AccessPolicyListResponse) UnmarshalJSON(data []byte) error {
	type plain AccessPolicyListResponse
	var value plain
	extra, err := unmarshalExtra(data, &value, accessPolicyListKnownKeys)
	if err != nil {
		return err
	}
	value.AdditionalFields = extra
	*x = AccessPolicyListResponse(value)
	return nil
}
