package gateway

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"unicode/utf8"

	"github.com/cdot65/prisma-airs-go/aisec"
	"github.com/cdot65/prisma-airs-go/aisec/internal"
)

// EgressAllowlistListOptions filters and paginates GET /egress-allowlist on the admin plane.
// Nil fields are omitted from the query string.
type EgressAllowlistListOptions struct {
	Search      *string `json:"search,omitempty"`
	CurrentPage *int64  `json:"current_page,omitempty"`
	PageSize    *int64  `json:"page_size,omitempty"`
}

// EgressAllowlistEntry represents an organisation-wide allowed egress domain.
type EgressAllowlistEntry struct {
	ID               string                     `json:"id,omitempty"`
	OrganisationID   string                     `json:"organisation_id,omitempty"`
	Domain           string                     `json:"domain,omitempty"`
	Description      *string                    `json:"description,omitempty"`
	Status           string                     `json:"status,omitempty"`
	CreatedBy        string                     `json:"created_by,omitempty"`
	CreatedAt        string                     `json:"created_at,omitempty"`
	LastUpdatedAt    string                     `json:"last_updated_at,omitempty"`
	Object           string                     `json:"object,omitempty"`
	AdditionalFields map[string]json.RawMessage `json:"-"`
}

// ListEgressAllowlistResponse is returned by GET /egress-allowlist.
type ListEgressAllowlistResponse struct {
	Object           string                     `json:"object,omitempty"`
	Total            int64                      `json:"total,omitempty"`
	Data             []EgressAllowlistEntry     `json:"data,omitempty"`
	AdditionalFields map[string]json.RawMessage `json:"-"`
}

// CreateEgressAllowlistRequest adds a domain to the organisation egress allowlist.
type CreateEgressAllowlistRequest struct {
	Domain           string                     `json:"domain"`
	Description      aisec.Optional[string]     `json:"description,omitempty"`
	AdditionalFields map[string]json.RawMessage `json:"-"`
}

// CreateEgressAllowlistEntryResponse is returned by POST /egress-allowlist.
type CreateEgressAllowlistEntryResponse struct {
	ID               string                     `json:"id,omitempty"`
	Domain           string                     `json:"domain,omitempty"`
	Object           string                     `json:"object,omitempty"`
	AdditionalFields map[string]json.RawMessage `json:"-"`
}

// UpdateEgressAllowlistRequest modifies an egress allowlist entry's domain or description.
// At least one of Domain or Description must be supplied; pass `aisec.Null[string]()` for
// Description to clear it.
type UpdateEgressAllowlistRequest struct {
	Domain           aisec.Optional[string]     `json:"domain,omitempty"`
	Description      aisec.Optional[string]     `json:"description,omitempty"`
	AdditionalFields map[string]json.RawMessage `json:"-"`
}

// EgressAllowlistClient manages the organisation-wide egress domain allowlist
// (/egress-allowlist) on the AI Gateway admin plane. It is never workspace-scoped.
type EgressAllowlistClient struct {
	cfg *internal.OAuthServiceConfig
}

var (
	egressEntryKnownKeys      = []string{"id", "organisation_id", "domain", "description", "status", "created_by", "created_at", "last_updated_at", "object"}
	egressListRespKnownKeys   = []string{"object", "total", "data"}
	egressCreateReqKnownKeys  = []string{"domain", "description"}
	egressCreateRespKnownKeys = []string{"id", "domain", "object"}
	egressUpdateReqKnownKeys  = []string{"domain", "description"}
)

const (
	maxEgressDomainRunes      = 255
	maxEgressDescriptionRunes = 500
	maxEgressPageSize         = 100
)

func validateEgressDomain(domain string) error {
	n := utf8.RuneCountInString(domain)
	if n < 1 || n > maxEgressDomainRunes {
		return invalidInput("egress allowlist domain must be between 1 and 255 characters")
	}
	return nil
}

func validateEgressDescription(desc aisec.Optional[string]) error {
	if v, ok := desc.Get(); ok {
		if utf8.RuneCountInString(v) > maxEgressDescriptionRunes {
			return invalidInput("egress allowlist description must be at most 500 characters")
		}
	}
	return nil
}

// List lists organisation egress allowlist entries (GET /egress-allowlist).
func (c *EgressAllowlistClient) List(ctx context.Context, opts EgressAllowlistListOptions) (*ListEgressAllowlistResponse, error) {
	params := map[string]string{}
	if opts.Search != nil {
		n := utf8.RuneCountInString(*opts.Search)
		if n < 1 || n > maxEgressDomainRunes {
			return nil, invalidInput("egress allowlist search must be between 1 and 255 characters")
		}
		params["search"] = *opts.Search
	}
	if opts.CurrentPage != nil {
		if *opts.CurrentPage < 0 {
			return nil, invalidInput("egress allowlist current_page must be non-negative")
		}
		params["current_page"] = strconv.FormatInt(*opts.CurrentPage, 10)
	}
	if opts.PageSize != nil {
		if *opts.PageSize < 1 || *opts.PageSize > maxEgressPageSize {
			return nil, invalidInput("egress allowlist page_size must be between 1 and 100")
		}
		params["page_size"] = strconv.FormatInt(*opts.PageSize, 10)
	}
	resp, err := internal.DoMgmtRequest[ListEgressAllowlistResponse](ctx, c.cfg, internal.MgmtRequestOptions{
		Method: http.MethodGet,
		Path:   aisec.GatewayEgressAllowlistPath,
		Params: params,
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// Create adds a domain to the egress allowlist (POST /egress-allowlist).
func (c *EgressAllowlistClient) Create(ctx context.Context, req CreateEgressAllowlistRequest) (*CreateEgressAllowlistEntryResponse, error) {
	if err := validateEgressDomain(req.Domain); err != nil {
		return nil, err
	}
	if err := validateEgressDescription(req.Description); err != nil {
		return nil, err
	}
	if err := checkNoCollision(req.AdditionalFields, egressCreateReqKnownKeys); err != nil {
		return nil, err
	}
	resp, err := internal.DoMgmtRequest[CreateEgressAllowlistEntryResponse](ctx, c.cfg, internal.MgmtRequestOptions{
		Method: http.MethodPost,
		Path:   aisec.GatewayEgressAllowlistPath,
		Body:   req,
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// Get fetches a single egress allowlist entry by UUID (GET /egress-allowlist/{id}).
func (c *EgressAllowlistClient) Get(ctx context.Context, id string) (*EgressAllowlistEntry, error) {
	if !aisec.IsValidUUID(id) {
		return nil, invalidInput("egress allowlist ID must be a valid UUID")
	}
	resp, err := internal.DoMgmtRequest[EgressAllowlistEntry](ctx, c.cfg, internal.MgmtRequestOptions{
		Method: http.MethodGet,
		Path:   aisec.GatewayEgressAllowlistPath + "/" + seg(id),
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// Update updates an egress allowlist entry's domain or description (PUT /egress-allowlist/{id}).
func (c *EgressAllowlistClient) Update(ctx context.Context, id string, req UpdateEgressAllowlistRequest) (map[string]any, error) {
	if !aisec.IsValidUUID(id) {
		return nil, invalidInput("egress allowlist ID must be a valid UUID")
	}
	if !req.Domain.IsSet() && !req.Description.IsSet() {
		return nil, invalidInput("at least one of domain or description must be supplied")
	}
	if req.Domain.IsSet() {
		if req.Domain.IsNull() {
			return nil, invalidInput("egress allowlist domain cannot be null")
		}
		if d, ok := req.Domain.Get(); ok {
			if err := validateEgressDomain(d); err != nil {
				return nil, err
			}
		}
	}
	if err := validateEgressDescription(req.Description); err != nil {
		return nil, err
	}
	if err := checkNoCollision(req.AdditionalFields, egressUpdateReqKnownKeys); err != nil {
		return nil, err
	}
	resp, err := internal.DoMgmtRequest[map[string]any](ctx, c.cfg, internal.MgmtRequestOptions{
		Method:         http.MethodPut,
		Path:           aisec.GatewayEgressAllowlistPath + "/" + seg(id),
		Body:           req,
		ResponsePolicy: internal.AllowEmptyJSON,
	})
	if err != nil {
		return nil, err
	}
	return resp.Data, nil
}

// Delete removes an egress allowlist entry by UUID (DELETE /egress-allowlist/{id}).
func (c *EgressAllowlistClient) Delete(ctx context.Context, id string) (map[string]any, error) {
	if !aisec.IsValidUUID(id) {
		return nil, invalidInput("egress allowlist ID must be a valid UUID")
	}
	resp, err := internal.DoMgmtRequest[map[string]any](ctx, c.cfg, internal.MgmtRequestOptions{
		Method:         http.MethodDelete,
		Path:           aisec.GatewayEgressAllowlistPath + "/" + seg(id),
		ResponsePolicy: internal.AllowEmptyJSON,
	})
	if err != nil {
		return nil, err
	}
	return resp.Data, nil
}

// MarshalJSON encodes EgressAllowlistEntry alongside unknown AdditionalFields.
func (x EgressAllowlistEntry) MarshalJSON() ([]byte, error) {
	type plain EgressAllowlistEntry
	return marshalExtraFields(plain(x), x.AdditionalFields, egressEntryKnownKeys)
}

// UnmarshalJSON decodes EgressAllowlistEntry while retaining unknown keys in AdditionalFields.
func (x *EgressAllowlistEntry) UnmarshalJSON(data []byte) error {
	type plain EgressAllowlistEntry
	var value plain
	extra, err := unmarshalExtraFields(data, &value, egressEntryKnownKeys)
	if err != nil {
		return err
	}
	value.AdditionalFields = extra
	*x = EgressAllowlistEntry(value)
	return nil
}

// MarshalJSON encodes ListEgressAllowlistResponse alongside unknown AdditionalFields.
func (x ListEgressAllowlistResponse) MarshalJSON() ([]byte, error) {
	type plain ListEgressAllowlistResponse
	return marshalExtraFields(plain(x), x.AdditionalFields, egressListRespKnownKeys)
}

// UnmarshalJSON decodes ListEgressAllowlistResponse while retaining unknown keys in AdditionalFields.
func (x *ListEgressAllowlistResponse) UnmarshalJSON(data []byte) error {
	type plain ListEgressAllowlistResponse
	var value plain
	extra, err := unmarshalExtraFields(data, &value, egressListRespKnownKeys)
	if err != nil {
		return err
	}
	value.AdditionalFields = extra
	*x = ListEgressAllowlistResponse(value)
	return nil
}

// MarshalJSON encodes CreateEgressAllowlistRequest, omitting unset Description while
// preserving explicit null or string values and AdditionalFields.
func (x CreateEgressAllowlistRequest) MarshalJSON() ([]byte, error) {
	type plain CreateEgressAllowlistRequest
	base, err := internal.MarshalOptionalFields(plain(x))
	if err != nil {
		return nil, err
	}
	return mergeExtraRaw(base, x.AdditionalFields, egressCreateReqKnownKeys)
}

// UnmarshalJSON decodes CreateEgressAllowlistRequest while retaining unknown keys.
func (x *CreateEgressAllowlistRequest) UnmarshalJSON(data []byte) error {
	type plain CreateEgressAllowlistRequest
	var value plain
	extra, err := unmarshalExtraFields(data, &value, egressCreateReqKnownKeys)
	if err != nil {
		return err
	}
	value.AdditionalFields = extra
	*x = CreateEgressAllowlistRequest(value)
	return nil
}

// MarshalJSON encodes CreateEgressAllowlistEntryResponse alongside unknown AdditionalFields.
func (x CreateEgressAllowlistEntryResponse) MarshalJSON() ([]byte, error) {
	type plain CreateEgressAllowlistEntryResponse
	return marshalExtraFields(plain(x), x.AdditionalFields, egressCreateRespKnownKeys)
}

// UnmarshalJSON decodes CreateEgressAllowlistEntryResponse while retaining unknown keys.
func (x *CreateEgressAllowlistEntryResponse) UnmarshalJSON(data []byte) error {
	type plain CreateEgressAllowlistEntryResponse
	var value plain
	extra, err := unmarshalExtraFields(data, &value, egressCreateRespKnownKeys)
	if err != nil {
		return err
	}
	value.AdditionalFields = extra
	*x = CreateEgressAllowlistEntryResponse(value)
	return nil
}

// MarshalJSON encodes UpdateEgressAllowlistRequest, omitting unset fields while
// preserving explicit null values (such as clearing Description) and AdditionalFields.
func (x UpdateEgressAllowlistRequest) MarshalJSON() ([]byte, error) {
	type plain UpdateEgressAllowlistRequest
	base, err := internal.MarshalOptionalFields(plain(x))
	if err != nil {
		return nil, err
	}
	return mergeExtraRaw(base, x.AdditionalFields, egressUpdateReqKnownKeys)
}

// UnmarshalJSON decodes UpdateEgressAllowlistRequest while retaining unknown keys.
func (x *UpdateEgressAllowlistRequest) UnmarshalJSON(data []byte) error {
	type plain UpdateEgressAllowlistRequest
	var value plain
	extra, err := unmarshalExtraFields(data, &value, egressUpdateReqKnownKeys)
	if err != nil {
		return err
	}
	value.AdditionalFields = extra
	*x = UpdateEgressAllowlistRequest(value)
	return nil
}
