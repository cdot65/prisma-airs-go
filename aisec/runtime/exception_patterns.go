package runtime

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/cdot65/prisma-airs-go/aisec"
	"github.com/cdot65/prisma-airs-go/aisec/internal"
)

// CreateExceptionPatternRequest configures POST /v1/mgmt/exceptionpattern.
type CreateExceptionPatternRequest struct {
	Label            string                     `json:"label"`
	Pattern          string                     `json:"pattern"`
	Description      string                     `json:"description,omitempty"`
	MatchType        string                     `json:"match_type"`
	PerformedBy      string                     `json:"performed_by,omitempty"`
	AdditionalFields map[string]json.RawMessage `json:"-"`
}

// ExceptionPattern represents an AIRS Runtime management exception pattern record.
type ExceptionPattern struct {
	PatternID        string                     `json:"pattern_id,omitempty"`
	Label            string                     `json:"label,omitempty"`
	Pattern          string                     `json:"pattern,omitempty"`
	Description      *string                    `json:"description,omitempty"`
	MatchType        string                     `json:"match_type,omitempty"`
	CreatedBy        *string                    `json:"created_by,omitempty"`
	CreatedTs        *string                    `json:"created_ts,omitempty"`
	UpdatedBy        *string                    `json:"updated_by,omitempty"`
	LastModifiedTs   *string                    `json:"last_modified_ts,omitempty"`
	UsedBy           []json.RawMessage          `json:"used_by,omitempty"`
	UsedByProfiles   *int                       `json:"used_by_profiles,omitempty"`
	AdditionalFields map[string]json.RawMessage `json:"-"`
}

// ExceptionPatternsClient manages workspace-scoped exception patterns (/v1/mgmt/exceptionpattern).
type ExceptionPatternsClient struct {
	svcCfg *internal.OAuthServiceConfig
}

var (
	exceptionPatternCreateKnownKeys = []string{"label", "pattern", "description", "match_type", "performed_by"}
	exceptionPatternKnownKeys       = []string{
		"pattern_id", "label", "pattern", "description", "match_type",
		"created_by", "created_ts", "updated_by", "last_modified_ts",
		"used_by", "used_by_profiles",
	}
)

func (r CreateExceptionPatternRequest) validate() error {
	if strings.TrimSpace(r.Label) == "" {
		return aisec.NewAISecSDKError("exception pattern label is required", aisec.UserRequestPayloadError)
	}
	if strings.TrimSpace(r.Pattern) == "" {
		return aisec.NewAISecSDKError("exception pattern value is required", aisec.UserRequestPayloadError)
	}
	if strings.TrimSpace(r.MatchType) == "" {
		return aisec.NewAISecSDKError("exception pattern match_type is required", aisec.UserRequestPayloadError)
	}
	if r.PerformedBy != "" && strings.TrimSpace(r.PerformedBy) == "" {
		return aisec.NewAISecSDKError("exception pattern performed_by must not be whitespace-only", aisec.UserRequestPayloadError)
	}
	for k := range r.AdditionalFields {
		for _, known := range exceptionPatternCreateKnownKeys {
			if k == known {
				return aisec.NewAISecSDKError("additional field collides with a known exception pattern field", aisec.UserRequestPayloadError)
			}
		}
	}
	return nil
}

// Create creates a new exception pattern (POST /v1/mgmt/exceptionpattern) in the active workspace.
// This mutation is never automatically replayed.
func (c *ExceptionPatternsClient) Create(ctx context.Context, req CreateExceptionPatternRequest) (*ExceptionPattern, error) {
	if err := req.validate(); err != nil {
		return nil, err
	}
	resp, err := internal.DoMgmtRequest[ExceptionPattern](ctx, c.svcCfg, internal.MgmtRequestOptions{
		Method: http.MethodPost,
		Path:   aisec.MgmtExceptionPatternPath,
		Body:   req,
	})
	if err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// MarshalJSON encodes CreateExceptionPatternRequest alongside forward-compatible AdditionalFields.
func (x CreateExceptionPatternRequest) MarshalJSON() ([]byte, error) {
	type plain CreateExceptionPatternRequest
	return marshalRuntimeExtra(plain(x), x.AdditionalFields, exceptionPatternCreateKnownKeys)
}

// UnmarshalJSON decodes CreateExceptionPatternRequest while retaining unknown keys.
func (x *CreateExceptionPatternRequest) UnmarshalJSON(data []byte) error {
	type plain CreateExceptionPatternRequest
	var value plain
	extra, err := unmarshalRuntimeExtra(data, &value, exceptionPatternCreateKnownKeys)
	if err != nil {
		return err
	}
	value.AdditionalFields = extra
	*x = CreateExceptionPatternRequest(value)
	return nil
}

// MarshalJSON encodes ExceptionPattern alongside unknown AdditionalFields.
func (x ExceptionPattern) MarshalJSON() ([]byte, error) {
	type plain ExceptionPattern
	return marshalRuntimeExtra(plain(x), x.AdditionalFields, exceptionPatternKnownKeys)
}

// UnmarshalJSON decodes ExceptionPattern while retaining unknown keys.
func (x *ExceptionPattern) UnmarshalJSON(data []byte) error {
	type plain ExceptionPattern
	var value plain
	extra, err := unmarshalRuntimeExtra(data, &value, exceptionPatternKnownKeys)
	if err != nil {
		return err
	}
	value.AdditionalFields = extra
	*x = ExceptionPattern(value)
	return nil
}

func marshalRuntimeExtra(value any, extra map[string]json.RawMessage, keys []string) ([]byte, error) {
	base, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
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

func unmarshalRuntimeExtra(data []byte, value any, keys []string) (map[string]json.RawMessage, error) {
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
