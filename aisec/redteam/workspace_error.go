package redteam

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/cdot65/prisma-airs-go/aisec"
)

// Allowlisted Red Team workspace scope error codes.
const (
	WorkspaceScopeCodeMissingHeader = "missing_scope_header"
	WorkspaceScopeCodeMissingAccess = "missing_scope_access"
	WorkspaceScopeCodeInvalidHeader = "invalid_scope_header"
)

// WorkspaceScopeError is returned when the Red Team service rejects a request
// due to a missing, invalid, or unauthorized x-workspace-id scope header.
//
// Only allowlisted error codes are retained; raw response bodies and private
// upstream error messages are never exposed in Error() or the wrapped error.
// Use Unwrap() (via errors.As / errors.Is) to match *aisec.AISecSDKError and
// HTTP status sentinels such as aisec.ErrForbidden or aisec.ErrBadRequest.
type WorkspaceScopeError struct {
	StatusCode  int
	Code        string
	WorkspaceID string
	Message     string
	Err         *aisec.AISecSDKError
}

// Error implements error without echoing raw upstream response bodies.
func (e *WorkspaceScopeError) Error() string {
	return fmt.Sprintf("red team workspace scope error (HTTP %d, code %s): %s", e.StatusCode, e.Code, e.Message)
}

// Unwrap returns the wrapped *aisec.AISecSDKError so callers can use errors.As
// and errors.Is (e.g. aisec.ErrForbidden, aisec.ErrBadRequest).
func (e *WorkspaceScopeError) Unwrap() error {
	return e.Err
}

// IsMissingScopeHeader reports whether the service rejected the request because
// no x-workspace-id header was supplied and no default workspace was usable.
func (e *WorkspaceScopeError) IsMissingScopeHeader() bool {
	return e != nil && e.Code == WorkspaceScopeCodeMissingHeader
}

// IsMissingScopeAccess reports whether the caller lacks access to the selected workspace.
func (e *WorkspaceScopeError) IsMissingScopeAccess() bool {
	return e != nil && e.Code == WorkspaceScopeCodeMissingAccess
}

// WorkspaceScopeErrorFrom extracts a *WorkspaceScopeError from err if present.
func WorkspaceScopeErrorFrom(err error) (*WorkspaceScopeError, bool) {
	var wsErr *WorkspaceScopeError
	if errors.As(err, &wsErr) {
		return wsErr, true
	}
	return nil, false
}

const maxRedTeamWorkspaceIDLen = 256

// validateWorkspaceID enforces that id is a non-empty visible-ASCII token of at
// most 256 bytes, matching scm-sdk-rs Red Team header validation.
func validateWorkspaceID(id string) error {
	if len(id) == 0 || len(id) > maxRedTeamWorkspaceIDLen {
		return aisec.NewAISecSDKError("workspace ID must be between 1 and 256 visible ASCII characters", aisec.UserRequestPayloadError)
	}
	for i := 0; i < len(id); i++ {
		if id[i] < 0x21 || id[i] > 0x7e {
			return aisec.NewAISecSDKError("workspace ID must contain only visible ASCII characters without whitespace or control characters", aisec.UserRequestPayloadError)
		}
	}
	return nil
}

func decodeWorkspaceScopeError(status int, body []byte, baseErr *aisec.AISecSDKError) error {
	if status != http.StatusForbidden && status != http.StatusBadRequest {
		return nil
	}
	var payload struct {
		Code        string `json:"code"`
		WorkspaceID string `json:"workspace_id"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil
	}

	var safeMsg string
	switch status {
	case http.StatusForbidden:
		switch payload.Code {
		case WorkspaceScopeCodeMissingHeader:
			safeMsg = "missing x-workspace-id scope header"
		case WorkspaceScopeCodeMissingAccess:
			safeMsg = "caller lacks access to the selected workspace"
		default:
			return nil
		}
	case http.StatusBadRequest:
		switch payload.Code {
		case WorkspaceScopeCodeMissingHeader:
			safeMsg = "missing x-workspace-id scope header"
		case WorkspaceScopeCodeInvalidHeader:
			safeMsg = "invalid x-workspace-id scope header"
		default:
			return nil
		}
	default:
		return nil
	}

	var wsID string
	if payload.WorkspaceID != "" && validateWorkspaceID(payload.WorkspaceID) == nil {
		wsID = payload.WorkspaceID
	}

	sanitized := aisec.NewHTTPError(safeMsg, baseErr.ErrorType, status)
	return &WorkspaceScopeError{
		StatusCode:  status,
		Code:        payload.Code,
		WorkspaceID: wsID,
		Message:     safeMsg,
		Err:         sanitized,
	}
}
