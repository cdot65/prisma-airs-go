package aisec

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// ErrorType classifies SDK errors by origin.
type ErrorType int

const (
	// ServerSideError indicates a 5xx response from the AIRS API.
	ServerSideError ErrorType = iota
	// ClientSideError indicates a 4xx response or network failure.
	ClientSideError
	// UserRequestPayloadError indicates invalid user-supplied input.
	UserRequestPayloadError
	// MissingVariableError indicates a required configuration value is missing.
	MissingVariableError
	// AISecSDKInternalError indicates an internal SDK error.
	AISecSDKInternalError
	// OAuthError indicates an OAuth2 token fetch failure.
	OAuthError
)

var errorTypeStrings = [...]string{
	"AISEC_SERVER_SIDE_ERROR",
	"AISEC_CLIENT_SIDE_ERROR",
	"AISEC_USER_REQUEST_PAYLOAD_ERROR",
	"AISEC_MISSING_VARIABLE",
	"AISEC_SDK_ERROR",
	"AISEC_OAUTH_ERROR",
}

// String returns the string representation matching the TS SDK enum values.
func (e ErrorType) String() string {
	if int(e) < len(errorTypeStrings) {
		return errorTypeStrings[e]
	}
	return fmt.Sprintf("UNKNOWN_ERROR_TYPE(%d)", e)
}

// RemoteOutcome indicates whether a remote API operation may have been applied
// before a local error occurred.
type RemoteOutcome int

const (
	// RemoteOutcomeUnknown is the zero value: the request may have reached and
	// mutated the server (transport error after send, timeout, 5xx, 408/425/429,
	// or post-send decode failure). Callers must not assume the mutation did not happen.
	RemoteOutcomeUnknown RemoteOutcome = iota
	// RemoteOutcomeNotSent indicates failure before the API request was dispatched
	// (client-side validation, missing configuration, OAuth failure, or pre-send cancellation).
	RemoteOutcomeNotSent
	// RemoteOutcomeRejected indicates an explicit 4xx HTTP rejection (excluding
	// ambiguous 408/425/429) where the server refused the request without applying it.
	RemoteOutcomeRejected
)

var remoteOutcomeStrings = [...]string{
	"unknown",
	"not_sent",
	"rejected",
}

// String returns the canonical snake_case name of the RemoteOutcome.
func (o RemoteOutcome) String() string {
	if int(o) >= 0 && int(o) < len(remoteOutcomeStrings) {
		return remoteOutcomeStrings[o]
	}
	return fmt.Sprintf("unknown(%d)", int(o))
}

func defaultOutcomeForErrorType(et ErrorType) RemoteOutcome {
	switch et {
	case UserRequestPayloadError, MissingVariableError, OAuthError:
		return RemoteOutcomeNotSent
	default:
		return RemoteOutcomeUnknown
	}
}

func classifyHTTPOutcome(errorType ErrorType, statusCode int) RemoteOutcome {
	if errorType == OAuthError {
		return RemoteOutcomeNotSent
	}
	if statusCode >= 400 && statusCode < 500 &&
		statusCode != http.StatusRequestTimeout &&
		statusCode != http.StatusTooEarly &&
		statusCode != http.StatusTooManyRequests {
		return RemoteOutcomeRejected
	}
	return RemoteOutcomeUnknown
}

// ValidationDiagnostic describes a schema or payload contract failure without
// embedding raw caller-supplied or server-returned values.
type ValidationDiagnostic struct {
	Stage        string
	Path         string
	Reason       string
	ExpectedKind string
	ReceivedKind string
}

// Error implements the error interface using strictly value-free metadata.
func (d *ValidationDiagnostic) Error() string {
	if d == nil {
		return "validation failed"
	}
	var b strings.Builder
	b.WriteString("validation failed")
	if d.Stage != "" {
		b.WriteString(" [")
		b.WriteString(d.Stage)
		b.WriteString("]")
	}
	if d.Path != "" {
		b.WriteString(" at ")
		b.WriteString(d.Path)
	}
	if d.Reason != "" {
		b.WriteString(": ")
		b.WriteString(d.Reason)
	}
	if d.ExpectedKind != "" || d.ReceivedKind != "" {
		b.WriteString(" (")
		if d.ExpectedKind != "" {
			b.WriteString("expected ")
			b.WriteString(d.ExpectedKind)
		}
		if d.ReceivedKind != "" {
			if d.ExpectedKind != "" {
				b.WriteString(", ")
			}
			b.WriteString("got ")
			b.WriteString(d.ReceivedKind)
		}
		b.WriteString(")")
	}
	return b.String()
}

// ProblemFieldError describes a structured field-level issue inside ProblemDetails.
type ProblemFieldError struct {
	Property string `json:"property,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

// ProblemDetails captures structured RFC 7807 / SCM JSON error envelope metadata.
type ProblemDetails struct {
	Type     string              `json:"type,omitempty"`
	Title    string              `json:"title,omitempty"`
	Detail   string              `json:"detail,omitempty"`
	Status   int                 `json:"status,omitempty"`
	Instance string              `json:"instance,omitempty"`
	Code     string              `json:"code,omitempty"`
	Errors   []ProblemFieldError `json:"errors,omitempty"`
}

// AISecSDKError is the base error type for all SDK errors.
type AISecSDKError struct {
	ErrorType ErrorType
	Message   string
	Err       error // wrapped error for errors.Is/As support
	// StatusCode is the HTTP status of the failing response, or 0 when the
	// error did not originate from an HTTP response (validation, network, ...).
	// One exception: client-side lookups with no server endpoint (for example
	// Profiles.GetByID) report "not found" with 404 so errors.Is(err,
	// ErrNotFound) behaves identically for server and client-side misses; their
	// ErrorType remains ClientSideError.
	StatusCode int
	// RemoteOutcome classifies whether the remote operation was not sent,
	// explicitly rejected before side effects, or left in an unknown state.
	RemoteOutcome RemoteOutcome
	// ProblemDetails holds structured RFC 7807 / SCM error envelope fields when
	// the server returned a matching JSON error response.
	ProblemDetails *ProblemDetails
	// RequestID holds the correlation identifier extracted from standard response
	// headers (x-request-id, x-correlation-id, x-trace-id, or request-id).
	RequestID string
	// RetryAfter holds the server-supplied retry delay parsed from the Retry-After
	// header or structured JSON error body, when present.
	RetryAfter *time.Duration
	hasType    bool // distinguishes zero-value ErrorType from explicitly set
}

// WithRemoteOutcome sets RemoteOutcome on the error and returns it for chaining.
func (e *AISecSDKError) WithRemoteOutcome(outcome RemoteOutcome) *AISecSDKError {
	e.RemoteOutcome = outcome
	return e
}

// Error implements the error interface.
func (e *AISecSDKError) Error() string {
	if e.hasType {
		return e.ErrorType.String() + ":" + e.Message
	}
	return e.Message
}

// Sentinel errors matched by errors.Is against any *AISecSDKError carrying the
// corresponding HTTP status code.
var (
	ErrBadRequest   = errors.New("aisec: bad request (400)")
	ErrUnauthorized = errors.New("aisec: unauthorized (401)")
	ErrForbidden    = errors.New("aisec: forbidden (403)")
	ErrNotFound     = errors.New("aisec: not found (404)")
	ErrConflict     = errors.New("aisec: conflict (409)")
	ErrRateLimited  = errors.New("aisec: rate limited (429)")
)

var statusSentinels = map[int]error{
	http.StatusBadRequest:      ErrBadRequest,
	http.StatusUnauthorized:    ErrUnauthorized,
	http.StatusForbidden:       ErrForbidden,
	http.StatusNotFound:        ErrNotFound,
	http.StatusConflict:        ErrConflict,
	http.StatusTooManyRequests: ErrRateLimited,
}

// Is reports whether target is the sentinel for this error's HTTP status, so
// callers can write errors.Is(err, aisec.ErrNotFound).
func (e *AISecSDKError) Is(target error) bool {
	if e.StatusCode == 0 {
		return false
	}
	sentinel, ok := statusSentinels[e.StatusCode]
	return ok && sentinel == target
}

// NewHTTPError creates an SDK error for a failed HTTP response, recording the
// status code and RemoteOutcome so callers can branch safely on rejections vs ambiguity.
func NewHTTPError(message string, errorType ErrorType, statusCode int) *AISecSDKError {
	return &AISecSDKError{
		ErrorType:     errorType,
		Message:       message,
		StatusCode:    statusCode,
		RemoteOutcome: classifyHTTPOutcome(errorType, statusCode),
		hasType:       true,
	}
}

// IsNotFound reports whether err is (or wraps) an SDK error for HTTP 404, or
// one of the SDK's client-side "not found" lookups.
func IsNotFound(err error) bool {
	return errors.Is(err, ErrNotFound)
}

// Unwrap supports errors.Is and errors.As.
func (e *AISecSDKError) Unwrap() error {
	return e.Err
}

// NewAISecSDKError creates a new SDK error with the given message and type.
func NewAISecSDKError(message string, errorType ErrorType) *AISecSDKError {
	return &AISecSDKError{
		ErrorType:     errorType,
		Message:       message,
		RemoteOutcome: defaultOutcomeForErrorType(errorType),
		hasType:       true,
	}
}

// WrapError creates a new SDK error wrapping an existing error.
func WrapError(message string, errorType ErrorType, err error) *AISecSDKError {
	return &AISecSDKError{
		ErrorType:     errorType,
		Message:       message,
		Err:           err,
		RemoteOutcome: defaultOutcomeForErrorType(errorType),
		hasType:       true,
	}
}
