package internal

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/rand"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/cdot65/prisma-airs-go/aisec"
)

// BackoffDelay calculates exponential backoff with full jitter for the given attempt.
// Returns delay in milliseconds in [0, 2^attempt * 1000].
func BackoffDelay(attempt int) int {
	maxDelay := int(math.Pow(2, float64(attempt))) * 1000
	return rand.Intn(maxDelay + 1)
}

// IsRetryableStatus returns true if the HTTP status code should trigger a retry.
func IsRetryableStatus(status int) bool {
	for _, code := range aisec.HTTPForceRetryStatusCodes {
		if status == code {
			return true
		}
	}
	return false
}

// ClassifyErrorType classifies an HTTP status code as server-side or client-side.
func ClassifyErrorType(status int) aisec.ErrorType {
	if status >= 500 {
		return aisec.ServerSideError
	}
	return aisec.ClientSideError
}

const maxExtractedErrorMessageLen = 512

func boundString(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}

// ExtractErrorMessage extracts a bounded, sanitized human-readable message from an
// API error response body. Arbitrary non-JSON bodies (HTML proxy pages, plaintext
// traces, echoed payloads) are never copied verbatim into the error message.
func ExtractErrorMessage(body string, status int) string {
	return ExtractErrorMessageWithContentType(body, status, "")
}

// ExtractErrorMessageWithContentType extracts a sanitized error message from an API
// error body and includes a parsed media-type summary when the body is non-JSON.
func ExtractErrorMessageWithContentType(body string, status int, contentType string) string {
	if strings.TrimSpace(body) == "" {
		return fmt.Sprintf("API error %d", status)
	}

	var payload any
	if err := json.Unmarshal([]byte(body), &payload); err != nil {
		if contentType != "" {
			if mediaType, _, parseErr := mime.ParseMediaType(contentType); parseErr == nil && mediaType != "" {
				return fmt.Sprintf("API error %d (non-JSON response, content-type: %s)", status, mediaType)
			}
		}
		return fmt.Sprintf("API error %d (non-JSON response)", status)
	}

	var msg string
	switch value := payload.(type) {
	case string:
		msg = validationMessage(value)
	case []any:
		msg = firstValidationError(value)
	case map[string]any:
		msg = objectErrorMessage(value)
	}
	if msg == "" {
		return fmt.Sprintf("API error %d", status)
	}
	return msg
}

func objectErrorMessage(parsed map[string]any) string {
	if msg, ok := parsed["error_message"].(string); ok && msg != "" {
		return boundString(msg, maxExtractedErrorMessageLen)
	}
	if msg, ok := parsed["message"].(string); ok && msg != "" {
		return boundString(msg, maxExtractedErrorMessageLen)
	}
	if errObj, ok := parsed["error"].(map[string]any); ok {
		if msg, ok := errObj["message"].(string); ok && msg != "" {
			return boundString(msg, maxExtractedErrorMessageLen)
		}
	}
	// SCM Gateway errors wrap the reason in a data envelope.
	if data, ok := parsed["data"].(map[string]any); ok {
		if message, ok := data["message"].(string); ok && message != "" {
			return boundString(message, maxExtractedErrorMessageLen)
		}
	}
	// RFC 7807 Problem Details fields.
	if detail, ok := parsed["detail"].(string); ok && detail != "" {
		return boundString(detail, maxExtractedErrorMessageLen)
	}
	if msg, ok := parsed["errorMessage"].(string); ok {
		if text := validationMessage(msg); text != "" {
			return text
		}
	}
	if items, ok := parsed["errors"].([]any); ok {
		if text := firstValidationError(items); text != "" {
			return text
		}
	}
	if title, ok := parsed["title"].(string); ok && title != "" {
		return boundString(title, maxExtractedErrorMessageLen)
	}
	return ""
}

// A JSON string can itself contain a proxy page or a stack trace. Only
// surface single-line messages, never the original response or input fields.
func validationMessage(msg string) string {
	msg = strings.TrimSpace(msg)
	if strings.HasPrefix(msg, "<") || strings.IndexFunc(msg, unicode.IsControl) >= 0 {
		return ""
	}
	return strings.ToValidUTF8(boundString(msg, maxExtractedErrorMessageLen), "")
}

// Keep the first usable reason from a validation array. Other fields can
// contain the request payload, so do not stringify whole error objects.
func firstValidationError(items []any) string {
	for _, item := range items {
		fields, _ := item.(map[string]any)
		for _, key := range []string{"message", "msg", "detail"} {
			value, _ := fields[key].(string)
			if msg := validationMessage(value); msg != "" {
				return msg
			}
		}
	}
	return ""
}

// ParseProblemDetails extracts structured RFC 7807 / SCM error envelope fields from
// a bounded JSON response body. Returns nil for non-JSON bodies or payloads without
// problem metadata.
func ParseProblemDetails(body []byte, status int) *aisec.ProblemDetails {
	if len(body) == 0 || len(body) > int(maxErrorBodyBytes) {
		return nil
	}
	var parsed map[string]any
	if err := json.Unmarshal(body, &parsed); err != nil || parsed == nil {
		return nil
	}
	pd := &aisec.ProblemDetails{}
	hasAny := false
	if v, ok := parsed["type"].(string); ok && v != "" {
		pd.Type = boundString(v, maxExtractedErrorMessageLen)
		hasAny = true
	}
	if v, ok := parsed["title"].(string); ok && v != "" {
		pd.Title = boundString(v, maxExtractedErrorMessageLen)
		hasAny = true
	}
	if v, ok := parsed["detail"].(string); ok && v != "" {
		pd.Detail = boundString(v, maxExtractedErrorMessageLen)
		hasAny = true
	}
	if v, ok := parsed["instance"].(string); ok && v != "" {
		pd.Instance = boundString(v, maxExtractedErrorMessageLen)
		hasAny = true
	}
	if v, ok := parsed["status"].(float64); ok && v >= 100 && v <= 999 {
		pd.Status = int(v)
		hasAny = true
	}
	for _, key := range []string{"code", "error_code"} {
		if v, ok := parsed[key].(string); ok && v != "" {
			pd.Code = boundString(v, 128)
			hasAny = true
			break
		}
	}
	if pd.Code == "" {
		if errObj, ok := parsed["error"].(map[string]any); ok {
			if v, ok := errObj["code"].(string); ok && v != "" {
				pd.Code = boundString(v, 128)
				hasAny = true
			}
		}
	}
	if rawErrors, ok := parsed["errors"].([]any); ok && len(rawErrors) > 0 {
		limit := len(rawErrors)
		if limit > 20 {
			limit = 20
		}
		for _, item := range rawErrors[:limit] {
			obj, ok := item.(map[string]any)
			if !ok {
				continue
			}
			var fe aisec.ProblemFieldError
			if p, ok := obj["property"].(string); ok && p != "" {
				fe.Property = boundString(p, 128)
			} else if p, ok := obj["field"].(string); ok && p != "" {
				fe.Property = boundString(p, 128)
			}
			if r, ok := obj["reason"].(string); ok && r != "" {
				fe.Reason = boundString(r, maxExtractedErrorMessageLen)
			} else if r, ok := obj["message"].(string); ok && r != "" {
				fe.Reason = boundString(r, maxExtractedErrorMessageLen)
			}
			if fe.Property != "" || fe.Reason != "" {
				pd.Errors = append(pd.Errors, fe)
				hasAny = true
			}
		}
	}
	if !hasAny {
		return nil
	}
	if pd.Status == 0 {
		pd.Status = status
	}
	return pd
}

// ExtractRequestID reads the first non-empty correlation identifier from standard
// response headers (x-request-id, x-correlation-id, x-trace-id, request-id).
func ExtractRequestID(h http.Header) string {
	if h == nil {
		return ""
	}
	for _, key := range []string{"X-Request-Id", "X-Correlation-Id", "X-Trace-Id", "Request-Id"} {
		v := strings.TrimSpace(h.Get(key))
		if v == "" {
			continue
		}
		// Strip control characters and bound length.
		if strings.ContainsAny(v, "\r\n\x00") {
			continue
		}
		return boundString(v, 256)
	}
	return ""
}

// BodyRetryAfterDelay extracts diagnostic retry_after guidance from a JSON error body
// (e.g. {"retry_after":{"interval":2,"unit":"seconds"}}).
func BodyRetryAfterDelay(body []byte) (time.Duration, bool) {
	if len(body) == 0 || len(body) > int(maxErrorBodyBytes) {
		return 0, false
	}
	var parsed map[string]any
	if err := json.Unmarshal(body, &parsed); err != nil || parsed == nil {
		return 0, false
	}
	retry, ok := parsed["retry_after"].(map[string]any)
	if !ok {
		return 0, false
	}
	interval, ok := retry["interval"].(float64)
	if !ok || math.IsNaN(interval) || math.IsInf(interval, 0) || interval < 0 {
		return 0, false
	}
	unit, ok := retry["unit"].(string)
	if !ok || len(unit) > 16 {
		return 0, false
	}
	var d time.Duration
	switch strings.ToLower(strings.TrimSpace(unit)) {
	case "ms", "msec", "msecs", "millisecond", "milliseconds":
		d = time.Duration(interval * float64(time.Millisecond))
	case "s", "sec", "secs", "second", "seconds":
		d = time.Duration(interval * float64(time.Second))
	case "m", "min", "mins", "minute", "minutes":
		d = time.Duration(interval * float64(time.Minute))
	default:
		return 0, false
	}
	if d < 0 {
		return 0, false
	}
	return d, true
}

// ExtractRetryAfter extracts a retry delay from the Retry-After header (uncapped
// delta-seconds / HTTP-date) or falls back to structured JSON body guidance.
func ExtractRetryAfter(h http.Header, body []byte, now time.Time) (time.Duration, bool) {
	if d, ok := RetryAfterDelay(h, now); ok {
		return d, true
	}
	return BodyRetryAfterDelay(body)
}

// maxRetryAfter caps how long a server-supplied Retry-After may delay a retry.
const maxRetryAfter = 30 * time.Second

// RetryAfterDelay parses a Retry-After header (delta-seconds or HTTP-date).
// It returns false when the header is absent or unparseable. The result is
// capped at 30 seconds so a hostile or misconfigured server cannot stall callers.
func RetryAfterDelay(h http.Header, now time.Time) (time.Duration, bool) {
	v := h.Get("Retry-After")
	if v == "" {
		return 0, false
	}
	if secs, err := strconv.Atoi(v); err == nil {
		if secs < 0 {
			return 0, false
		}
		return capRetryAfter(time.Duration(secs) * time.Second), true
	}
	if t, err := http.ParseTime(v); err == nil {
		d := t.Sub(now)
		if d < 0 {
			d = 0
		}
		return capRetryAfter(d), true
	}
	return 0, false
}

func capRetryAfter(d time.Duration) time.Duration {
	if d > maxRetryAfter {
		return maxRetryAfter
	}
	return d
}

// RetryOptions configures the retry behavior.
type RetryOptions struct {
	// Ctx, when set, aborts backoff sleeps as soon as it is cancelled.
	Ctx        context.Context
	MaxRetries int
	Execute    func(attempt int) (*http.Response, error)
	// OnRetryableFailure handles special failures (e.g. 401 token refresh).
	// Return (true, nil) to retry without consuming retry budget. Handlers that
	// do this MUST bound themselves (see NewAuthRefreshHandler) or a persistent
	// failure will loop forever.
	OnRetryableFailure func(resp *http.Response, attempt int) (bool, error)
	// ErrorTransform optionally wraps or replaces a final non-2xx HTTP error.
	ErrorTransform func(status int, body []byte, baseErr *aisec.AISecSDKError) error
}

// IsSafeHTTPMethod reports whether method is an HTTP safe/read-only verb eligible
// for automatic retry and auth-refresh replay (GET, HEAD, OPTIONS).
func IsSafeHTTPMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	default:
		return false
	}
}

// NewAuthRefreshHandler returns an OnRetryableFailure handler for safe HTTP methods
// that, on the first 401 (or 403 without x-opa-decision: false) of a request,
// discards the cached OAuth token and requests one free retry. A second auth failure
// on the same request falls through to normal error handling.
func NewAuthRefreshHandler(oauth *OAuthClient) func(*http.Response, int) (bool, error) {
	refreshed := false
	return func(resp *http.Response, _ int) (bool, error) {
		if refreshed {
			return false, nil
		}
		if resp.StatusCode == http.StatusUnauthorized {
			refreshed = true
			drainBounded(resp.Body)
			_ = resp.Body.Close()
			oauth.ClearToken()
			return true, nil
		}
		if resp.StatusCode == http.StatusForbidden {
			if strings.EqualFold(strings.TrimSpace(resp.Header.Get("x-opa-decision")), "false") {
				return false, nil
			}
			refreshed = true
			drainBounded(resp.Body)
			_ = resp.Body.Close()
			oauth.ClearToken()
			return true, nil
		}
		return false, nil
	}
}

// NewMutationAuthHandler returns an OnRetryableFailure handler for non-replayable
// mutating HTTP methods (POST, PUT, PATCH, DELETE). It NEVER replays the request on
// 401 or 403; on 401 it invalidates the cached OAuth token so subsequent requests
// fetch a fresh token.
func NewMutationAuthHandler(oauth *OAuthClient) func(*http.Response, int) (bool, error) {
	return func(resp *http.Response, _ int) (bool, error) {
		if resp.StatusCode == http.StatusUnauthorized {
			oauth.ClearToken()
		}
		return false, nil
	}
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	if ctx == nil {
		time.Sleep(d)
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func ctxError(err error) *aisec.AISecSDKError {
	return aisec.WrapError(err.Error(), aisec.ClientSideError, err)
}

// ExecuteWithRetry executes an HTTP request with exponential backoff retry.
func ExecuteWithRetry(opts RetryOptions) (*http.Response, error) {
	var lastErr error
	dispatched := false

	for attempt := 0; attempt <= opts.MaxRetries; attempt++ {
		if opts.Ctx != nil {
			if err := opts.Ctx.Err(); err != nil {
				e := ctxError(err)
				if !dispatched {
					e.RemoteOutcome = aisec.RemoteOutcomeNotSent
				}
				return nil, e
			}
		}

		dispatched = true
		resp, err := opts.Execute(attempt)
		if err != nil {
			// If it's (or wraps, e.g. via *url.Error from CheckRedirect) an SDK error,
			// propagate immediately without retrying.
			var sdkErr *aisec.AISecSDKError
			if errors.As(err, &sdkErr) {
				return nil, sdkErr
			}
			// A cancelled or expired context will not recover; do not retry it.
			if opts.Ctx != nil && opts.Ctx.Err() != nil {
				return nil, ctxError(err)
			}
			lastErr = err
			if attempt < opts.MaxRetries {
				if sleepErr := sleepCtx(opts.Ctx, time.Duration(BackoffDelay(attempt))*time.Millisecond); sleepErr != nil {
					return nil, ctxError(sleepErr)
				}
				continue
			}
			msg := "Network error"
			if lastErr != nil {
				msg = lastErr.Error()
			}
			return nil, aisec.WrapError(msg, aisec.ClientSideError, lastErr)
		}

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return resp, nil
		}

		// Let caller handle special status codes (e.g. 401 token refresh)
		if opts.OnRetryableFailure != nil {
			handled, handleErr := opts.OnRetryableFailure(resp, attempt)
			if handleErr != nil {
				return nil, handleErr
			}
			if handled {
				attempt-- // don't count against retry budget
				continue
			}
		}

		if IsRetryableStatus(resp.StatusCode) && attempt < opts.MaxRetries {
			delay := time.Duration(BackoffDelay(attempt)) * time.Millisecond
			if d, ok := RetryAfterDelay(resp.Header, time.Now()); ok {
				delay = d
			}
			drainBounded(resp.Body)
			_ = resp.Body.Close()
			if sleepErr := sleepCtx(opts.Ctx, delay); sleepErr != nil {
				return nil, ctxError(sleepErr)
			}
			continue
		}

		// Non-retryable or retries exhausted
		bodyBytes := readBoundedErrorBody(resp.Body, maxErrorBodyBytes)
		_ = resp.Body.Close()
		errorMessage := ExtractErrorMessageWithContentType(string(bodyBytes), resp.StatusCode, resp.Header.Get("Content-Type"))
		baseErr := aisec.NewHTTPError(errorMessage, ClassifyErrorType(resp.StatusCode), resp.StatusCode)
		baseErr.ProblemDetails = ParseProblemDetails(bodyBytes, resp.StatusCode)
		baseErr.RequestID = ExtractRequestID(resp.Header)
		if d, ok := ExtractRetryAfter(resp.Header, bodyBytes, time.Now()); ok {
			baseErr.RetryAfter = &d
		}
		if opts.ErrorTransform != nil {
			if transformed := opts.ErrorTransform(resp.StatusCode, bodyBytes, baseErr); transformed != nil {
				return nil, transformed
			}
		}
		return nil, baseErr
	}

	msg := "Max retries exceeded"
	if lastErr != nil {
		msg = lastErr.Error()
	}
	return nil, aisec.NewAISecSDKError(msg, aisec.ClientSideError)
}
