# Error Handling

The SDK uses a custom error type `AISecSDKError` with typed error categories for programmatic handling.

## Error Types

| Type | Description |
|------|-------------|
| `ServerSideError` | API returned 5xx status code |
| `ClientSideError` | API returned 4xx status code or network failure |
| `UserRequestPayloadError` | Invalid input (bad UUID, oversized content, etc.) |
| `MissingVariableError` | Required configuration value not found |
| `AISecSDKInternalError` | Internal SDK error |
| `OAuthError` | OAuth2 token fetch failure |

## Usage

```go
import (
    "errors"
    "github.com/cdot65/prisma-airs-go/aisec"
)

result, err := scanner.SyncScan(ctx, profile, content)
if err != nil {
    var sdkErr *aisec.AISecSDKError
    if errors.As(err, &sdkErr) {
        switch sdkErr.ErrorType {
        case aisec.ServerSideError:
            log.Printf("Server error (retries exhausted): %s", sdkErr.Message)
        case aisec.ClientSideError:
            log.Printf("Client error: %s", sdkErr.Message)
        case aisec.UserRequestPayloadError:
            log.Printf("Invalid input: %s", sdkErr.Message)
        case aisec.MissingVariableError:
            log.Printf("Missing config: %s", sdkErr.Message)
        case aisec.OAuthError:
            log.Printf("Auth failed: %s", sdkErr.Message)
        default:
            log.Printf("SDK error: %s", sdkErr.Message)
        }
    }
}
```

## Retry Behavior

### Safe vs. Mutating Methods

Automatic retries apply **only** to safe HTTP methods (`GET`, `HEAD`, `OPTIONS`) unless an endpoint explicitly opts in as `Replayable`. Mutating requests (`POST`, `PUT`, `PATCH`, `DELETE`) execute **at most once** — the SDK never automatically replays a mutation after `401`, `403`, `429`, `5xx`, or network failures, preventing duplicate resource creation or state corruption.

### Retryable Errors (429 and 5xx on Safe Methods)

On safe methods, status codes 429, 500, 502, 503, 504 (and transient transport errors) are retried automatically with exponential backoff:

- **Max retries:** 5 (configurable)
- **Backoff:** `random * (2^attempt * 1000 + 1)` ms (full jitter)
- **Example timing:** ~1s, ~2s, ~4s, ~8s, ~16s
- **`Retry-After`:** when the server sends it (seconds or an HTTP date), it replaces the computed backoff for that attempt, capped at 30 seconds
- **Cancellation:** backoff sleeps end immediately when the request's `context` is cancelled

### Auth Errors (401/403)

On safe OAuth2-authenticated methods (`GET`, `HEAD`, `OPTIONS`), a `401 Unauthorized` response (or a `403 Forbidden` response without `x-opa-decision: false`) triggers:

1. Token cache is cleared
2. New token is fetched
3. Request is retried **once**
4. This single refresh does **not** consume the retry budget

If the retried request is also rejected with `401`/`403`, or if `403` carries `x-opa-decision: false`, the failure is returned immediately as an `*AISecSDKError`.

On mutating methods (`POST`, `PUT`, `PATCH`, `DELETE`), neither `401` nor `403` triggers an automatic replay. A `401` clears the cached token so subsequent calls fetch a fresh token, while returning the original failure to the caller.

### Non-Retryable Errors (4xx)

All other 4xx errors fail immediately without retry.

### Bounded Response Reads

All internal HTTP pipelines enforce bounded reads (`aisec.DefaultMaxResponseBytes` = 16 MiB for success responses; `aisec.DefaultMaxErrorBodyBytes` = 1 MiB for error and OAuth token bodies) so an oversized response cannot exhaust caller memory.

## Remote Outcome Classification

Every `*aisec.AISecSDKError` carries `RemoteOutcome` (`aisec.RemoteOutcome`) so callers and Terraform providers know whether a failed mutation may have taken effect on the server:

| Value | String | Meaning |
|-------|--------|---------|
| `aisec.RemoteOutcomeNotSent` | `"not_sent"` | Request failed locally before dispatch (validation error, missing credentials, OAuth failure, pre-send cancellation) |
| `aisec.RemoteOutcomeRejected` | `"rejected"` | Server explicitly rejected the request with HTTP 4xx (excluding ambiguous `408`, `425`, `429`) before applying side effects |
| `aisec.RemoteOutcomeUnknown` | `"unknown"` | Request may have mutated the server (transport drop, timeout, `408`/`425`/`429`, `5xx`, or post-send decode failure) |

## HTTP Status and Sentinel Errors

Errors that come from an HTTP response carry the status in `AISecSDKError.StatusCode` (0 for
errors that did not come from a response, such as validation failures). The rendered message is
unchanged. `errors.Is` matches sentinel errors by status:

| Sentinel | Status |
|----------|--------|
| `aisec.ErrBadRequest` | 400 |
| `aisec.ErrUnauthorized` | 401 |
| `aisec.ErrForbidden` | 403 |
| `aisec.ErrNotFound` | 404 |
| `aisec.ErrConflict` | 409 |
| `aisec.ErrRateLimited` | 429 |

```go
if aisec.IsNotFound(err) { // same as errors.Is(err, aisec.ErrNotFound)
    // remove from state, create, etc.
}
```

Client-side lookups that have no server endpoint (`Profiles.GetByID`, `Profiles.GetByName`,
`DlpProfiles.Get`) report a missing item the same way, so `IsNotFound` works for both.
Prefer these over matching on error text.

## Successful HTTP Responses with Invalid Bodies

OAuth operations that require structured JSON return `*aisec.AISecSDKError` with
`ErrorType == aisec.AISecSDKInternalError` if the response is malformed, contains
incompatible field types, is empty, or is JSON `null`. The result is nil; partially
decoded data is never returned as success. `StatusCode` records the successful HTTP
status (for example, 200), and JSON decoding errors preserve their cause for
`errors.As`. Unknown JSON fields remain accepted; this is decoding validation, not
full schema validation.

The SDK preserves endpoint-specific success exceptions:

| Operations | Accepted success bodies |
|------------|-------------------------|
| `Profiles.ForceDelete`, `Topics.Delete`, `Topics.ForceDelete`, `CustomAttacks.UploadPromptsCsv` | Typed JSON, plain text, or empty body; plain text yields an empty result/message |
| `Targets.Delete`, `CustomAttacks.DeletePrompt`, `SecurityGroups.Delete`, `Scans.DeleteLabels` | Typed JSON or empty body, including documented 204 responses |
| `Reports.DownloadReport`, `CustomAttacks.DownloadTemplate` | Raw bytes |

Profile force deletion and topic deletions accept both JSON strings and JSON message
objects. Text exceptions are determined by the body's shape, even if the server
mislabels plain text as `application/json` or a `+json` media type. They do not
suppress errors for malformed objects/arrays/quoted strings, markup such as HTML,
or valid JSON of the wrong type. JSON `null` is rejected even for endpoints that
allow empty bodies.

This changes earlier behavior: a successful HTTP status alone no longer guarantees
success for an operation that requires JSON. Body interpretation happens after
HTTP retry handling, so a decoding error does not retry a completed operation.

## Red Team Workspace Scope Errors

When Red Team rejects a request due to a missing, invalid, or unauthorized `x-workspace-id` header, `aisec/redteam` returns `*redteam.WorkspaceScopeError` with allowlisted codes (`missing_scope_header`, `missing_scope_access`, `invalid_scope_header`). Raw response bodies and private upstream error text are never retained. `Unwrap()` returns the underlying `*aisec.AISecSDKError`, so both `errors.As(err, &wsErr)` / `redteam.WorkspaceScopeErrorFrom(err)` and `errors.Is(err, aisec.ErrForbidden)` / `aisec.ErrBadRequest` work seamlessly.

## Error Wrapping

All SDK errors support Go's `errors.Is` and `errors.As` for unwrapping:

```go
if errors.Is(err, context.DeadlineExceeded) {
    // request timed out
}

var sdkErr *aisec.AISecSDKError
if errors.As(err, &sdkErr) {
    // handle SDK-specific error
}
```

## Structured Diagnostics, Problem Details, and Secret Redaction

### Value-Free `ValidationDiagnostic`

Contract and schema validation errors wrap `*aisec.ValidationDiagnostic` so callers
can inspect `Stage` (`"request"` or `"response"`), `Path` (JSON path such as
`$.messages[1]`), `Reason` (`"required"`, `"wrong_type"`, `"unexpected_field"`,
`"constraint"`, `"invalid_json"`), `ExpectedKind`, and `ReceivedKind` via `errors.As`
without ever embedding raw caller or server payload values:

```go
var diag *aisec.ValidationDiagnostic
if errors.As(err, &diag) {
    log.Printf("contract failure [%s] at %s: %s (expected=%s got=%s)",
        diag.Stage, diag.Path, diag.Reason, diag.ExpectedKind, diag.ReceivedKind)
}
```

### Rich HTTP Metadata and Non-JSON Sanitization

HTTP failures on `*aisec.AISecSDKError` also carry:

- `ProblemDetails` (`*aisec.ProblemDetails`): structured RFC 7807 / SCM JSON error
  fields (`Type`, `Title`, `Detail`, `Status`, `Instance`, `Code`, `Errors`) when
  returned by the server.
- `RequestID` (`string`): correlation ID extracted from `X-Request-Id`,
  `X-Correlation-Id`, `X-Trace-Id`, or `Request-Id`.
- `RetryAfter` (`*time.Duration`): server-requested delay parsed from the
  `Retry-After` header (delta-seconds or HTTP-date) or JSON `retry_after` body.

Non-JSON HTTP error responses (such as HTML proxy error pages or plain-text stack
traces) are never copied verbatim into `AISecSDKError.Message`; the SDK reports a
sanitized status and content-type summary instead.

### Redacted Formatting on Credentials and Secret-Bearing Structs

`aisec.Config`, internal OAuth configuration structs, all service `Opts` structs
(`runtime`, `gateway`, `gateway.InferenceOpts`, `gateway.AccessPoliciesOpts`,
`modelsecurity`, `redteam`, `agentguard`, `iam`, `dlp`), and secret-bearing response
types (`runtime.ApiKey`, `runtime.OAuthToken`, `runtime.APIKeyDPInfo`,
`modelsecurity.PyPIAuthResponse`, `redteam.RegistryCredentials`) implement
`fmt.Stringer` and `fmt.GoStringer` to replace secrets, keys, and tokens with
`[REDACTED]` when formatted with `%v`, `%+v`, or `%#v`.
