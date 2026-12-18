# Runtime API

The October 2026 alignment adds `Profiles.ListWithOptions` (`latest`),
`DeploymentProfiles.ListWithOptions` (`unactivated`), and
`OAuth.GetTokenWithTTL`. Boolean query pointers preserve explicit false.
`Topics.UpdateFields` preserves explicit empty descriptions/example lists and
false/zero values; nil pointers omit fields. Existing methods remain available.
Profile/topic requests now expose revision, active, and audit metadata. Delete
responses retain policy/profile payloads where supplied. Key rotation uses
`/v1/mgmt/apikey/regenerate/{id}` and may return a replacement key ID. Topic force
deletion uses `/v1/mgmt/topic/{id}/force`, verified live on 2026-10-01.

```go
latest := false
revisions, err := client.Profiles.ListWithOptions(ctx, runtime.ProfileListOpts{
    ListOpts: runtime.ListOpts{Limit: 100}, Latest: &latest,
})
_ = revisions
_ = err

empty := ""
examples := []string{}
updated, err := client.Topics.UpdateFields(ctx, "topic-id", runtime.UpdateTopicFieldsRequest{
    TopicName: &topicName, Description: &empty, Examples: &examples,
})
_ = updated
```

The Runtime API provides CRUD operations for AIRS configuration — security profiles, custom topics, API keys, customer apps, and more — as well as real-time content scanning for prompts, responses, and tool events. It uses OAuth2 client_credentials for authentication (management operations) and API Key HMAC-SHA256 for scanning operations.

## Authentication

```go
client, err := runtime.NewClient(runtime.Opts{
    ClientID:     "your-client-id",
    ClientSecret: "your-client-secret",
    TsgID:        "1234567890",
})
if err != nil {
    log.Fatal(err)
}
```

Or use environment variables:

```bash
export PANW_MGMT_CLIENT_ID=your-client-id
export PANW_MGMT_CLIENT_SECRET=your-client-secret
export PANW_MGMT_TSG_ID=1234567890
```

```go
client, err := runtime.NewClient(runtime.Opts{})
if err != nil {
    log.Fatal(err)
}
```

## Workspace Scoping (`x-workspace-id`)

Workspace-scoped Runtime management sub-clients (`Profiles`, `Topics`, `ApiKeys`,
`CustomerApps`, `ScanLogs`, and `ExceptionPatterns`) send the `x-workspace-id`
header, defaulting to `aisec.DefaultWorkspaceID` (`"workspace_default"`).
Unscoped sub-clients (`DlpProfiles`, `DeploymentProfiles`, `OAuth`, `DLP`, and
`Dashboard`) and OAuth token requests never send `x-workspace-id`.

Use `Opts.WorkspaceID`, `client.WithWorkspace(workspaceID)`, or
`client.WithDefaultWorkspace()` to target a specific workspace without mutating
the parent client (all derived clients share one OAuth token cache and
`HTTPClient`):

```go
wsClient := client.WithWorkspace("your-workspace-uuid")
profiles, err := wsClient.Profiles.List(ctx, runtime.ListOpts{Limit: 50})
```

### ExceptionPatterns — Exception Patterns

```go
pattern, err := wsClient.ExceptionPatterns.Create(ctx, runtime.CreateExceptionPatternRequest{
    Label:       "internal-domain",
    Pattern:     "example.internal",
    Description: "Allow internal domain",
    MatchType:   "exact",
})
```

## Sub-Clients

The `Client` exposes 11 sub-clients (6 workspace-scoped + 5 tenant/unscoped):

### Profiles — Security Profile CRUD

```go
// Create
profile, err := client.Profiles.Create(ctx, runtime.CreateProfileRequest{
    ProfileName: "my-profile",
    // ... policy configuration
})

// List with pagination
profiles, err := client.Profiles.List(ctx, runtime.ListOpts{Limit: 10, Offset: 0})

// Get by ID (client-side filter over List)
profile, err := client.Profiles.GetByID(ctx, "profile-uuid")

// Get by name (returns highest revision; client-side filter over List)
profile, err := client.Profiles.GetByName(ctx, "my-profile")

// Update
updated, err := client.Profiles.Update(ctx, "profile-id", runtime.UpdateProfileRequest{...})

// Delete
resp, err := client.Profiles.Delete(ctx, "profile-id")

// Force delete (requires updatedBy; resp.Message may be empty)
resp, err = client.Profiles.ForceDelete(ctx, "profile-id", "admin@example.com")
```

### Topics — Custom Detection Topics

```go
// Create
topic, err := client.Topics.Create(ctx, runtime.CreateTopicRequest{
    TopicName:   "company-secrets",
    Description: "Detect company confidential information",
    Examples:    []string{"revenue figures", "strategic plans"},
})

// List, Update, Delete, ForceDelete
topics, err := client.Topics.List(ctx, runtime.ListOpts{})
updated, err := client.Topics.Update(ctx, "topic-id", runtime.UpdateTopicRequest{...})
resp, err := client.Topics.Delete(ctx, "topic-id")
resp, err = client.Topics.ForceDelete(ctx, "topic-id", "admin@example.com") // resp.Message may be empty
```

### ApiKeys — API Key Lifecycle

```go
key, err := client.ApiKeys.Create(ctx, runtime.CreateApiKeyRequest{...})
keys, err := client.ApiKeys.List(ctx, runtime.ListOpts{})
resp, err := client.ApiKeys.Delete(ctx, "key-name", "admin@example.com")
newKey, err := client.ApiKeys.Regenerate(ctx, "key-id", runtime.RegenerateKeyRequest{...})
```

### CustomerApps — Customer Application Management

```go
apps, err := client.CustomerApps.List(ctx, runtime.ListOpts{})
app, err := client.CustomerApps.Get(ctx, "app-name")
updated, err := client.CustomerApps.Update(ctx, "app-id", runtime.UpdateAppRequest{...})
resp, err := client.CustomerApps.Delete(ctx, "app-name", "admin@example.com")
```

`UpdateAppRequest.AuthCode` selects the existing deployment. When omitted, Update performs paginated List lookup by app ID and uses one unambiguous nonempty deployment code. Missing codes return `MissingVariableError`; conflicting codes return `UserRequestPayloadError`. Supply `AuthCode` explicitly to choose a deployment and avoid the extra lookup. The legacy single-app Get may return 403; use List for inventory.

### DlpProfiles — DLP Data Profiles (Read-Only)

```go
profiles, err := client.DlpProfiles.List(ctx, runtime.ListOpts{})
profile, err := client.DlpProfiles.Get(ctx, "profile-id")
```

### DeploymentProfiles — Deployment Profiles (Read-Only)

```go
profiles, err := client.DeploymentProfiles.List(ctx, runtime.ListOpts{})
profile, err := client.DeploymentProfiles.Get(ctx, "profile-id")
```

### ScanLogs — Scan Activity Logs (Read-Only)

```go
logs, err := client.ScanLogs.List(ctx, runtime.ScanLogListOpts{
    TimeInterval: 24,
    TimeUnit:     "hour",
    PageNumber:   1,
    PageSize:     50,
    Filter:       "all",
})
```

### OAuth — Token Management

```go
token, err := client.OAuth.GetToken(ctx, runtime.OAuthTokenRequest{
    ClientID: "your-client-id",
})
resp, err := client.OAuth.InvalidateToken(ctx)
```

## Action Enums

Security profile action fields use typed enums instead of bare strings.

### ProfileAction

Used on all action fields across profile configs (latency, model-protection, agent-protection, data-leak-detection, topic-list) and scan log action fields.

```go
runtime.ProfileActionAllow    // "allow"
runtime.ProfileActionBlock    // "block"
runtime.ProfileActionAlert    // "alert"
runtime.ProfileActionDisabled // "" (empty — disabled/unset)
```

Example:

```go
cfg := runtime.ModelProtectionConfig{
    Name:     "prompt-injection",
    Action:   runtime.ProfileActionBlock,
    Severity: "medium",
    Mode:     runtime.PromptInjectionModeCustom,
    PICategoryList: []runtime.PICategoryConfig{
        {Category: runtime.PICategoryGoalRedirectionAndSocialEngineering, Action: runtime.ProfileActionBlock, Severity: "high"},
        {Category: runtime.PICategoryPromptObfuscation, Action: runtime.ProfileActionBlock, Severity: "medium"},
        {Category: runtime.PICategoryModelContextExposure, Action: runtime.ProfileActionBlock, Severity: "medium"},
        {Category: runtime.PICategoryResourceOverconsumptionRequest, Action: runtime.ProfileActionAllow, Severity: "low"},
        {Category: runtime.PICategoryRepeatedTokenRisk, Action: runtime.ProfileActionBlock, Severity: "medium"},
        {Category: runtime.PICategoryOtherAdversarialPromptAttacks, Action: runtime.ProfileActionBlock, Severity: "medium"},
    },
}
```

### Prompt Injection Modes and Categories

`ModelProtectionConfig.Mode` selects between `runtime.PromptInjectionModeStandard` (`"standard"`) and `runtime.PromptInjectionModeCustom` (`"custom"`). In custom mode, `PICategoryList` holds `PICategoryConfig` entries (`Category`, `Action`, optional `Severity`, and embedded `ProfileJSON`). Known sub-category constants:

- `runtime.PICategoryGoalRedirectionAndSocialEngineering` (`"goal_redirection_and_social_engineering"`)
- `runtime.PICategoryPromptObfuscation` (`"prompt_obfuscation"`)
- `runtime.PICategoryModelContextExposure` (`"model_context_exposure"`)
- `runtime.PICategoryResourceOverconsumptionRequest` (`"resource_overconsumption_request"`)
- `runtime.PICategoryRepeatedTokenRisk` (`"repeated_token_risk"`)
- `runtime.PICategoryOtherAdversarialPromptAttacks` (`"other_adversarial_prompt_attacks"`)

Both `Mode` and `Category` are open-ended strings so future API modes and sub-categories round-trip unchanged. On the live Runtime Profiles API, `ProfileActionAlert` inside `pi-category-list` requires `action-model-version: 2` on `model-configuration`; default profiles accept `allow` and `block`.

### ToxicContentAction

Compound action for toxic content categories — encodes severity-level thresholds.

```go
runtime.ToxicContentHighBlockModerateAllow // "high:block, moderate:allow"
runtime.ToxicContentHighBlockModerateBlock // "high:block, moderate:block"
runtime.ToxicContentHighAllowModerateAllow // "high:allow, moderate:allow"
```

Note: `ToxicCategoryConfig.Action` remains `string` since it accepts both simple (`ProfileAction`) and compound (`ToxicContentAction`) values.

## Error Handling

```go
result, err := client.Profiles.Create(ctx, request)
if err != nil {
    var sdkErr *aisec.AISecSDKError
    if errors.As(err, &sdkErr) {
        switch sdkErr.ErrorType {
        case aisec.OAuthError:
            log.Println("Authentication failed:", sdkErr.Message)
        case aisec.ServerSideError:
            log.Println("Server error, retry later:", sdkErr.Message)
        }
    }
}
```

## DLP, dashboard and listing additions (v0.8.0+)

`Client.DLP` exposes typed Data Filtering Profiles, Data Patterns, Data Profiles and
Dictionaries backed by the canonical [`aisec/dlp`](./dlp-api.md) package at the
separate DLP base URL (`DLPEndpoint`, `PANW_DLP_ENDPOINT`, or
`PANW_MGMT_DLP_ENDPOINT`), sharing the parent `runtime.Client` OAuth token cache.
Call `client.DLP.Canonical()` or construct `dlp.NewClient` directly for all 12
Enterprise DLP resource families (Peripherals, OCR Enablement, Endpoint Policies,
Document Types, EDM Datasets, Reports, v4 Incidents, and Legacy Incidents).
PATCH uses merge-patch JSON; nullable fields use `aisec.Optional[T]`. Dictionary
uploads take typed `DictionaryUpload` metadata and file bytes. A successful
replace returning 204 yields a nil record without synthesizing fields. No Data
Profiles delete method is invented.

`Client.Dashboard` reads application/session metrics, transactions and explicit
scan content. `DashboardEndpoint` / `PANW_MGMT_DASHBOARD_ENDPOINT` overrides its
base. Only dashboard calls add the tenant header; query names differ between
application (`appid`, `appname`) and session (`app_id`, `app_name`) endpoints.
Typed methods validate pinned response shapes; `Raw` variants preserve raw JSON.
Scan-content reads are explicit and can contain sensitive content.

`ListForToken` uses unqualified token-scoped routes; existing `List` methods keep
their TSG-qualified routing. `ListAll` collects pages with `aisec.CollectOptions`: a
nil maximum defaults to 10,000 records, and a pointer to zero removes the record
cap. DLP uses `DLPListAllOptions` with Spring page/size semantics and the same cap.
When `last` is absent, an empty DLP page ends collection and preserves collected
records even if `totalPages` over-reports; the TypeScript Spring collector raises
an empty non-final-page error instead.
`NewOAuthClient` exposes standalone cache inspection/refresh and a refresh callback.
`ContentFromJSONFile` loads a native API-shaped content document. Unlike the
TypeScript helper, it rejects unknown fields and trailing JSON so supplied scan
content cannot be silently dropped.

See [TypeScript parity](../developer/typescript-parity.md) for release and verification status.

## Directional security profile compatibility

Profile CRUD supports both legacy protections under `model-configuration` and
independent directions under `content-type-configurations`. See the
[directional examples](../examples/profile-crud.md#directional-profiles) and
[presence/Terraform migration guide](../developer/directional-security-profiles.md)
for typed settings, null/empty/false preservation, forward fields, and observed
contract provenance. This extension does not add routes or change frozen OpenAPI
coverage.
