# Release Notes

## v0.11.0 — granular Prompt Injection sub-category policies

- **Prompt Injection sub-categories (`aisec/runtime`, #134):** Added typed
  `PICategoryConfig` (`Category`, `Action`, optional `Severity`, embedded
  `ProfileJSON`) plus `Mode` (`mode`) and `PICategoryList` (`pi-category-list`)
  on `ModelProtectionConfig` for both legacy `model-configuration` and
  directional `content-type-configurations` layouts.
- **Mode & category constants (`aisec/runtime`):** Added
  `PromptInjectionModeStandard` (`"standard"`), `PromptInjectionModeCustom`
  (`"custom"`), and all six known sub-category constants
  (`PICategoryGoalRedirectionAndSocialEngineering`,
  `PICategoryPromptObfuscation`, `PICategoryModelContextExposure`,
  `PICategoryResourceOverconsumptionRequest`, `PICategoryRepeatedTokenRisk`,
  `PICategoryOtherAdversarialPromptAttacks`) while keeping both `Mode` and
  `Category` open-ended strings for forward compatibility.
- **Wire fidelity & Terraform support:** Wired `MarshalJSON`, `UnmarshalJSON`,
  `FieldPresence`, `HasField`, and `FieldNames` for `PICategoryConfig` to
  preserve omitted/empty fields, raw numeric precision, and nested extensions
  across process boundaries, unblocking `terraform-provider-prisma-airs#92`.
- **Live verification:** Verified typed decoding of live production directional
  profiles and executed a full live Create → GetByID → Update → ForceDelete
  lifecycle for both `custom` (all 6 sub-categories) and `standard` modes.
- Install with `go get github.com/cdot65/prisma-airs-go@v0.11.0`.

## v0.10.0 — `scm-sdk-rs` 0.7.0 parity, workspaces, Supply Chain, canonical IAM & DLP, and transport hardening

- **Canonical IAM package (`aisec/iam`, #107):** Promoted Strata Cloud Manager IAM
  scopes (`/iam/v1/scopes`) and access policies (`/iam/v1/access_policies`) to a
  top-level `aisec/iam` package with PRN helpers (`ScopeResourcePRN`,
  `TenantResourcePRN`), `PANW_IAM_*` → `PANW_MGMT_*` credential fallback, and
  shared OAuth token caching across `aisec/gateway`.
- **AIRS Workspace Service & 4-step provisioning (`aisec/gateway`, #108):** Added
  `WorkspaceServiceClient` targeting `/airs/workspace/v1/workspaces` (OAuth bearer
  only, omitting `x-tsg-id`) and the 4-step `Provision` orchestrator (IAM scope →
  Workspace Service create → `airs_workspace` binding verification → IAM access
  policy assignment) with partial-failure recovery and non-deletable lifecycle docs.
- **Safe mutation retries & `RemoteOutcome` (`aisec`, `aisec/internal`, #109):**
  Added `aisec.RemoteOutcome` (`RemoteOutcomeNotSent`, `RemoteOutcomeRejected`,
  `RemoteOutcomeUnknown`), enforced bounded HTTP response (`16 MiB`) and error/OAuth
  body (`1 MiB`) reads, disabled automatic retries and 403 refresh retries on
  mutating verbs (`POST`/`PUT`/`PATCH`/`DELETE`), and restricted 401 token-refresh
  replay strictly to safe methods (`GET`/`HEAD`/`OPTIONS`).
- **Workspace scoping across Runtime, Gateway, and Red Team (#110, #111, #112):**
  - `aisec/runtime`: `Opts.WorkspaceID`, `WithWorkspace`/`WithDefaultWorkspace`
    (`x-workspace-id` with `"workspace_default"`), `ExceptionPatternsClient.Create`,
    and batch scan limit raised to 20.
  - `aisec/gateway`: `WithWorkspace`/`WithoutWorkspace` across all 43
    workspace-bound control-plane routes, `EgressAllowlistClient` (`/egress-allowlist`),
    nullable `Tags` + `MCPTagsFilter`, and official Gateway secret redaction catalog.
  - `aisec/redteam`: `WithWorkspace`/`WithoutWorkspace` across all 88 scoped routes
    (with 6 global routes pinned unscoped) and structured `WorkspaceScopeError`.
- **December 2026 OpenAPI spec refresh (#113):** Refreshed pinned vendor snapshots
  (`pan.dev@5c22b41`, `openapi@22c32c3`, adding `dlp-v1` and `dlp-v2`) while keeping
  all 21 `aisec/agentguard` public-preview operations and pins untouched.
- **Model Security Supply Chain (#114):** Added `ArtifactScans`, `Artifacts`,
  `SupplyChainGroups`, and `ArtifactOverrides` sub-clients (21 new operations,
  62 total pinned Model Security operations), Dec 2026 scan/rule filters and
  response fields, `CountCapped`-aware `ListAll` pagination, and `SecurityRules`
  detail helpers.
- **Canonical Enterprise DLP (`aisec/dlp`, #115):** Promoted Enterprise DLP to
  `aisec/dlp` with 12 sub-clients and 57 pinned operations (adding `Peripherals`,
  `OcrEnablement`, `EndpointPolicies`, `DocumentTypes`, `EdmDatasets`, `Reports`,
  `Incidents`, `LegacyIncidents`), tolerant detection-rule `rule_type` decoding,
  live-verified epoch timestamp and OCR array normalization, and backward-compatible
  delegating wrappers on `runtime.Client.DLP`.
- **Gateway runtime Messages, Decisions, and experimental Access Policies (#116):**
  Added `InferenceClient.CreateMessage` (`POST /messages`, rejecting `stream: true`),
  `CountMessageTokens` (`POST /messages/count_tokens`), and `CreateDecisions`
  (`POST /decisions`) with generated models in `aisec/gateway/schema`, plus
  experimental Portkey `AccessPoliciesClient` (`/policies/access`) via both SCM
  OAuth and explicit `x-portkey-api-key`.
- **Structured diagnostics, error metadata, and secret redaction (#117):** Added
  strictly value-free `aisec.ValidationDiagnostic` (`Stage`, `Path`, `Reason`,
  `ExpectedKind`, `ReceivedKind`), populated `ProblemDetails`, `RequestID`, and
  `RetryAfter` on `AISecSDKError`, sanitized non-JSON error bodies, and added
  `[REDACTED]` `String()`/`GoString()` formatters on `aisec.Config`, OAuth types,
  all service `Opts`, and secret-bearing response structs.
- **Drift accuracy & `DestinationPolicy` allowlisting (#118):** Added opt-in
  `aisec.DestinationPolicy` / `OriginPolicy` (`DefaultPANWDestinationPolicy()`,
  `NewOriginPolicy(...)`) with dot-bounded suffix matching and redirect enforcement
  across all clients, relaxed response-side string format validation while keeping
  request validation strict, and added `WithoutResponseDefaults()` across all
  service clients for Terraform drift-accurate reads.
- Install with `go get github.com/cdot65/prisma-airs-go@v0.10.0`.

## v0.9.0 — directional security profiles

- Preserve legacy and observed prompt/response/tool-call/tool-response layouts
  with typed protection settings, severities, toxicity confidence overrides,
  source-code detection, conversation inspection, and optional DLP tenant metadata.
- Preserve omitted/false/null/empty values and future additive fields during
  profile edits. Existing keyed literals and constructed false masking booleans
  remain compatible; new presence helpers support faithful Terraform state.
- Verify public presence/extension APIs from an external Go package, including
  policy persistence across separate processes, rebuilt nested objects, isolated
  response-toxicity edits, and managed-detector removal without resurrection.
- Validate locally malformed profile payloads before OAuth/API I/O. Mocked
  fixture replay establishes offline compatibility; OpenAPI pins are unchanged.
- See [consumer migration](../developer/directional-security-profiles.md).
  Terraform consumers can depend on `github.com/cdot65/prisma-airs-go@v0.9.0`.
- Actual Claude Code consumer reviews score implementation standards 9.5/10,
  spec fulfillment 9.6/10, and documentation 9.5/10. See
  [review evidence](../developer/feature-quality.md).

## v0.8.1

Add typed workspace settings clearing for native Terraform ownership: default config/metadata, usage limits, rate limits and icon. Explicit null writes supplement the captured non-nullable update schema. Disposable SCM HTTP verification establishes clearing, label identity, workspace archival and dedicated IAM cleanup; existing-user access-policy management remains separate.

## v0.8.0

- Match TypeScript SDK v0.34.0 functionality with native Go inputs and no external
  runtime dependencies. Add Gateway IAM scopes and workspace lifecycle/provisioning,
  organization/plugins/audit/log-export clients, catalogs, telemetry, inference,
  binary/multipart requests, SSE, a caller-supplied Realtime adapter and public pricing.
- Add Runtime DLP patterns/profiles/dictionaries, application/session dashboards,
  token-scoped lists, OAuth cache/callback helpers and strict content-file input.
  Add bounded all-page and native cursor helpers for Runtime, Model Security and
  Red Team, plus the scan-metadata 422 fallback.
- Retain all 21 skill-scanning (AgentGuard preview) operations and preserve the
  `isBackgroundRefresh` query flag. Update guides, examples and generated API
  references to v0.8.0.
- Preserve explicit credential separation, nullable update intent and partial
  provisioning results. IAM DELETE remains inferred/unverified; scope binding
  does not assign roles. New routes have offline contract/transport verification,
  not fresh tenant verification. See [parity evidence](../developer/typescript-parity.md).
- Actual Claude Code reviews score all nine implementation tasks 9/10 on both
  Standards and Spec. Go 1.22–1.24 race tests, contract pins and documentation
  browser/design checks pass.

## v0.7.0

- Add `aisec/agentguard` for all 21 AgentGuard public preview operations: scans,
  attack chains, findings, CSV, statistics, tenant instances, rules, rule
  configuration, and skill overrides. Both planes share SCM OAuth and support
  `PANW_AGENT_GUARD_*` credentials with `PANW_MGMT_*` fallback. Explicit service
  endpoints are required because the supplied schemas omit server URLs.
- Pin the supplied `0.1.0` contracts and generate complete nullable models with
  extensible instance metadata. Add per-operation HTTP contract tests and public
  API references. Add the required `x-tsg-id` API header, verified without leaking
  it to OAuth requests. A live opaque ZIP upload reached `COMPLETED` / `ALLOWED`
  with zero findings/chains; add an opt-in archive integration test with an
  existing-scan resume option. Other operations retain mock-only verification.
  See [AgentGuard](../services/agentguard-api.md).
- Publish AgentGuard service and scanning guides, complete model declarations,
  and Docusaurus navigation. Update installation and package links to v0.7.0.

## v0.6.1

- Fix customer-app updates to carry the deployment authentication code required by the live API. Add optional `UpdateAppRequest.AuthCode`, with paginated unambiguous recovery when omitted and typed missing/ambiguity errors.

## v0.6.0

- **feat(runtime)**: current query/update fields, explicit clears, precise delete-response handling, and live-verified topic force-delete and API key regeneration routes. Existing list aliases remain available.
- **feat(modelsecurity)**: model/version/file inventory, custom-rule lifecycle, rule/group history, and additive complete schema methods with omitted/null/value intent.
- **feat(redteam)**: target adapters, an independent Network Broker client, current report/metadata/lifecycle helpers, and complete opt-in models while retaining existing methods and field types. Deprecated prompt-set `Properties` maps remain source and wire compatible for the existing Terraform provider.
- **feat(gateway)**: SCM OAuth management clients for twelve CRUD/lifecycle families, 88 selected source operations, and explicit service/user API key aliases. Configuration replacement, binding ownership, one-time credentials, and deployment archival are documented. Workspaces must already exist.
- **fix**: endpoint-specific response interpretation rejects malformed or incompatible JSON with typed status/cause errors while preserving allowed text/empty deletes, including misleading JSON headers and JSON-string success messages. This includes the separately committed v0.5.2 hotfix.
- **test**: pinned source hashes, complete public HTTP contracts, generated-schema checks, independent feature scores of at least 9/10 on both axes, targeted disposable live CRUD checks, Go 1.22+ race verification, and existing Terraform consumer validation.
- **release**: checksummed source and Linux/macOS/Windows amd64/arm64 example binaries; see [release artifacts](../developer/releases.md).

The live Red Team scan-metadata route currently returns HTTP 422 despite the
pinned source declaring no parameters. The SDK retains its documented route and
strict live assertion. Some execution, permanent Broker creation, and lifecycle
helpers have mock contract verification only. See [live verification](../developer/live-verification.md)
for exact coverage; this release does not assert that every live integration passes.


## v0.5.2

- **fix**: OAuth operations requiring JSON now return `*AISecSDKError` for malformed JSON, incompatible field types, empty bodies, and JSON `null`, instead of silently returning zero-value or partial results. Decoding errors retain the HTTP status and wrapped JSON cause; unknown fields remain accepted.
- **refactor**: JSON requests and CSV uploads share one response interpretation implementation. Plain-text and empty success are explicitly preserved for profile force deletion, topic deletion/force deletion, and CSV upload; documented no-content Red Team and Model Security deletes remain successful.
- **fix(runtime)**: profile force deletion and topic delete responses decode both JSON strings and `{message: ...}` objects without changing public response types. Text success exceptions work even with misleading JSON Content-Type headers; HTML responses are rejected.
- **test**: topic deletion and profile force deletion failures during integration cleanup now fail the test. Successful delete responses log their Content-Type and a bounded body prefix for future live verification.

## v0.5.1

- **verified**: the changed Red Team report, goal, stream, custom-attack-report, score-trend and dashboard endpoints were exercised against a live tenant with the new read-only `TestIntegration_Reports_ReadEndpoints`; all returned data (the multi-turn detail endpoint answered at the spec path, but no multi-turn attack existed to fetch)
- **fix(redteam)**: `AttackListItem` now models the real list row — the identifier is `UUID` (the old `ID`/`Details` fields were never populated by the API and are kept only as deprecated fields). Pass `UUID` to `GetAttackDetail`
- **test**: unit tests are hermetic — `PANW_*` variables are cleared in each package's `TestMain` (build tag `!integration`), so they pass with live credentials exported; `TestIntegration_Profiles_CRUD` now deletes every revision it creates (it previously leaked revision 2); `TestIntegration_PyPIAuth` no longer logs the access token embedded in the PyPI URL

- **fix**: a persistent 401/403 no longer retries forever. The OAuth token refresh is granted once per request; a second 401/403 is returned as an error. Previously the refresh retry never consumed budget, so a genuine authorization failure produced an unbounded request loop (tens of thousands of requests per second against both the API and the token endpoint) until the context was cancelled
- **fix(redteam)**: data-plane report, custom-attack-report, score-trend, quota and sentiment methods now use the verbs and paths in the OpenAPI spec (verified by `spec_conformance_test.go`, which pins all 75 Red Team operations). Changed: `ListAttacks` → `/v1/report/static/{job}/list-attacks`, `GetAttackDetail` → `…/static/{job}/attack/{id}`, `GetMultiTurnAttackDetail` → `…/static/{job}/attack-multi-turn/{id}`, `GetStaticReport`/`GetDynamicReport` → `…/{job}/report`, `ListGoals` → `…/dynamic/{job}/list-goals`, `ListGoalStreams` → `…/goal/{goal}/list-streams`, `GetStreamDetail` → `…/dynamic/stream/{id}`, all `CustomAttackReports` methods → `/v1/custom-attacks/report/…` and `/v1/custom-attacks/job/…`, `GetScoreTrend` now sends `target_id` as a query parameter, `UpdateSentiment` is a **POST**. `GetQuota` deliberately stays a **GET**: the spec says POST, but a live tenant returns 403 for POST and serves GET (verified 2026-10-01)
- **feat(redteam)**: `Reports.GeneratePartialReport`; `GetScoreTrend` accepts optional `ScoreTrendOpts` (date range); `GoalListOpts` gains `Skip`, `Limit`, `Search`
- **feat**: `AISecSDKError.StatusCode`, sentinel errors (`ErrNotFound`, `ErrUnauthorized`, `ErrForbidden`, `ErrBadRequest`, `ErrConflict`, `ErrRateLimited`) matched by `errors.Is`, and `aisec.IsNotFound`. Error message text is unchanged
- **fix**: `PANW_MGMT_ENDPOINT`, `PANW_MODEL_SEC_{DATA,MGMT}_ENDPOINT` and `PANW_RED_TEAM_{DATA,MGMT}_ENDPOINT` are now honored (they were documented but never read). Resolution is option → environment → default
- **feat**: injectable HTTP client — `HTTPClient` on `runtime.Opts`, `modelsecurity.Opts`, `redteam.Opts` and `aisec.WithHTTPClient` for the scan API. Token requests now use the same client and the caller's context, and cannot hang indefinitely
- **feat**: 429 responses are retried, honoring `Retry-After` (capped at 30 s); backoff sleeps stop when the context is cancelled
- **fix**: `Profiles.GetByID`, `Profiles.GetByName` and `DlpProfiles.Get` page through the whole list instead of looking only at the first 1000 items; their "not found" errors match `ErrNotFound`
- **fix**: caller-supplied identifiers are escaped as single path segments (a `/`, `?` or `#` in an ID can no longer alter the request path)
- **fix**: concurrent callers waiting on a failed token fetch receive the real error instead of a generic one; if the fetching caller's context ended, waiters fetch for themselves
- **fix**: `UploadPromptsCsv`, `DownloadReport`, `DownloadTemplate` return `*AISecSDKError` for local failures and share the single OAuth request pipeline (`internal.DoMgmtRaw`)
- **fix**: `integration_test.go` (build tag `integration`) compiled against a removed field; it builds again
- **chore**: release workflow now fails when the release tag does not match `aisec.Version`; removed an accidentally tracked empty hook log

## v0.5.0

- **feat**: add `EulaClient` sub-client with `GetContent`, `GetStatus`, `Accept` methods
- **feat**: add `InstancesClient` sub-client with 7 methods — `Create`, `Get`, `Update`, `Delete`, `CreateDevice`, `UpdateDevice`, `DeleteDevice`
- **feat**: add `ValidateAuth` method on `TargetsClient` for auth configuration validation
- **feat**: add `GetTargetMetadata`, `GetTargetTemplates`, `GetRegistryCredentials` convenience methods
- **feat**: add `UploadPromptsCsv` and `DownloadTemplate` methods on `CustomAttacksClient`
- **feat**: add typed auth config structs — `HeadersAuthConfig`, `BasicAuthAuthConfig`, `OAuth2AuthConfig` with `AuthConfigType` enum
- **feat**: add `WEBSOCKET` to `TargetConnectionType` and `ResponseMode` enums
- **fix**: `UpdateProfile` path corrected from `/context` to `/profile`
- **fix**: `GetPropertyValuesMultiple` changed from POST with body to GET with query param
- **fix**: `CreatePropertyValue` path removed erroneous `/create` suffix
- **fix**: `DashboardOverviewResponse` typed with `TotalTargets` + `TargetsByType` (was `map[string]any`)
- **fix**: `CustomPromptSetCreateRequest`/`UpdateRequest` `Properties` field renamed to `PropertyNames []string`
- **fix**: `CustomPromptSetVersionInfo` fully typed (was `map[string]any`)
- **fix**: `TargetProbeRequest` metadata fields typed as `*TargetMetadata`, `*TargetBackground`, `*TargetAdditionalContext`
- **fix**: `TargetResponse` now includes `NetworkBrokerChannelUUID`, `AuthConfigType`, `AuthConfig` fields
- **refactor**: split `models.go` into 7 domain files (`models_enums.go`, `models_target.go`, `models_scan.go`, `models_custom_attack.go`, `models_dashboard.go`, `models_eula.go`, `models_instance.go`)
- **chore**: update red team mgmt-plane spec to latest OpenAPI JSON
- **docs**: update red team API docs with all new endpoints and sub-clients

## v0.4.1

- **fix**: remove `omitempty` from 33 plain `bool` JSON struct tags — `false` was silently dropped during marshaling, causing Terraform state drift

## v0.4.0

- **breaking**: consolidate `aisec/management` and `aisec/scan` into unified `aisec/runtime` package — all import paths change
- **feat**: add `DefaultURLCategory`, `UrlDetectedAction`, `MaliciousCodeProtection` fields to `AppProtectionConfig`
- **feat**: add `DatabaseSecurity` field to `DataProtectionConfig` with `DatabaseSecurityConfig` type
- **refactor**: package structure now mirrors functional domains: `runtime`, `modelsecurity`, `redteam`
- **docs**: rename `management-api.md` to `runtime-api.md`, update all documentation

### Migration

```diff
- import "github.com/cdot65/prisma-airs-go/aisec/management"
- import "github.com/cdot65/prisma-airs-go/aisec/scan"
+ import "github.com/cdot65/prisma-airs-go/aisec/runtime"

- client, err := management.NewClient(management.Opts{...})
+ client, err := runtime.NewClient(runtime.Opts{...})

- scanner := scan.NewScanner(cfg)
+ scanner := runtime.NewScanner(cfg)
```

## v0.3.1

- **fix**: customer apps `List` endpoint changed from `/v1/mgmt/customerapp/tsg/{id}` to `/v1/mgmt/customerapps` per OpenAPI spec — resolves timeout
- **fix**: add missing `AgentApp`, `AiSecProfileName`, `ApiKeysDPInfo` fields to `CustomerApp` struct
- **breaking**: remove `Create` method from `CustomerAppsClient` (not in OpenAPI spec)
- **breaking**: remove redundant `CustomerAppWithKeyInfo` type (fields merged into `CustomerApp`)
- **docs**: add `CustomerApp`, `APIKeyDPInfo` type definitions to API reference
- **docs**: fix README service domain count

## v0.3.0

- **docs**: comprehensive runtime scanning examples — SyncScan, AsyncScan, QueryByScanIDs, QueryByReportIDs, tool event scanning, code scanning
- **docs**: full custom topics CRUD examples with profile topic-guardrails integration
- **docs**: end-to-end red team scanning workflow — target create, launch scan, reports, attacks, remediation, custom attacks
- **docs**: replace stub `examples/basic-scan/main.go` with working 5-step example
- **docs**: add Examples section to README with links to all example pages
- **docs**: fix stale User-Agent version string in scan-api.md
- **chore**: bump SDK version to 0.3.0

## v0.2.1

- **fix**: `ForceDelete` no longer errors when the API returns non-JSON on success — `DoMgmtRequest` tolerates non-JSON 2xx responses
- **docs**: add `docs/examples/profile-crud.md` with full end-to-end CRUD walkthrough and real API responses
- **docs**: add 7 missing Red Team methods to `docs/services/red-team-api.md`
- **docs**: document ForceDelete non-JSON response behavior

## v0.2.0

- **feat**: `Profiles.GetByID` — client-side filter over List (no dedicated API endpoint)
- **feat**: `Profiles.GetByName` — returns highest revision when multiple revisions share the same name
- **feat**: `ProfileAction` and `ToxicContentAction` typed enums for security profile actions
- **docs**: full documentation alignment with current codebase

## v0.1.1

- **Red Team targets**: align all target models with OpenAPI spec (`TargetCreateRequest`, `TargetUpdateRequest`, `TargetContextUpdate`, `TargetProfileResponse`, `TargetListItem`)
- **Runtime enums**: add `ProfileAction` (`allow`, `block`, `alert`, disabled) and `ToxicContentAction` (compound severity-threshold values) typed enums for all security profile action fields
- **Release CI**: add Go module proxy publish step to release workflow
- Remove `omitempty` from spec-required response fields across all packages

## v0.1.0 — Initial Release

- Project scaffolding and Go module setup
- GitHub Actions CI/CD (lint, test matrix, docs deploy, release validation)
- MkDocs Material documentation site
- Core package: constants, configuration, errors, utils
- HTTP client with exponential backoff retry and full jitter
- **Runtime API**: Scanner with SyncScan, AsyncScan, QueryByScanIDs, QueryByReportIDs
- **OAuth2 Client**: token caching, proactive refresh, 401/403 auto-retry, concurrent deduplication
- **Runtime API**: 8 sub-clients (profiles, topics, API keys, customer apps, DLP profiles, deployment profiles, scan logs, OAuth management)
- **Model Security API**: 3 sub-clients (scans, security groups, security rules) + PyPI auth
- **Red Team API**: 5 sub-clients (scans, reports, custom attack reports, targets, custom attacks) + 7 convenience methods
- Full feature parity with TypeScript SDK v0.6.7
