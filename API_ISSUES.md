# API Issues Discovered During E2E Testing

## Live recheck — 2026-10-01

The October alignment rechecked temporary topic/profile CRUD and API-key
creation, regeneration, and deletion. Topics/profile/API-key deletes return JSON
strings under application/json. Ordinary profile/API-key deletion now uses the
same string-or-object adapter while still requiring JSON; force/profile/topic
text exceptions remain explicit. The topic force route is
`/v1/mgmt/topic/{id}/force`; `/topic/force/{id}` returned 403. Key regeneration
uses `/v1/mgmt/apikey/regenerate/{id}` and returns a replacement key ID. Existing
TSG-qualified and new unqualified profile/topic/key listing routes both returned
200. See `docs/developer/live-verification.md` for evidence; the historical entries
below retain their original dates and have not all been rechecked.

Issues found while running integration tests against the live AIRS API (2026-03-21).
These are API-side behaviors, not SDK bugs.

> **Status note (2026-10-01):** this file records the 2026-03-21 run and has not been re-verified since. Some items predate SDK fixes (for example `OAuth.GetToken` is now a POST per the spec, and `CustomerApps.List` moved to `/v1/mgmt/customerapps`). Re-test before relying on a specific timeout claim.

## Management API

### 1. Single-resource GET endpoints timeout (30s+)
- `GET /v1/mgmt/profile?profile_name=<name>` — times out at 30s
- `GET /v1/mgmt/dlpprofiles/<id>` — times out at 30s
- `GET /v1/mgmt/oauth/client_credential/accesstoken` — times out at 30s
- List endpoints for the same resources work fine within 2-5s
- **Impact:** Cannot use GetByName, DlpProfiles.Get, or OAuth.GetToken reliably

### 2. Topic Update (`PUT /v1/mgmt/topic/<id>`) times out
- Even with 2-minute timeout, the update never returns
- Topic was successfully created and listed
- **Impact:** Topics cannot be updated via API

### 3. Topic Delete returns unparseable JSON
- `DELETE /v1/mgmt/topic/<id>` returns a response body that fails JSON parsing
- SDK error: `failed to parse response JSON`
- The delete may succeed server-side despite the parse error
- **Impact:** Cleanup of test topics may leave orphaned resources
- **SDK compatibility update (v0.5.2, 2026-10-01):** topic deletion accepts JSON strings, message objects, empty bodies, and plain text, including text mislabeled as JSON. Malformed structured bodies still fail. These cases are covered by mock tests; the original live body and Content-Type were not recorded, so their format remains unknown. Integration delete responses now log a bounded body prefix and Content-Type for the next authorized live run.

### 4. ScanLogs endpoint unresponsive
- `POST /v1/mgmt/scanlogs` consistently times out (>2min)
- Previously documented, still unresolved
- **Impact:** ScanLogs.List unusable

## Red Team API

### 5. Target Update requires undocumented fields
- `PUT /v1/targets/<uuid>` requires `api_endpoint_type` and `response_mode` in the request body
- Error: `"No configuration found for APPLICATION + CUSTOM + None + None"`
- These fields exist in `TargetCreateRequest` but not in `TargetUpdateRequest`
- **Impact:** SDK `TargetUpdateRequest` struct needs `APIEndpointType` and `ResponseMode` fields

### 6. Target List filters out DRAFT targets
- Newly created targets with DRAFT/unvalidated status don't appear in `GET /v1/targets` list
- Must use direct `GET /v1/targets/<uuid>` to retrieve them
- **Impact:** Users may not see newly created targets in list results

### 7. Target Create has undocumented validation rules
- `request_json` must contain `{INPUT}` placeholder
- `response_json` must contain `{RESPONSE}` placeholder
- `response_key` must be set
- None of these are documented in the OpenAPI spec
- **Impact:** Users get opaque validation errors without guidance

## Model Security API

No issues found — all CRUD operations work correctly.

## Scan API

No issues found — sync scan, async scan, query by scan/report IDs all work correctly.

## October 2026: Red Team scan metadata route returns validation error

Pinned data-plane specification documents `GET /v1/scan/scan-metadata` with no
parameters and a free-form JSON object response. On 2026-10-01 the selected
production tenant returned HTTP 422 (`code: validation_error`,
`message: Request validation failed`) with no parameter details. The alternative
`/v1/scan-metadata` and trailing-slash route returned 403, and
`/v1/scan/metadata` returned 422. A generic job route shadowing the static route
is a possibility, not a confirmed cause. Keep the documented path, expose the
typed error, and retain a strict live assertion until the service is corrected.
No successful live metadata response has been recorded.

## October 2026: Gateway SCM deployment differences

The supplied Gateway contract describes generic Portkey servers/bearer auth.
SCM uses `/ai_gw/v2` and `/ai_gw/admin/v2` with shared SCM OAuth and `x-tsg-id`.
All twelve selected resource-family listings passed live on 2026-10-01.

* Config listing requires `workspace_id`; the generic source omits its query.
  Config detail/create/update can return flat records instead of the source's
  envelope. Config documents and integration `configurations` can arrive as
  JSON-encoded strings. `JSONDocument` preserves the wire form and validates it.
* Combined `/api-keys` returned 403. Explicit `/api-keys/service` and
  `/api-keys/user` routes worked; service-key CRUD/rotation were verified live.
  The SDK exposes `...ForKind` operations without automatic fallback.
* Org integration writes use the numeric TSG, not the internal organisation UUID
  returned by reads. `CreateIntegrationRequest.OrganisationID` and API-key
  `CreateAPIKeyObject.Type` are SCM write fields omitted from the generic source.
* Workspace-scoped integration creation returned 403 on this tenant. Org
  integration creation plus an explicit workspace binding worked for providers
  and MCP servers. There is no automatic provisioning or binding in the SDK.
* Deployment deletion archives rather than removes the resource. Create receipts
  return one-time credentials/client auth distinct from masked detail reads.
* Validation failures can wrap their message in `{success:false,data:{message}}`;
  HTTP SDK errors now retain that reason and the original status.

Unmodeled fields are retained in `AdditionalFields`. Curations are in the model
generator and reviewed scope manifest; original pinned source files are unchanged.

## Customer-app update deployment code (2026-10-02 live finding)

The published v0.6.0 management update model omits `auth_code`, but a disposable live customer-app update on redtail-prod requires it. The pinned snapshot remains unchanged; the curated update request fixture records this live exception.

The v0.6.1 fix adds optional `UpdateAppRequest.AuthCode`. When omitted, `CustomerApps.Update` uses the supported paginated list route and matches `customer_app_id`, accepting only one distinct nonempty associated deployment code. Missing or ambiguous codes return typed errors; callers can supply an explicit code. The legacy name-based single-app GET returned 403 with the same superuser credentials, while list succeeded.

Provider app import/update/delete and external-deletion tests passed with an isolated Go workspace using this candidate. Published v0.6.0 remains unchanged; the owner approved v0.6.1 publication, followed by provider repinning and a published-module live rerun. No inference requests or production app changes were used.

Customer-app DELETE can also return a JSON-string success body rather than the typed response object. The provider treats a 2xx decode error as provisional and verifies absence through List. Correcting that SDK delete response remains separate from this update fix.

## Unreleased TypeScript parity contracts

TypeScript v0.34.0 supplies recovered request/response contracts in
`specs/contracts/typescript-parity.json`, with source commit and file hashes.
They are outside the current vendor OpenAPI denominator. Workspace/IAM routes
were recovered after vendor removal “per engineering”; IAM DELETE is inferred,
unverified, and never treated as successful cleanup on 404/405. Workspace list
retains total/has_more but does not invent undocumented paging parameters.

The TypeScript inventory emits an expression for the shared organisation auth
settings path. `export_typescript_parity.mts` resolves the two calls to the
captured `/organisations/{tsgId}/auth-settings` path. Synthetic contract fixtures
are labelled separately from the 49 retained inference wire fixtures. Their
rounded JavaScript int64-minimum seed is set to representable zero during test
execution only; original fixture bytes remain unchanged and hash-pinned.

Red Team responses may contain current `total_items` or legacy `total`; collectors
prefer the current total. AgentGuard scan listing additionally preserves the
TypeScript-captured browser `isBackgroundRefresh` flag, including false, without
changing the supplied preview contract snapshots.

## December 2026 vendor spec refresh (`pan.dev@5c22b41`, `openapi@22c32c3`)

Vendor OpenAPI snapshots in `specs/manifest.json` were refreshed from the October 2026
baseline to `PaloAltoNetworks/pan.dev@5c22b41` and `PaloAltoNetworks/openapi@22c32c3`,
adding Enterprise DLP v1 (`dlp-v1.yaml`, 5 ops) and v2 (`dlp-v2.yaml`, 52 ops) while
leaving all 21 `aisec/agentguard` public-preview operations and snapshots byte-identical.

Curations recorded in `scripts/schema_models.py` (favoring `scm-sdk-rs` 0.7.0 as primary
source of truth where upstream specs differ or introduce breaking schema changes):

* **Red Team Network Broker path rename:** `pan.dev@5c22b41` renamed
  `prisma-airs-redteam/network-broker/AIRS-Red-Teaming-Network-Broker.yaml` to
  `nb-openapi.yaml`; `scripts/spec_snapshot.py` pins the new upstream path while keeping
  the normalized `specs/contracts/redteam-broker.json` contract name stable.
* **Model Security cross-plane enum reconciliation:** `model-data` and `model-mgmt`
  declare `AnalysisType` with a punctuation-only description mismatch (`WildFire. dynamic`
  vs `WildFire dynamic`) and `SupplyChainArtifactType` as `["SKILL"]` on the data plane vs
  `["MODEL", "SKILL"]` on the management plane. `scripts/schema_models.py` reconciles
  cross-plane open string enums to the superset value list (`["MODEL", "SKILL"]`) so both
  planes share a single Go schema package cleanly.
* **Gateway `workspace_id` option compatibility:** `openapi@22c32c3` marks `workspace_id`
  as `required: true` on control-plane query parameters (`GuardrailsListOptions`,
  `Providers*Options`, `MCPServers*Options`, `RateLimitsListOptions`,
  `UsageLimitsListOptions`). `scripts/schema_models.py` keeps `WorkspaceID` optional
  (`*string`) on Gateway `*Options` structs (other than `ConfigsListOptions`, which has
  always used `string`) to preserve source compatibility and allow `Client.WithWorkspace`
  to inject `workspace_id` cleanly.
* **Gateway tags curation:** `openapi@22c32c3` introduces `tags` across Integrations,
  MCPIntegrations, and MCPServers; `scripts/schema_models.py` reconciles via `setdefault`
  keeping `Tags aisec.Optional[map[string]string]` on resource models and `Tags *string`
  on list options.
* **Pending Model Security Supply Chain operations:** The 21 new Model Security Supply
  Chain operations (`9 data` + `12 mgmt` in `model-data.json` / `model-mgmt.json`) were
  implemented and pinned in `aisec/modelsecurity/spec_conformance_test.go` in `#114`.
* **Enterprise DLP schema & live-wire curations (`#115`):**
  * `dlp-v2.json` contains a circular `PeripheralRequest` `oneOf` ↔ `*PeripheralRequest`
    `allOf` reference and Springdoc Java `JsonNullable<T>` wrapper objects
    (`{"present": bool, "undefined": bool}`) on `DocumentTypePatchRequest` and
    `EndpointPolicyPatchRequest`. `scripts/schema_models.py` breaks the `PeripheralRequest`
    cycle and unwraps `JsonNullable<T>` fields into native RFC 7396 merge-patch
    `aisec.Optional[T]` fields matching `scm-sdk-rs` 0.7.0.
  * Live Enterprise DLP returns Unix epoch millisecond numbers (e.g. `1796598219280`) for
    `AuditResponse.created_at` / `updated_at` despite `dlp-v2.json` declaring `type: string`;
    `scripts/schema_models.py` curates both fields to `anyOf: [string, number]` (nullable).
  * Live `GET /v2/api/ocr` returns a JSON array (`[{...}]`) even when `target-service-name`
    is specified, despite `dlp-v2.json` declaring a single object. `OcrEnablementClient.Get`
    and `OcrEnablementClient.List` normalize both object and array wire shapes cleanly.
  * Live Enterprise DLP `DataProfileResponse` can include detection rules with novel
    `rule_type` values; `aisec/dlp` uses tolerant response validation
    (`TolerantDataProfileResponseSchema` / `TolerantPageDataProfileResponseSchema`) and
    lossless raw-JSON decoding for response detection rules while keeping request validation
    (`AdvancedDataProfileRequestSchema`) strictly closed.
