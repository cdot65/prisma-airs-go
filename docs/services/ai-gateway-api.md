# AI Gateway

`aisec/gateway` covers twelve resource families and all 88 CRUD/lifecycle
operations selected from the pinned October 2026 Gateway specification. It uses
SCM OAuth with the `x-tsg-id` header. Existing resource methods remain available. The v0.8.0 TypeScript parity
additions below add workspace/IAM provisioning and separately authenticated inference. Credentials resolve from constructor options, then
`PANW_AI_GW_*`, then `PANW_MGMT_*`.

```go
import (
    "context"
    "github.com/cdot65/prisma-airs-go/aisec/gateway"
    "github.com/cdot65/prisma-airs-go/aisec/gateway/schema"
)

client, err := gateway.NewClient(gateway.Opts{})
if err != nil { return err }
configs, err := client.Configs.List(context.Background(), schema.ConfigsListOptions{
    WorkspaceID: "existing-workspace-uuid",
})
```

| Client | Plane | Operations |
|---|---|---|
| `Configs` | data | CRUD, immutable version history |
| `Guardrails` | data | CRUD, list/sync/upsert MCP server mappings |
| `OrgGuardrails` | admin | CRUD, list/sync/upsert MCP server mappings |
| `Providers` | data | CRUD, explicit workspace query scope |
| `Integrations` | admin | CRUD, model selection, workspace bindings |
| `MCPIntegrations` | admin | CRUD, bindings, capabilities, sync metadata |
| `MCPServers` | data | CRUD, connectivity test, capabilities, user access, connections |
| `APIKeys` | data | CRUD, explicit rotation, service/user ownership routes |
| `UsageLimits` | data | CRUD, list counters, explicit owned-counter reset |
| `RateLimits` | data | CRUD |
| `SecretReferences` | admin | CRUD for external secret references |
| `Deployments` | admin | CRUD with archival delete, connectivity ping |
| `EgressAllowlist` | admin | CRUD for organisation-wide allowed egress domains |
| `AccessPolicies` *(experimental)* | data / explicit key | Experimental Portkey `/policies/access` CRUD (distinct from canonical `aisec/iam.AccessPoliciesClient`) |

The data base defaults to `https://api.apps.paloaltonetworks.com/ai_gw/v2`;
the admin base defaults to `https://api.apps.paloaltonetworks.com/ai_gw/admin/v2`.
Override them with `DataEndpoint`, `AdminEndpoint`, or the corresponding
`PANW_AI_GW_DATA_ENDPOINT` / `PANW_AI_GW_ADMIN_ENDPOINT` variables. Org guardrail
paths are relative to the admin base; `/admin/v2` is applied once. `HTTPClient`
overrides both API and token transports. Both planes share one token cache.

## Models and updates

Request, receipt and read models live in `aisec/gateway/schema`. Optional
non-null fields use pointers; optional nullable fields use `aisec.Optional[T]`.
Use `aisec.Value(value)` for a value, `aisec.Null[T]()` for explicit null, and an
unset optional to omit it. Pointer-to-false, pointer-to-zero, and pointer-to-empty
collections remain explicit on the wire. The service validates semantic limits.
`AdditionalFields` preserves unmodeled JSON fields and cannot override known
fields. It supports future service metadata without losing typed current fields.

Configuration fields use `schema.JSONDocument`. Reads preserve either an object
or a JSON-encoded string. `Decode(&value)` reads the object; `NewJSONDocument(value)`
creates a document for writes. Malformed documents return a wrapped SDK error
and no partial result. Whole config documents replace prior nested contents:
include every routing setting you intend to retain when updating a config.

PUT generally updates supplied top-level fields. Nested documents can replace
stored contents. Workspace/deployment bindings merge unless the explicit override
flag selects replacement; explicit removals and empty collections have distinct
semantics. The SDK performs only the requested operation. The Terraform provider
owns refresh, reconciliation, timeouts, dependency ordering and state.

Create responses are receipts. Read the resource explicitly for its current
stored representation. API-key create/rotate and deployment create return
one-time secret material. Capture it once; subsequent reads may return masked
values. The SDK never synthesizes, logs or automatically rotates those secrets.

## SCM compatibility and scope

The generic upstream servers/auth differ from SCM deployment. Source artifacts
remain unchanged; `specs/gateway_scope.json`, the generator and `API_ISSUES.md`
record selection/routing and observed compatibility fields. Config reads and
creation receipts accept both the upstream envelope and flat SCM records. SCM
config listing needs an explicit workspace query absent from the generic spec.

The combined `/api-keys` collection returned 403 live. Use
`APIKeys.ListForKind(ctx, gateway.APIKeyService, options)` and the corresponding
`GetForKind`, `UpdateForKind`, `DeleteForKind`, `RotateForKind` methods. User keys
use `gateway.APIKeyUser`; `Create` takes the kind explicitly. Canonical generic
methods remain available without automatic route fallback or ownership changes.

For org integrations, create with the numeric TSG as `OrganisationID`, then
explicitly grant the new integration access to a workspace through `SetWorkspaces`
before creating a provider/MCP server there. A read's internal organisation UUID
is a different identifier. Workspace-scoped integration creation returned 403 on
the tested tenant. Provider selection must use the matching catalog UUID; Azure
OpenAI and OpenAI are separate provider families.

Deployment delete archives the record; archived deployments can remain listed.
`Ping`/MCP `Test` are explicit connectivity operations. No infrastructure is
installed or provisioned. Inference uses its own API key and explicit endpoint. SCM OAuth is used for
management and IAM; it is never sent to the inference endpoint.

[Live evidence and limits](../developer/live-verification.md) separate disposable
CRUD verification from mock-only helpers requiring traffic, real third-party
credentials, connected infrastructure or user consent.

## Workspace scoping (`WithWorkspace` / `WithoutWorkspace`)

Use `client.WithWorkspace(workspaceUUID)` (or `Opts.WorkspaceID`) to bind a workspace UUID to a derived Gateway client without mutating the parent client. Both clients share the same OAuth token cache and HTTP client.

When a workspace UUID is active, the SDK injects `workspace_id=<uuid>` into the query string of all 43 workspace-bound control-plane operations across `Configs`, `Guardrails`, `MCPServers`, `Providers`, `RateLimits`, and `UsageLimits` — including `Get`, `Update`, `Delete`, and sub-resource calls that do not accept a separate list-options struct. If a caller explicitly passes a non-empty `WorkspaceID` in method options, the per-call option takes precedence without duplicating `workspace_id`.

Org- and admin-plane clients (`OrgGuardrails`, `Integrations`, `MCPIntegrations`, `SecretReferences`, `Deployments`, `EgressAllowlist`, `Organisations`, `Plugins`, `AuditLogs`, `Workspaces`, `IAMScopes`, `WorkspaceService`) and unscoped routes (`APIKeys`, `LogExports`, `Telemetry`, `Guardrails.GetCatalog`) never receive an injected `workspace_id`. Call `client.WithoutWorkspace()` to derive an unscoped client. Invalid non-UUID values passed to `WithWorkspace` fail closed with `aisec.UserRequestPayloadError` before authentication or network dispatch.

```go
scoped := client.WithWorkspace("existing-workspace-uuid")
cfg, err := scoped.Configs.Get(ctx, "my-config-slug")
```

## Egress allowlist, tags, and official secret redaction

`client.EgressAllowlist` manages the organisation-wide allowed egress domain list (`/egress-allowlist` on the admin plane) with `List`, `Create`, `Get`, `Update`, and `Delete`. Updates require at least one of `Domain` or `Description`; pass `aisec.Null[string]()` for `Description` to clear it.

`Integrations`, `MCPIntegrations`, and `MCPServers` models expose optional nullable `Tags` (`aisec.Optional[map[string]string]`) on create, update, get, and list item responses, and a JSON-encoded `Tags` query filter (`*string`) on list options. Use `gateway.MCPTagsFilter(map[string]string{"env": "prod"})` to encode a deterministic sorted filter string.

`RedactAIGatewaySecrets` combines the pinned TypeScript secret catalog with official Gateway specification additions (including `configurations.oauth_client_secret` on `integrations.create`, `integrations.update`, and `providers.get`) without mutating caller inputs.

## Workspace Service and 4-step provisioning

On Strata Cloud Manager (SCM) tenants, use `client.WorkspaceService` targeting
the dedicated AIRS Workspace Service
(`https://api.sase.paloaltonetworks.com/airs/workspace/v1/workspaces`). Requests
authenticate with SCM OAuth2 bearer tokens and intentionally omit the `x-tsg-id`
header (override the base URL with `Opts.WorkspaceServiceEndpoint` or
`PANW_WORKSPACE_SERVICE_ENDPOINT`).

`WorkspaceService` exposes `List`, `Create`, `Get`, `Update`, and the 4-step
`Provision` orchestrator:

1. **Create or reuse IAM scope** (`POST /iam/v1/scopes` or `GET /iam/v1/scopes/{name}` when `ExistingScope: true`).
2. **Create workspace** (`POST /airs/workspace/v1/workspaces`, zero retries). On an explicit 4xx rejection (excluding 408/425/429), a newly created scope is cleaned up best-effort; existing scopes and ambiguous 5xx/transport failures retain the scope.
3. **Bind and verify** `resource_type: "airs_workspace"` + workspace UUID via `aisec/iam.ScopesClient.BindWorkspace`, verifying the binding is present on the scope.
4. **Assign IAM access policies** (optional `RoleAssignments`) via `aisec/iam.AccessPoliciesClient.AssignScope` using `prn:<tsgID>::::<scopeName>`, recording every succeeded policy in `Result.AccessPolicies` so partial failures remain fully recoverable.

> **Non-deletable lifecycle:** The AIRS Workspace Service does not support hard-delete (`DELETE` returns HTTP 405). Once Stage 2 creates a workspace, `Provision` retains both the workspace and scope identities in `WorkspaceServiceProvisionResult` and `WorkspaceServiceProvisionError`.

### Legacy Gateway Admin `Workspaces` client

`client.Workspaces` (`/ai_gw/v2/workspaces` and `/ai_gw/admin/v2/workspaces`)
remains available for backwards compatibility on standalone Gateway deployments.
Live SCM-managed tenants reject writes to `/ai_gw/admin/v2/workspaces` with HTTP
403 `AB03` ("Workspaces are managed in Strata Cloud Manager"); prefer
`client.WorkspaceService` for SCM tenants.

`Workspaces.Provision` creates an IAM scope, creates the admin-plane workspace,
then binds the workspace **UUID** (`resource_type: "airs_workspace"`, omitting
unset `metadata`) to the scope. `ScopeName` can be generated;
`WorkspaceProvisionOptions{ExistingScope: true}` reuses a named scope. Existing
bindings and the scope description survive. This does not assign a service-account
role or access policy; use `client.WorkspaceService.Provision` or the canonical
[IAM package](iam-api.md) (`aisec/iam`) for `/iam/v1/access_policies`
assignments. A newly created workspace may require admin-plane reads until the
caller receives its scope grant.

These routes were recovered from TypeScript v0.34.0 and earlier vendor Git history.
The vendor removed workspace/SCIM paths “per engineering”; this surface is kept
separate from current OpenAPI coverage. IAM DELETE was verified for disposable dedicated scopes on 2026-10-03; scopes with unrelated bindings or access policies require separate lifecycle verification.

Provision failures return both a partial `WorkspaceProvisionResult` and a
`WorkspaceProvisionError` with the failed stage and cleanup outcome. Definite
workspace rejection permits best-effort cleanup of a newly created scope; ambiguous
outcomes retain it, and binding failures retain both objects. Ambiguous POST outcomes are not retried; the shared OAuth transport may refresh and replay once after explicit 401/403 rejection.

Workspace reads default to the data plane; use `WorkspaceAdmin` for tenant-wide reads.
Delete archives the workspace. List with `Status: "archived"` to inspect it; detail
reads may return 404. The list preserves `Total`/`HasMore`; the captured contract
provides no paging parameters.

## Other management and telemetry additions (v0.8.0)

`Organisations`, `Plugins` and `AuditLogs` use the admin plane. `LogExports` and
`Telemetry` use the data plane. `Guardrails.GetCatalog` returns evaluator definitions;
`Integrations.Catalog` and `ResolveProviderID` resolve provider catalog UUIDs.
`CustomHostConfiguration` builds typed integration settings for a self-hosted model.

Audit log `request_body` is **unredacted** and can contain API keys or private keys;
masked `request_headers` do not protect it. Avoid logging or forwarding complete
audit records. Parse request bodies and apply the matching operation's
`RedactAIGatewaySecrets` rules before displaying them.

Telemetry includes charts, grouping, filter boundaries and logs. Use a workspace
**slug**, numeric tenant ID, and `TelemetryWindow`. Time strings carry numeric
offsets; costs are in cents. Pointer filters preserve explicit zero; metadata is a
native map. Log pages use `CurrentPage`/`PageSize`, not offset aliases.

## Inference, streams and realtime (v0.8.0)

`NewInferenceClient` requires its own endpoint and runtime key, supplied explicitly
or through `PANW_AI_GW_INFERENCE_ENDPOINT` / `PANW_AI_GW_INFERENCE_API_KEY`.
`Opts.Inference` optionally attaches it to the management client;
`RuntimeInference()` returns an error when it is not configured.

The client covers chat, completions, embeddings, images, audio, files, batches,
fine-tuning, prompts, logs, feedback, Responses, Anthropic Messages (`CreateMessage`,
`CountMessageTokens`), and Decisions (`CreateDecisions`). OpenAI-compatible runtime
models live in `aisec/parity/schema` (`NewChatRequest` is a text-chat convenience);
official December 2026 Messages and Decisions models (`CreateAnthropicMessageRequest`,
`CountMessageTokensRequest`, `CreateDecisionsRequest`) live in `aisec/gateway/schema`.
Because the official specification documents JSON responses only for `POST /messages`,
`CreateMessage` rejects `Stream: true` before sending.
Multipart methods use `RuntimeFile`, and binary responses preserve bytes and headers.

### Experimental Portkey access policies (`AccessPoliciesClient`)

`gateway.AccessPoliciesClient` covers the experimental Portkey-compatible
`/policies/access` CRUD contract (`Create`, `List`, `Get`, `Update`, `Delete`) for
MCP server and provider rules. It is separate from canonical Strata Cloud Manager
IAM access policies in [`aisec/iam`](iam-api.md) (`/iam/v1/access_policies`).

- Use `client.AccessPolicies` when routing through SCM OAuth (`Authorization` + `x-tsg-id`).
- Use `gateway.NewAccessPoliciesClient(gateway.AccessPoliciesOpts{Endpoint, APIKey})`
  when targeting an explicit Portkey control-plane endpoint with `x-portkey-api-key`.
- Mutations never automatically replay, redirects are disabled on key-authenticated
  clients, and HTTP `409 Conflict` responses on `Update` are returned unchanged.

Use the separate `StreamChatCompletion`, `StreamCompletion`, `StreamPromptCompletion`
and `StreamResponse` methods for SSE. Call `Close` when ending consumption early.
Streams validate events and require a terminator; unexpected EOF is an error.
Realtime requires a caller-supplied `WebSocketFactory` adapter. Its socket must honor
contexts, reject redirects/compression, and enforce frame limits. Provider error
events remain events rather than being reported as a successful model session.

Retries default to zero for billable inference. Redirects are disabled, and routing
headers cannot override authentication. Public model pricing uses the separate,
unauthenticated `NewModelPricingClient` with an explicit endpoint.

`BuildDottedObject`/`SetDottedValue` build immutable native configuration objects.
`RedactAIGatewaySecrets` masks an explicit operation's request/response secrets in a
clone; API return values are not automatically redacted.

See [TypeScript parity and verification](../developer/typescript-parity.md) and
[workspace and inference examples](../examples/gateway-workspaces-inference.md).

## Clearing workspace settings (v0.8.1)

Use `Workspaces.ClearSettings(ctx, workspaceID, WorkspaceClearSettingsRequest{Defaults: true, UsageLimits: true, RateLimits: true, Icon: true})` to clear selected settings owned by the caller. Refetch to verify normalization. The verified admin-plane bodies are `defaults: {config_id: null, metadata: {}}`, `usage_limits: null`, `rate_limits: []`, and `icon: ""`. The defaults contract covers config_id and metadata only; unreadable controls such as allow_config_override are not included. The helper does not delete routing configs or standalone policies. Observed blank description updates preserve the previous description on the observed deployment, so description clearing is not offered.

Disposable SCM HTTP verification on 2026-10-03 established these bodies, workspace label renaming with stable UUID/slug, workspace archival, dedicated IAM scope deletion, and child-config access using the existing tenant-root account. Access-policy assignments remain separate prerequisites; no user invitations or assignments were performed.
