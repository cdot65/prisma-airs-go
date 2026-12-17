# IAM (Scopes and Access Policies)

The canonical `aisec/iam` package manages Strata Cloud Manager (SCM) IAM scopes
(`/iam/v1/scopes`) and IAM access policies (`/iam/v1/access_policies`). It uses
SCM OAuth2 client credentials with the `x-tsg-id` header on API requests (never
sent to the token endpoint).

Credentials resolve in order: constructor options (`iam.Opts`), `PANW_IAM_*`
environment variables, then `PANW_MGMT_*` fallback environment variables. The
base URL defaults to `https://api.apps.paloaltonetworks.com/iam/v1` and can be
overridden with `Opts.Endpoint` or `PANW_IAM_ENDPOINT`.

## Quick example

```go
package main

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/cdot65/prisma-airs-go/aisec/iam"
)

func main() {
	client, err := iam.NewClient(iam.Opts{})
	if err != nil {
		log.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	scopes, err := client.Scopes.List(ctx)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("IAM scopes: %d\n", scopes.Count)

	policies, err := client.AccessPolicies.List(ctx, iam.AccessPolicyListOptions{
		Role: "superuser",
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Superuser access policies: %d\n", policies.Count)
}
```

## Sub-clients and operations

| Sub-client | Path | Operations |
| --- | --- | --- |
| `Scopes` | `/scopes` | `List`, `Get`, `Create`, `Update`, `Delete`, `BindWorkspace`, `BindResource`, `UnbindWorkspace`, `UnbindResource` |
| `AccessPolicies` | `/access_policies` | `List`, `Get`, `Create`, `Delete`, `AssignScope` |

## Scope resource bindings

Prisma AIRS workspace bindings use `resource_type: "airs_workspace"`
(`iam.ResourceTypeAIRSWorkspace`) paired with the workspace's **UUID** (not its
`ws-...` Gateway slug). Unset `Metadata` (`nil`) is omitted on the wire;
explicit non-nil metadata slices (including `[]any{}`) are preserved verbatim.

- `BindWorkspace(ctx, scopeName, workspaceUUID)` validates `aisec.IsValidUUID`,
  reads the current scope, appends `{"resource_type":"airs_workspace","resource_id":"<uuid>"}`
  if absent, and `PUT`s the scope while preserving existing resources and description.
- `BindResource(ctx, scopeName, resource)` idempotently binds any resource type.
- `UnbindWorkspace` and `UnbindResource` idempotently remove matching bindings
  while preserving unrelated bindings and scope description.
- `GenerateWorkspaceScopeName(workspaceName)` generates a valid
  `ws_<normalized>_<6-alphanum>` scope name locally without contacting SCM.

## Access policies and PRN helpers

`AccessPolicies` assigns roles (`superuser`, `view_only_admin`, or custom role
slugs) to user emails or service-account principals on a tenant or scope PRN:

- `TenantResourcePRN(tsgID)` formats `prn:<tsgID>::::`.
- `ScopeResourcePRN(tsgID, scopeName)` formats `prn:<tsgID>::::<scopeName>`.
- `ValidateAccessPolicyID(id)` validates policy identifiers before dispatch.
- `AssignScope(ctx, iam.AssignScopeInput{Principal, Role, ScopeName})` builds
  the scope PRN from the client's configured TSG ID and creates the access policy.

All mutating operations (`POST`, `PUT`, `DELETE`) execute with `NumRetries = 0`
to avoid duplicate assignments or ambiguous replays.

## Gateway compatibility

`gateway.Client.IAMScopes` delegates to `aisec/iam.ScopesClient` and shares the
Gateway client's OAuth token cache. Existing `gateway.IAMScope*` types remain
available as aliases to `aisec/iam`.
