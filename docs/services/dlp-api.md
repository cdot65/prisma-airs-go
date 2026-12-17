# Enterprise DLP API (`aisec/dlp`)

The `aisec/dlp` package is the canonical Go client for Palo Alto Networks Enterprise DLP
(`https://api.dlp.paloaltonetworks.com`), covering all 12 Enterprise DLP resource families
(57 operations across v1, v2, and v4 routes) with OAuth2 `client_credentials` authentication.

## Authentication and Endpoint Resolution

Credentials resolve in order: constructor `Opts` -> `PANW_DLP_*` -> `PANW_MGMT_*`.
The API endpoint resolves in order: `Opts.Endpoint` -> `PANW_DLP_ENDPOINT` ->
`PANW_MGMT_DLP_ENDPOINT` -> `aisec.DefaultDLPEndpoint`.

```go
package main

import (
    "context"
    "fmt"
    "log"
    "time"

    "github.com/cdot65/prisma-airs-go/aisec/dlp"
)

func main() {
    client, err := dlp.NewClient(dlp.Opts{})
    if err != nil {
        log.Fatal(err)
    }
    ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
    defer cancel()

    profiles, err := client.DataProfiles.List(ctx, dlp.ListOptions{})
    if err != nil {
        log.Fatal(err)
    }
    fmt.Printf("Found %d data profiles\n", len(profiles.Content))
}
```

## Sub-Clients (12 Families, 57 Operations)

| Sub-Client | Base Path | Methods |
|---|---|---|
| `DataFilteringProfiles` | `/v2/api/data-filtering-profiles` | `List`, `ListAll`, `Get`, `Replace` |
| `DataPatterns` | `/v2/api/data-patterns` | `List`, `ListAll`, `Create`, `Get`, `Replace`, `Patch`, `Delete` |
| `DataProfiles` | `/v2/api/data-profiles` | `List`, `ListAll`, `Create`, `Get`, `Replace`, `Patch` |
| `Dictionaries` | `/v2/api/dictionaries` | `List`, `ListAll`, `Create`, `Get`, `Replace`, `Patch`, `Delete` |
| `Peripherals` | `/v2/api/peripherals` | `List`, `ListAll`, `Create`, `Get`, `Replace`, `Delete` |
| `OcrEnablement` | `/v2/api/ocr` | `Get`, `List`, `Update` |
| `EndpointPolicies` | `/v2/api/endpoint-policies` | `List`, `ListAll`, `Create`, `Get`, `Replace`, `Patch`, `Delete` |
| `DocumentTypes` | `/v2/api/document-types` | `List`, `ListAll`, `Create`, `Get`, `Replace`, `Patch`, `Delete` |
| `EdmDatasets` | `/v2/api/edm-datasets` | `List`, `ListAll`, `Get`, `Delete` |
| `Reports` | `/v1/public/report/{reportId}` | `Get` |
| `Incidents` | `/v4/api/incidents` | `Query`, `Results`, `Export`, `Update`, `Get` |
| `LegacyIncidents` | `/v1/api/incidents`, `/v2/api/incidents` | `List`, `Get`, `SetAssignee`, `SetNotes`, `DeleteNotes`, `SetResolutionStatus`, `ListAssignees`, `SaveAssignee`, `GetAssignee` |

## PATCH Semantics and Multipart Uploads

- `Patch` methods send `Content-Type: application/merge-patch+json` (RFC 7396). Use
  `aisec.Value(v)` to update a field and ``aisec.Null[T]()`` to clear a clearable field.
- `Dictionaries.Create`/`Replace` and `DocumentTypes.Create` send `multipart/form-data`
  with validated `metadata.json` (`json` part) and explicit binary file parts.
- `Incidents.Get` rejects sibling route names (`"download"`, `"management"`) before
  authentication; `LegacyIncidents` mutation methods reject `"assignee"`.
- Mutations (`POST`, `PUT`, `PATCH`, `DELETE`) never automatically retry on errors.

## Tolerant Detection Rule Decoding

Live Enterprise DLP responses on `DataProfiles` may return novel detection `rule_type`
values. `DataProfilesClient` validates responses tolerantly and preserves unknown rule
objects losslessly for round-trip marshaling, while request validation on `Create` and
`Replace` remains strictly closed.

## Backwards Compatibility with `runtime.Client.DLP`

Existing callers using `runtime.Client.DLP` (`DataFilteringProfiles`, `DataPatterns`,
`DataProfiles`, `Dictionaries`) continue to work unchanged and share the parent
`runtime.Client` OAuth token cache. Call `runtimeClient.DLP.Canonical()` to access all
12 sub-clients with the same shared OAuth lifecycle.

See the [generated DLP reference](../reference/generated/dlp.md) and
[DLP schema catalog](../reference/generated/dlp-schema.md) for full type declarations.
