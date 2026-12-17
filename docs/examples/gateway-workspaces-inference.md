# Gateway workspaces and inference (v0.8.0)

Install SDK v0.10.0 as described in [parity status](../developer/typescript-parity.md).
SCM management credentials and the inference runtime key are separate.

## Provision an AIRS Workspace Service workspace (4-step)

On SCM-managed tenants, use `client.WorkspaceService.Provision` to create (or
reuse) an IAM scope, create the workspace via `/airs/workspace/v1/workspaces`,
bind `resource_type: "airs_workspace"` + workspace UUID, and optionally assign
IAM access policies in one orchestrated flow. Because the Workspace Service does
not support hard-delete (HTTP 405), inspect partial identities on failure.

```go
package main

import (
    "context"
    "fmt"
    "log"
    "os"
    "time"

    "github.com/cdot65/prisma-airs-go/aisec"
    "github.com/cdot65/prisma-airs-go/aisec/gateway"
)

func main() {
    client, err := gateway.NewClient(gateway.Opts{})
    if err != nil { log.Fatal(err) }
    ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
    defer cancel()
    result, err := client.WorkspaceService.Provision(ctx, gateway.WorkspaceServiceProvisionRequest{
        Name:        "My workspace",
        Description: aisec.Value("Managed via AIRS Workspace Service"),
        RoleAssignments: []gateway.WorkspaceScopeRoleAssignment{
            {Principal: os.Getenv("PANW_MGMT_CLIENT_ID"), Role: "superuser"},
        },
    }, gateway.WorkspaceServiceProvisionOptions{})
    if result != nil {
        fmt.Printf("Scope: %s\n", result.ScopeName)
        if result.Workspace != nil {
            fmt.Printf("Workspace UUID: %s; status: %s\n", result.Workspace.ID, result.Workspace.Status)
        }
        fmt.Printf("Assigned policies: %d\n", len(result.AccessPolicies))
    }
    if err != nil { log.Fatal(err) }
}
```

## Legacy Gateway Admin workspace provisioning

For non-SCM deployments that still accept writes on `/ai_gw/admin/v2/workspaces`:

```go
package main

import (
    "context"
    "fmt"
    "log"
    "time"
    "github.com/cdot65/prisma-airs-go/aisec/gateway"
)

func main() {
    client, err := gateway.NewClient(gateway.Opts{})
    if err != nil { log.Fatal(err) }
    ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
    defer cancel()
    result, err := client.Workspaces.Provision(ctx, gateway.WorkspaceCreateRequest{
        Name: "My workspace",
    }, gateway.WorkspaceProvisionOptions{})
    if result != nil {
        fmt.Printf("Scope: %s\n", result.ScopeName)
        if result.Workspace != nil {
            fmt.Printf("Workspace UUID: %s; slug: %s\n", result.Workspace.ID, result.Workspace.Slug)
        }
    }
    if err != nil { log.Fatal(err) }
}
```

## Stream a text chat request

Set `PANW_AI_GW_INFERENCE_ENDPOINT` to the runtime API prefix and
`PANW_AI_GW_INFERENCE_API_KEY` to the workspace/runtime key. This program sends a
billable generation request when run. Change the model to one available in your gateway.

```go
package main

import (
    "context"
    "encoding/json"
    "errors"
    "fmt"
    "io"
    "log"
    "github.com/cdot65/prisma-airs-go/aisec/gateway"
)

func main() {
    client, err := gateway.NewInferenceClient(gateway.InferenceOpts{})
    if err != nil { log.Fatal(err) }
    request, err := gateway.NewChatRequest("gpt-4o", gateway.ChatTextMessage{
        Role: "user", Content: "Explain what this SDK does in one sentence.",
    })
    if err != nil { log.Fatal(err) }
    stream, err := client.StreamChatCompletion(context.Background(), request, gateway.InferenceRequestOptions{})
    if err != nil { log.Fatal(err) }
    defer func() { _ = stream.Close() }()
    for {
        event, err := stream.Next()
        if errors.Is(err, io.EOF) { break }
        if err != nil { log.Fatal(err) }
        data, err := json.Marshal(event)
        if err != nil { log.Fatal(err) }
        fmt.Println(string(data))
    }
}
```

See [Gateway service behavior](../services/ai-gateway-api.md) for partial failures,
archival deletes, credential boundaries and transport limits.

## Anthropic Messages and Decisions

Use `CreateMessage`, `CountMessageTokens`, and `CreateDecisions` on `InferenceClient`
with the official models in `aisec/gateway/schema`:

```go
package main

import (
    "context"
    "fmt"
    "log"

    "github.com/cdot65/prisma-airs-go/aisec/gateway"
    gwschema "github.com/cdot65/prisma-airs-go/aisec/gateway/schema"
)

func main() {
    client, err := gateway.NewInferenceClient(gateway.InferenceOpts{})
    if err != nil { log.Fatal(err) }

    content, err := gwschema.NewAnthropicMessageContentFromString("Summarize AI Gateway routing in one sentence.")
    if err != nil { log.Fatal(err) }

    tokens, err := client.CountMessageTokens(context.Background(), gwschema.CountMessageTokensRequest{
        Model:    "claude-sonnet-4-20250514",
        Messages: []gwschema.AnthropicMessage{{Role: "user", Content: content}},
    }, gateway.InferenceRequestOptions{})
    if err != nil { log.Fatal(err) }
    fmt.Printf("Input tokens: %v\n", tokens.InputTokens)

    msg, err := client.CreateMessage(context.Background(), gwschema.CreateAnthropicMessageRequest{
        Model:     "claude-sonnet-4-20250514",
        MaxTokens: 256,
        Messages:  []gwschema.AnthropicMessage{{Role: "user", Content: content}},
    }, gateway.InferenceRequestOptions{})
    if err != nil { log.Fatal(err) }
    fmt.Printf("Message ID: %v\n", msg.ID)
}
```
