package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"reflect"
	"sync/atomic"
	"testing"

	"github.com/cdot65/prisma-airs-go/aisec"
	"github.com/cdot65/prisma-airs-go/aisec/gateway/schema"
)

func TestMCPTagsFilter(t *testing.T) {
	got, err := MCPTagsFilter(map[string]string{"team": "sec", "env": "prod"})
	if err != nil {
		t.Fatalf("MCPTagsFilter: %v", err)
	}
	want := `{"env":"prod","team":"sec"}`
	if got != want {
		t.Fatalf("MCPTagsFilter = %q, want %q", got, want)
	}

	empty, err := MCPTagsFilter(map[string]string{})
	if err != nil || empty != `{}` {
		t.Fatalf("empty MCPTagsFilter = %q, %v", empty, err)
	}

	for _, bad := range []string{
		"not-json",
		`["env"]`,
		`{"env":1}`,
		`{"env":null}`,
		`{"env":["a"]}`,
		`{"env":"prod","env":"dev"}`,
	} {
		if err := validateTagsFilter(bad); err == nil {
			t.Errorf("validateTagsFilter(%q) unexpectedly succeeded", bad)
		}
	}
}

func TestGatewayTags_SchemaRoundTrip(t *testing.T) {
	sample := map[string]string{"env": "prod", "team": "sec-ops"}

	checkOptionalTags := func(t *testing.T, name string, marshal func(aisec.Optional[map[string]string]) ([]byte, error), unmarshal func([]byte) (aisec.Optional[map[string]string], error)) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			// 1. Present
			b, err := marshal(aisec.Value(sample))
			if err != nil {
				t.Fatalf("marshal present: %v", err)
			}
			var raw map[string]json.RawMessage
			if err := json.Unmarshal(b, &raw); err != nil {
				t.Fatal(err)
			}
			if _, ok := raw["tags"]; !ok {
				t.Fatalf("present tags missing from JSON: %s", b)
			}
			got, err := unmarshal(b)
			if err != nil {
				t.Fatalf("unmarshal present: %v", err)
			}
			vals, ok := got.Get()
			if !ok || !reflect.DeepEqual(vals, sample) {
				t.Fatalf("round-trip tags = (%v, %v), want %v", vals, ok, sample)
			}

			// 2. Empty map {}
			b, err = marshal(aisec.Value(map[string]string{}))
			if err != nil {
				t.Fatalf("marshal empty: %v", err)
			}
			raw = nil
			_ = json.Unmarshal(b, &raw)
			if string(raw["tags"]) != "{}" {
				t.Fatalf("empty tags JSON = %s, want {}", raw["tags"])
			}

			// 3. Explicit null (clears tags on update)
			b, err = marshal(aisec.Null[map[string]string]())
			if err != nil {
				t.Fatalf("marshal null: %v", err)
			}
			raw = nil
			_ = json.Unmarshal(b, &raw)
			if string(raw["tags"]) != "null" {
				t.Fatalf("null tags JSON = %s, want null", raw["tags"])
			}
			got, err = unmarshal(b)
			if err != nil || !got.IsNull() {
				t.Fatalf("unmarshal null = %+v, err=%v", got, err)
			}

			// 4. Unset (omitted)
			b, err = marshal(aisec.Optional[map[string]string]{})
			if err != nil {
				t.Fatalf("marshal unset: %v", err)
			}
			raw = nil
			_ = json.Unmarshal(b, &raw)
			if _, ok := raw["tags"]; ok {
				t.Fatalf("unset tags unexpectedly serialized: %s", b)
			}
		})
	}

	checkOptionalTags(t, "CreateIntegrationRequest",
		func(tags aisec.Optional[map[string]string]) ([]byte, error) {
			return json.Marshal(schema.CreateIntegrationRequest{Name: "n", AiProviderID: "p", Tags: tags})
		},
		func(b []byte) (aisec.Optional[map[string]string], error) {
			var v schema.CreateIntegrationRequest
			return v.Tags, json.Unmarshal(b, &v)
		},
	)
	checkOptionalTags(t, "UpdateIntegrationRequest",
		func(tags aisec.Optional[map[string]string]) ([]byte, error) {
			return json.Marshal(schema.UpdateIntegrationRequest{Tags: tags})
		},
		func(b []byte) (aisec.Optional[map[string]string], error) {
			var v schema.UpdateIntegrationRequest
			return v.Tags, json.Unmarshal(b, &v)
		},
	)
	checkOptionalTags(t, "IntegrationDetailResponse",
		func(tags aisec.Optional[map[string]string]) ([]byte, error) {
			return json.Marshal(schema.IntegrationDetailResponse{Tags: tags})
		},
		func(b []byte) (aisec.Optional[map[string]string], error) {
			var v schema.IntegrationDetailResponse
			return v.Tags, json.Unmarshal(b, &v)
		},
	)
	checkOptionalTags(t, "IntegrationList",
		func(tags aisec.Optional[map[string]string]) ([]byte, error) {
			return json.Marshal(schema.IntegrationList{Tags: tags})
		},
		func(b []byte) (aisec.Optional[map[string]string], error) {
			var v schema.IntegrationList
			return v.Tags, json.Unmarshal(b, &v)
		},
	)
	checkOptionalTags(t, "CreateMCPIntegration",
		func(tags aisec.Optional[map[string]string]) ([]byte, error) {
			return json.Marshal(schema.CreateMCPIntegration{Name: "m", URL: "https://mcp.example", AuthType: "none", Transport: "sse", Tags: tags})
		},
		func(b []byte) (aisec.Optional[map[string]string], error) {
			var v schema.CreateMCPIntegration
			return v.Tags, json.Unmarshal(b, &v)
		},
	)
	checkOptionalTags(t, "UpdateMCPIntegration",
		func(tags aisec.Optional[map[string]string]) ([]byte, error) {
			return json.Marshal(schema.UpdateMCPIntegration{Tags: tags})
		},
		func(b []byte) (aisec.Optional[map[string]string], error) {
			var v schema.UpdateMCPIntegration
			return v.Tags, json.Unmarshal(b, &v)
		},
	)
	checkOptionalTags(t, "MCPIntegration",
		func(tags aisec.Optional[map[string]string]) ([]byte, error) {
			return json.Marshal(schema.MCPIntegration{Tags: tags})
		},
		func(b []byte) (aisec.Optional[map[string]string], error) {
			var v schema.MCPIntegration
			return v.Tags, json.Unmarshal(b, &v)
		},
	)
	checkOptionalTags(t, "MCPIntegrationListItem",
		func(tags aisec.Optional[map[string]string]) ([]byte, error) {
			return json.Marshal(schema.MCPIntegrationListItem{Tags: tags})
		},
		func(b []byte) (aisec.Optional[map[string]string], error) {
			var v schema.MCPIntegrationListItem
			return v.Tags, json.Unmarshal(b, &v)
		},
	)
	checkOptionalTags(t, "CreateMCPServer",
		func(tags aisec.Optional[map[string]string]) ([]byte, error) {
			return json.Marshal(schema.CreateMCPServer{Name: "s", MCPIntegrationID: "id", Tags: tags})
		},
		func(b []byte) (aisec.Optional[map[string]string], error) {
			var v schema.CreateMCPServer
			return v.Tags, json.Unmarshal(b, &v)
		},
	)
	checkOptionalTags(t, "UpdateMCPServer",
		func(tags aisec.Optional[map[string]string]) ([]byte, error) {
			return json.Marshal(schema.UpdateMCPServer{Tags: tags})
		},
		func(b []byte) (aisec.Optional[map[string]string], error) {
			var v schema.UpdateMCPServer
			return v.Tags, json.Unmarshal(b, &v)
		},
	)
	checkOptionalTags(t, "MCPServer",
		func(tags aisec.Optional[map[string]string]) ([]byte, error) {
			return json.Marshal(schema.MCPServer{Tags: tags})
		},
		func(b []byte) (aisec.Optional[map[string]string], error) {
			var v schema.MCPServer
			return v.Tags, json.Unmarshal(b, &v)
		},
	)
	checkOptionalTags(t, "MCPServerListItem",
		func(tags aisec.Optional[map[string]string]) ([]byte, error) {
			return json.Marshal(schema.MCPServerListItem{Tags: tags})
		},
		func(b []byte) (aisec.Optional[map[string]string], error) {
			var v schema.MCPServerListItem
			return v.Tags, json.Unmarshal(b, &v)
		},
	)
}

func TestGatewayTags_ListQueryFilterAndValidation(t *testing.T) {
	var lastQuery url.Values
	var apiCalls atomic.Int32
	c, tokenCalls := newWorkspaceScopeTestClient(t, func(_ string, w http.ResponseWriter, r *http.Request) {
		apiCalls.Add(1)
		lastQuery = r.URL.Query()
		_, _ = w.Write([]byte(`{"data":[],"total":0}`))
	})
	ctx := context.Background()

	// Invalid tags filter fails closed before auth/HTTP
	badFilter := `{"env":1}`
	for _, fn := range []func() error{
		func() error {
			_, err := c.Integrations.List(ctx, schema.IntegrationsListOptions{Tags: &badFilter})
			return err
		},
		func() error {
			_, err := c.MCPIntegrations.List(ctx, schema.MCPIntegrationsListOptions{Tags: &badFilter})
			return err
		},
		func() error {
			_, err := c.MCPServers.List(ctx, schema.MCPServersListOptions{Tags: &badFilter})
			return err
		},
	} {
		var sdkErr *aisec.AISecSDKError
		if err := fn(); !errors.As(err, &sdkErr) || sdkErr.ErrorType != aisec.UserRequestPayloadError {
			t.Fatalf("expected UserRequestPayloadError for invalid tags filter, got %v", err)
		}
	}
	if tokenCalls.Load() != 0 || apiCalls.Load() != 0 {
		t.Fatalf("invalid tags filter triggered HTTP: token=%d api=%d", tokenCalls.Load(), apiCalls.Load())
	}

	// Valid filter reaches wire query string
	filter, err := MCPTagsFilter(map[string]string{"env": "prod"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Integrations.List(ctx, schema.IntegrationsListOptions{Tags: &filter}); err != nil {
		t.Fatal(err)
	}
	if lastQuery.Get("tags") != `{"env":"prod"}` {
		t.Fatalf("Integrations.List tags = %q", lastQuery.Get("tags"))
	}
	if _, err := c.MCPIntegrations.List(ctx, schema.MCPIntegrationsListOptions{Tags: &filter}); err != nil {
		t.Fatal(err)
	}
	if lastQuery.Get("tags") != `{"env":"prod"}` {
		t.Fatalf("MCPIntegrations.List tags = %q", lastQuery.Get("tags"))
	}
	if _, err := c.MCPServers.List(ctx, schema.MCPServersListOptions{Tags: &filter}); err != nil {
		t.Fatal(err)
	}
	if lastQuery.Get("tags") != `{"env":"prod"}` {
		t.Fatalf("MCPServers.List tags = %q", lastQuery.Get("tags"))
	}
}
