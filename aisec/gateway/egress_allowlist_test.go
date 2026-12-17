package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/cdot65/prisma-airs-go/aisec"
)

func TestEgressAllowlist_CRUD(t *testing.T) {
	ctx := context.Background()
	entryID := "550e8400-e29b-41d4-a716-446655440000"

	t.Run("List", func(t *testing.T) {
		search := "openai"
		page := int64(0)
		size := int64(25)
		c, _ := newWorkspaceScopeTestClient(t, func(plane string, w http.ResponseWriter, r *http.Request) {
			if plane != "admin" {
				t.Errorf("plane = %q, want admin", plane)
			}
			if r.Method != http.MethodGet || r.URL.Path != "/egress-allowlist" {
				t.Errorf("got %s %s", r.Method, r.URL.Path)
			}
			if r.Header.Get(aisec.HeaderTsgID) != "1234567890" {
				t.Errorf("missing x-tsg-id header")
			}
			q := r.URL.Query()
			if q.Get("search") != "openai" || q.Get("current_page") != "0" || q.Get("page_size") != "25" {
				t.Errorf("query = %v", q)
			}
			_, _ = w.Write([]byte(`{"object":"list","total":1,"data":[{"id":"` + entryID + `","organisation_id":"1234567890","domain":"api.openai.com","description":"OpenAI API","status":"active","object":"egress_allowlist"}]}`))
		})
		res, err := c.EgressAllowlist.List(ctx, EgressAllowlistListOptions{
			Search:      &search,
			CurrentPage: &page,
			PageSize:    &size,
		})
		if err != nil {
			t.Fatalf("List: %v", err)
		}
		if res.Total != 1 || len(res.Data) != 1 || res.Data[0].Domain != "api.openai.com" {
			t.Fatalf("unexpected List response: %+v", res)
		}
	})

	t.Run("Create", func(t *testing.T) {
		c, _ := newWorkspaceScopeTestClient(t, func(plane string, w http.ResponseWriter, r *http.Request) {
			if plane != "admin" || r.Method != http.MethodPost || r.URL.Path != "/egress-allowlist" {
				t.Errorf("got %s %s %s", plane, r.Method, r.URL.Path)
			}
			body, _ := io.ReadAll(r.Body)
			var got map[string]any
			if err := json.Unmarshal(body, &got); err != nil {
				t.Fatal(err)
			}
			if got["domain"] != "api.anthropic.com" || got["description"] != "Anthropic" {
				t.Errorf("body = %s", body)
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"` + entryID + `","domain":"api.anthropic.com","object":"egress_allowlist"}`))
		})
		res, err := c.EgressAllowlist.Create(ctx, CreateEgressAllowlistRequest{
			Domain:      "api.anthropic.com",
			Description: aisec.Value("Anthropic"),
		})
		if err != nil {
			t.Fatalf("Create: %v", err)
		}
		if res.ID != entryID || res.Domain != "api.anthropic.com" {
			t.Fatalf("unexpected Create response: %+v", res)
		}
	})

	t.Run("Get", func(t *testing.T) {
		c, _ := newWorkspaceScopeTestClient(t, func(plane string, w http.ResponseWriter, r *http.Request) {
			if plane != "admin" || r.Method != http.MethodGet || r.URL.Path != "/egress-allowlist/"+entryID {
				t.Errorf("got %s %s %s", plane, r.Method, r.URL.Path)
			}
			_, _ = w.Write([]byte(`{"id":"` + entryID + `","domain":"api.openai.com","description":null,"status":"active","object":"egress_allowlist"}`))
		})
		res, err := c.EgressAllowlist.Get(ctx, entryID)
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		if res.ID != entryID || res.Domain != "api.openai.com" || res.Description != nil {
			t.Fatalf("unexpected Get response: %+v", res)
		}
	})

	t.Run("UpdateClearsDescriptionWithNull", func(t *testing.T) {
		c, _ := newWorkspaceScopeTestClient(t, func(plane string, w http.ResponseWriter, r *http.Request) {
			if plane != "admin" || r.Method != http.MethodPut || r.URL.Path != "/egress-allowlist/"+entryID {
				t.Errorf("got %s %s %s", plane, r.Method, r.URL.Path)
			}
			body, _ := io.ReadAll(r.Body)
			var raw map[string]json.RawMessage
			if err := json.Unmarshal(body, &raw); err != nil {
				t.Fatal(err)
			}
			if _, hasDomain := raw["domain"]; hasDomain {
				t.Errorf("unset domain should be omitted, got %s", body)
			}
			if string(raw["description"]) != "null" {
				t.Errorf("description = %s, want null", raw["description"])
			}
			_, _ = w.Write([]byte(`{"message":"updated"}`))
		})
		res, err := c.EgressAllowlist.Update(ctx, entryID, UpdateEgressAllowlistRequest{
			Description: aisec.Null[string](),
		})
		if err != nil {
			t.Fatalf("Update: %v", err)
		}
		if res["message"] != "updated" {
			t.Fatalf("unexpected Update response: %+v", res)
		}
	})

	t.Run("Delete", func(t *testing.T) {
		c, _ := newWorkspaceScopeTestClient(t, func(plane string, w http.ResponseWriter, r *http.Request) {
			if plane != "admin" || r.Method != http.MethodDelete || r.URL.Path != "/egress-allowlist/"+entryID {
				t.Errorf("got %s %s %s", plane, r.Method, r.URL.Path)
			}
			_, _ = w.Write([]byte(`{"message":"deleted"}`))
		})
		res, err := c.EgressAllowlist.Delete(ctx, entryID)
		if err != nil {
			t.Fatalf("Delete: %v", err)
		}
		if res["message"] != "deleted" {
			t.Fatalf("unexpected Delete response: %+v", res)
		}
	})
}

func TestEgressAllowlist_ValidationFailsClosed(t *testing.T) {
	var apiCalls atomic.Int32
	c, tokenCalls := newWorkspaceScopeTestClient(t, func(_ string, w http.ResponseWriter, _ *http.Request) {
		apiCalls.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{}`))
	})
	ctx := context.Background()
	entryID := "550e8400-e29b-41d4-a716-446655440000"

	badEmpty := ""
	badLong := strings.Repeat("d", 256)
	badNeg := int64(-1)
	badZero := int64(0)
	badLarge := int64(101)

	checks := []struct {
		name string
		err  error
	}{
		{"Get invalid UUID", func() error { _, err := c.EgressAllowlist.Get(ctx, "not-a-uuid"); return err }()},
		{"Delete empty ID", func() error { _, err := c.EgressAllowlist.Delete(ctx, ""); return err }()},
		{"Update invalid UUID", func() error {
			_, err := c.EgressAllowlist.Update(ctx, "bad", UpdateEgressAllowlistRequest{Domain: aisec.Value("a.com")})
			return err
		}()},
		{"Update empty body", func() error {
			_, err := c.EgressAllowlist.Update(ctx, entryID, UpdateEgressAllowlistRequest{})
			return err
		}()},
		{"Update null domain", func() error {
			_, err := c.EgressAllowlist.Update(ctx, entryID, UpdateEgressAllowlistRequest{Domain: aisec.Null[string]()})
			return err
		}()},
		{"Update empty domain", func() error {
			_, err := c.EgressAllowlist.Update(ctx, entryID, UpdateEgressAllowlistRequest{Domain: aisec.Value("")})
			return err
		}()},
		{"Update too-long domain", func() error {
			_, err := c.EgressAllowlist.Update(ctx, entryID, UpdateEgressAllowlistRequest{Domain: aisec.Value(badLong)})
			return err
		}()},
		{"Create empty domain", func() error {
			_, err := c.EgressAllowlist.Create(ctx, CreateEgressAllowlistRequest{Domain: ""})
			return err
		}()},
		{"Create too-long domain", func() error {
			_, err := c.EgressAllowlist.Create(ctx, CreateEgressAllowlistRequest{Domain: badLong})
			return err
		}()},
		{"Create too-long description", func() error {
			_, err := c.EgressAllowlist.Create(ctx, CreateEgressAllowlistRequest{Domain: "a.com", Description: aisec.Value(strings.Repeat("x", 501))})
			return err
		}()},
		{"List empty search", func() error {
			_, err := c.EgressAllowlist.List(ctx, EgressAllowlistListOptions{Search: &badEmpty})
			return err
		}()},
		{"List negative page", func() error {
			_, err := c.EgressAllowlist.List(ctx, EgressAllowlistListOptions{CurrentPage: &badNeg})
			return err
		}()},
		{"List zero page_size", func() error {
			_, err := c.EgressAllowlist.List(ctx, EgressAllowlistListOptions{PageSize: &badZero})
			return err
		}()},
		{"List >100 page_size", func() error {
			_, err := c.EgressAllowlist.List(ctx, EgressAllowlistListOptions{PageSize: &badLarge})
			return err
		}()},
	}

	for _, tc := range checks {
		t.Run(tc.name, func(t *testing.T) {
			var sdkErr *aisec.AISecSDKError
			if !errors.As(tc.err, &sdkErr) || sdkErr.ErrorType != aisec.UserRequestPayloadError {
				t.Fatalf("err = %v, want UserRequestPayloadError", tc.err)
			}
		})
	}
	if tokenCalls.Load() != 0 || apiCalls.Load() != 0 {
		t.Fatalf("validation failures dispatched HTTP: token=%d api=%d", tokenCalls.Load(), apiCalls.Load())
	}
}

func TestEgressAllowlist_ErrorMappingAndNoMutationRetries(t *testing.T) {
	ctx := context.Background()
	entryID := "550e8400-e29b-41d4-a716-446655440000"

	for _, tc := range []struct {
		status   int
		sentinel error
	}{
		{http.StatusBadRequest, aisec.ErrBadRequest},
		{http.StatusForbidden, aisec.ErrForbidden},
		{http.StatusNotFound, aisec.ErrNotFound},
		{http.StatusConflict, aisec.ErrConflict},
		{http.StatusInternalServerError, nil},
	} {
		t.Run(http.StatusText(tc.status), func(t *testing.T) {
			var hits atomic.Int32
			c, _ := newWorkspaceScopeTestClient(t, func(_ string, w http.ResponseWriter, _ *http.Request) {
				hits.Add(1)
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(`{"message":"err"}`))
			}, func(o *Opts) { o.NumRetries = 3 })
			_, err := c.EgressAllowlist.Create(ctx, CreateEgressAllowlistRequest{Domain: "api.example.com"})
			var sdkErr *aisec.AISecSDKError
			if !errors.As(err, &sdkErr) || sdkErr.StatusCode != tc.status {
				t.Fatalf("err = %v, want status %d", err, tc.status)
			}
			if tc.sentinel != nil && !errors.Is(err, tc.sentinel) {
				t.Fatalf("err = %v, want errors.Is %v", err, tc.sentinel)
			}
			if hits.Load() != 1 {
				t.Fatalf("POST Create retried: hits = %d, want 1", hits.Load())
			}
		})
	}

	// PUT and DELETE must also never retry on 500 or 401
	for _, op := range []struct {
		name string
		call func(c *Client) error
	}{
		{"Update", func(c *Client) error {
			_, err := c.EgressAllowlist.Update(ctx, entryID, UpdateEgressAllowlistRequest{Domain: aisec.Value("b.com")})
			return err
		}},
		{"Delete", func(c *Client) error {
			_, err := c.EgressAllowlist.Delete(ctx, entryID)
			return err
		}},
	} {
		t.Run(op.name+"_NoRetry500", func(t *testing.T) {
			var hits atomic.Int32
			c, _ := newWorkspaceScopeTestClient(t, func(_ string, w http.ResponseWriter, _ *http.Request) {
				hits.Add(1)
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"message":"boom"}`))
			}, func(o *Opts) { o.NumRetries = 3 })
			if err := op.call(c); err == nil {
				t.Fatal("expected error")
			}
			if hits.Load() != 1 {
				t.Fatalf("%s retried on 500: hits = %d, want 1", op.name, hits.Load())
			}
		})
	}
}
