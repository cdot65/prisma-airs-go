package iam

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/cdot65/prisma-airs-go/aisec"
)

func TestAccessPoliciesClient_CRUDAndAssignScope(t *testing.T) {
	var calls []string
	tokenServer, apiServer := newTestServers(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(aisec.HeaderTsgID) != "1880179153" {
			t.Errorf("x-tsg-id = %q, want 1880179153", r.Header.Get(aisec.HeaderTsgID))
		}
		calls = append(calls, r.Method+" "+r.URL.RequestURI())
		switch r.Method + " " + r.URL.Path {
		case "GET /access_policies":
			_, _ = io.WriteString(w, `{"count":1,"items":[{"id":"550e8400-e29b-41d4-a716-446655440000","principal":"sa@1880179153.iam.panserviceaccount.com","role":"superuser","resource":"prn:1880179153::::ws_prod_a1b2c3","principal_type":"service_account","extra_field":"kept"}],"envelope_extra":true}`)
		case "GET /access_policies/550e8400-e29b-41d4-a716-446655440000":
			_, _ = io.WriteString(w, `{"id":"550e8400-e29b-41d4-a716-446655440000","principal":"sa@1880179153.iam.panserviceaccount.com","role":"superuser","resource":"prn:1880179153::::ws_prod_a1b2c3","principal_display_name":null}`)
		case "POST /access_policies":
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatalf("decode POST body: %v", err)
			}
			if body["principal"] != "sa@1880179153.iam.panserviceaccount.com" ||
				body["role"] != "superuser" ||
				body["resource"] != "prn:1880179153::::ws_prod_a1b2c3" {
				t.Fatalf("unexpected POST body: %#v", body)
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"id":"550e8400-e29b-41d4-a716-446655440000","principal":"sa@1880179153.iam.panserviceaccount.com","role":"superuser","resource":"prn:1880179153::::ws_prod_a1b2c3"}`)
		case "DELETE /access_policies/550e8400-e29b-41d4-a716-446655440000":
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.RequestURI())
		}
	})

	client, err := NewClient(Opts{
		ClientID:      "id",
		ClientSecret:  "secret",
		TsgID:         "1880179153",
		Endpoint:      apiServer.URL,
		TokenEndpoint: tokenServer.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	listResp, err := client.AccessPolicies.List(ctx, AccessPolicyListOptions{
		Role:      "superuser",
		Principal: "sa@1880179153.iam.panserviceaccount.com",
	})
	if err != nil {
		t.Fatalf("List failed: %v", err)
	}
	if listResp.Count != 1 || len(listResp.Items) != 1 || listResp.Items[0].ID != "550e8400-e29b-41d4-a716-446655440000" {
		t.Fatalf("unexpected list response: %#v", listResp)
	}
	if string(listResp.AdditionalFields["envelope_extra"]) != "true" {
		t.Fatalf("list AdditionalFields lost: %#v", listResp.AdditionalFields)
	}
	if string(listResp.Items[0].AdditionalFields["extra_field"]) != `"kept"` {
		t.Fatalf("item AdditionalFields lost: %#v", listResp.Items[0].AdditionalFields)
	}

	got, err := client.AccessPolicies.Get(ctx, "550e8400-e29b-41d4-a716-446655440000")
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}
	if got.ID != "550e8400-e29b-41d4-a716-446655440000" || got.PrincipalDisplayName != nil {
		t.Fatalf("unexpected Get response: %#v", got)
	}

	created, err := client.AccessPolicies.Create(ctx, AccessPolicyCreateRequest{
		Principal: "sa@1880179153.iam.panserviceaccount.com",
		Role:      "superuser",
		Resource:  "prn:1880179153::::ws_prod_a1b2c3",
	})
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	if created.ID != "550e8400-e29b-41d4-a716-446655440000" {
		t.Fatalf("unexpected Create response: %#v", created)
	}

	assigned, err := client.AccessPolicies.AssignScope(ctx, AssignScopeInput{
		Principal: "sa@1880179153.iam.panserviceaccount.com",
		Role:      "superuser",
		ScopeName: "ws_prod_a1b2c3",
	})
	if err != nil {
		t.Fatalf("AssignScope failed: %v", err)
	}
	if assigned.Resource != "prn:1880179153::::ws_prod_a1b2c3" {
		t.Fatalf("unexpected AssignScope response: %#v", assigned)
	}

	if err := client.AccessPolicies.Delete(ctx, "550e8400-e29b-41d4-a716-446655440000"); err != nil {
		t.Fatalf("Delete failed: %v", err)
	}

	if len(calls) != 5 {
		t.Fatalf("expected 5 API calls, got %v", calls)
	}
}

func TestAccessPoliciesClient_ValidationBeforeOAuth(t *testing.T) {
	client, err := NewClient(Opts{
		ClientID:      "id",
		ClientSecret:  "secret",
		TsgID:         "1880179153",
		Endpoint:      "http://127.0.0.1:1",
		TokenEndpoint: "http://127.0.0.1:1",
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	assertPayloadErr := func(name string, err error) {
		t.Helper()
		var sdkErr *aisec.AISecSDKError
		if !errors.As(err, &sdkErr) || sdkErr.ErrorType != aisec.UserRequestPayloadError {
			t.Errorf("%s: got %v, want UserRequestPayloadError", name, err)
		}
	}

	_, err = client.AccessPolicies.List(ctx, AccessPolicyListOptions{Role: "  bad  "})
	assertPayloadErr("List whitespace role", err)

	_, err = client.AccessPolicies.Get(ctx, "../traversal")
	assertPayloadErr("Get traversal ID", err)

	_, err = client.AccessPolicies.Create(ctx, AccessPolicyCreateRequest{Principal: "", Role: "superuser", Resource: "prn:1880179153::::"})
	assertPayloadErr("Create empty principal", err)

	_, err = client.AccessPolicies.Create(ctx, AccessPolicyCreateRequest{
		Principal:        "sa@example.com",
		Role:             "superuser",
		Resource:         "prn:1880179153::::",
		AdditionalFields: map[string]json.RawMessage{"role": json.RawMessage(`"override"`)},
	})
	assertPayloadErr("Create colliding extension", err)

	_, err = client.AccessPolicies.AssignScope(ctx, AssignScopeInput{Principal: "sa@example.com", Role: "superuser", ScopeName: "bad:scope"})
	assertPayloadErr("AssignScope composite scope", err)

	err = client.AccessPolicies.Delete(ctx, "")
	assertPayloadErr("Delete empty ID", err)
}

func TestAccessPoliciesClient_NoRetryOnMutations(t *testing.T) {
	var postHits, deleteHits atomic.Int32
	tokenServer, apiServer := newTestServers(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost:
			postHits.Add(1)
		case http.MethodDelete:
			deleteHits.Add(1)
		}
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, `{"message":"boom"}`)
	})

	client, err := NewClient(Opts{
		ClientID:      "id",
		ClientSecret:  "secret",
		TsgID:         "1880179153",
		Endpoint:      apiServer.URL,
		TokenEndpoint: tokenServer.URL,
		NumRetries:    3,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	if _, err := client.AccessPolicies.Create(ctx, AccessPolicyCreateRequest{
		Principal: "sa@1880179153.iam.panserviceaccount.com",
		Role:      "superuser",
		Resource:  "prn:1880179153::::ws_prod_a1b2c3",
	}); err == nil {
		t.Fatal("expected Create error")
	}
	if err := client.AccessPolicies.Delete(ctx, "550e8400-e29b-41d4-a716-446655440000"); err == nil {
		t.Fatal("expected Delete error")
	}
	if postHits.Load() != 1 || deleteHits.Load() != 1 {
		t.Fatalf("mutations must not retry: post=%d delete=%d", postHits.Load(), deleteHits.Load())
	}
}

func TestAccessPoliciesClient_EmptyFilterAndHTTPErrors(t *testing.T) {
	tokenServer, apiServer := newTestServers(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /access_policies":
			if r.URL.RawQuery != "" {
				t.Errorf("expected no query params, got %q", r.URL.RawQuery)
			}
			_, _ = io.WriteString(w, `{"count":0,"items":[]}`)
		case "GET /access_policies/missing-id":
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"message":"not found"}`)
		case "POST /access_policies":
			w.WriteHeader(http.StatusConflict)
			_, _ = io.WriteString(w, `{"message":"already assigned"}`)
		case "DELETE /access_policies/denied-id":
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"message":"denied"}`)
		}
	})
	client, err := NewClient(Opts{
		ClientID:      "id",
		ClientSecret:  "secret",
		TsgID:         "1880179153",
		Endpoint:      apiServer.URL,
		TokenEndpoint: tokenServer.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	listResp, err := client.AccessPolicies.List(ctx, AccessPolicyListOptions{})
	if err != nil || listResp.Count != 0 {
		t.Fatalf("unfiltered List failed: resp=%#v err=%v", listResp, err)
	}
	if _, err := client.AccessPolicies.Get(ctx, "missing-id"); !errors.Is(err, aisec.ErrNotFound) {
		t.Fatalf("Get 404: got %v, want ErrNotFound", err)
	}
	if _, err := client.AccessPolicies.AssignScope(ctx, AssignScopeInput{
		Principal: "sa@1880179153.iam.panserviceaccount.com",
		Role:      "superuser",
		ScopeName: "ws_test_1",
	}); !errors.Is(err, aisec.ErrConflict) {
		t.Fatalf("AssignScope 409: got %v, want ErrConflict", err)
	}
	if err := client.AccessPolicies.Delete(ctx, "denied-id"); !errors.Is(err, aisec.ErrForbidden) {
		t.Fatalf("Delete 403: got %v, want ErrForbidden", err)
	}
}
