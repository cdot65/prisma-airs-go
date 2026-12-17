package modelsecurity

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/cdot65/prisma-airs-go/aisec"
	"github.com/cdot65/prisma-airs-go/aisec/modelsecurity/schema"
)

func TestSupplyChain_DualPlaneRoutingAndErrors(t *testing.T) {
	const id = "550e8400-e29b-41d4-a716-446655440000"
	const other = "660e8400-e29b-41d4-a716-446655440000"

	t.Run("data plane routes ArtifactScans and Artifacts", func(t *testing.T) {
		var dataHits, mgmtHits int32
		tok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"access_token":"tok","expires_in":3600}`))
		}))
		defer tok.Close()
		dataSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			atomic.AddInt32(&dataHits, 1)
			switch r.URL.Path {
			case "/v1/artifact-scans/upload-url":
				if r.Method != http.MethodPost {
					t.Errorf("method=%s", r.Method)
				}
				_, _ = w.Write([]byte(`{"scan_uuid":"` + id + `","upload_url":"https://storage.example/upload","upload_expires_at":"2026-12-17T00:00:00Z","upload_headers":{"x-goog-content-length-range":"0,1048576"}}`))
			case "/v1/artifacts/" + id:
				if r.Method != http.MethodGet {
					t.Errorf("method=%s", r.Method)
				}
				_, _ = w.Write([]byte(`{"uuid":"` + id + `","tsg_id":"123","name":"skill-a","created_at":"2026-12-17T00:00:00Z","updated_at":"2026-12-17T00:00:00Z"}`))
			default:
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"message":"not found"}`))
			}
		}))
		defer dataSrv.Close()
		mgmtSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			atomic.AddInt32(&mgmtHits, 1)
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer mgmtSrv.Close()

		c := newTestClient(t, tok.URL, dataSrv.URL, mgmtSrv.URL)
		up, err := c.ArtifactScans.CreateUploadURL(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if up.ScanUUID != id || up.UploadURL != "https://storage.example/upload" {
			t.Fatalf("unexpected upload url response: %+v", up)
		}
		art, err := c.Artifacts.Get(context.Background(), id)
		if err != nil {
			t.Fatal(err)
		}
		if art.UUID != id || art.Name != "skill-a" {
			t.Fatalf("unexpected artifact response: %+v", art)
		}
		if atomic.LoadInt32(&dataHits) != 2 || atomic.LoadInt32(&mgmtHits) != 0 {
			t.Fatalf("dataHits=%d mgmtHits=%d; want 2, 0", dataHits, mgmtHits)
		}
	})

	t.Run("mgmt plane routes SupplyChainGroups and ArtifactOverrides", func(t *testing.T) {
		var dataHits, mgmtHits int32
		tok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"access_token":"tok","expires_in":3600}`))
		}))
		defer tok.Close()
		dataSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			atomic.AddInt32(&dataHits, 1)
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer dataSrv.Close()
		mgmtSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			atomic.AddInt32(&mgmtHits, 1)
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/v1/supply-chain-security-groups/"+id:
				_, _ = w.Write([]byte(`{"uuid":"` + id + `","tsg_id":"123","name":"scsg","description":"desc","state":"ACTIVE","is_tombstone":false,"version":1,"created_at":"2026-12-17T00:00:00Z","updated_at":"2026-12-17T00:00:00Z"}`))
			case r.Method == http.MethodGet && r.URL.Path == "/v1/artifact-overrides/"+other:
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"message":"conflict"}`))
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer mgmtSrv.Close()

		c := newTestClient(t, tok.URL, dataSrv.URL, mgmtSrv.URL)
		grp, err := c.SupplyChainGroups.Get(context.Background(), id)
		if err != nil {
			t.Fatal(err)
		}
		if grp.UUID != id || grp.Name != "scsg" {
			t.Fatalf("unexpected scsg: %+v", grp)
		}
		_, err = c.ArtifactOverrides.Get(context.Background(), other)
		if !errors.Is(err, aisec.ErrConflict) {
			t.Fatalf("expected ErrConflict, got %v", err)
		}
		if atomic.LoadInt32(&dataHits) != 0 || atomic.LoadInt32(&mgmtHits) != 2 {
			t.Fatalf("dataHits=%d mgmtHits=%d; want 0, 2", dataHits, mgmtHits)
		}
	})
}

func TestSupplyChain_ValidationRejectsBeforeAuth(t *testing.T) {
	const id = "550e8400-e29b-41d4-a716-446655440000"
	var tokenCalls, apiCalls int32

	tok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&tokenCalls, 1)
		_, _ = w.Write([]byte(`{"access_token":"tok","expires_in":3600}`))
	}))
	defer tok.Close()
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&apiCalls, 1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer api.Close()

	c := newTestClient(t, tok.URL, api.URL, api.URL)
	ctx := context.Background()

	checks := []struct {
		name string
		err  error
	}{
		{"ArtifactScans.Get invalid uuid", func() error { _, err := c.ArtifactScans.Get(ctx, "not-a-uuid"); return err }()},
		{"ArtifactScans.ListEvaluations invalid scan uuid", func() error {
			_, err := c.ArtifactScans.ListEvaluations(ctx, "bad", ArtifactScanEvaluationListOpts{})
			return err
		}()},
		{"ArtifactScans.ListEvaluations invalid rule_instance_uuid", func() error {
			_, err := c.ArtifactScans.ListEvaluations(ctx, id, ArtifactScanEvaluationListOpts{RuleInstanceUUID: "bad"})
			return err
		}()},
		{"ArtifactScans.ListViolations invalid scan uuid", func() error {
			_, err := c.ArtifactScans.ListViolations(ctx, "bad", ArtifactScanViolationListOpts{})
			return err
		}()},
		{"ArtifactScans.List invalid parent_uuid", func() error {
			_, err := c.ArtifactScans.List(ctx, ArtifactScanListOpts{ParentUUID: "not-a-uuid"})
			return err
		}()},
		{"Artifacts.List missing artifact_type", func() error {
			_, err := c.Artifacts.List(ctx, ArtifactListOpts{})
			return err
		}()},
		{"Artifacts.Get path traversal", func() error { _, err := c.Artifacts.Get(ctx, "../escape"); return err }()},
		{"SupplyChainGroups.Get empty", func() error { _, err := c.SupplyChainGroups.Get(ctx, ""); return err }()},
		{"SupplyChainGroups.Update invalid uuid", func() error {
			_, err := c.SupplyChainGroups.Update(ctx, "bad", schema.SupplyChainSecurityGroupPatchRequest{})
			return err
		}()},
		{"SupplyChainGroups.Delete invalid uuid", func() error { return c.SupplyChainGroups.Delete(ctx, "bad") }()},
		{"SupplyChainGroups.ListRuleInstances invalid scsg uuid", func() error {
			_, err := c.SupplyChainGroups.ListRuleInstances(ctx, "bad", SupplyChainRuleInstanceListOpts{})
			return err
		}()},
		{"SupplyChainGroups.ListRuleInstances invalid security_rule_uuid", func() error {
			_, err := c.SupplyChainGroups.ListRuleInstances(ctx, id, SupplyChainRuleInstanceListOpts{SecurityRuleUUID: "bad"})
			return err
		}()},
		{"SupplyChainGroups.UpdateRuleInstances invalid uuid", func() error {
			_, err := c.SupplyChainGroups.UpdateRuleInstances(ctx, "bad", schema.ScsgRuleInstancesBulkPatchRequest{})
			return err
		}()},
		{"SupplyChainGroups.GetRuleInstance invalid rule instance uuid", func() error {
			_, err := c.SupplyChainGroups.GetRuleInstance(ctx, id, "bad")
			return err
		}()},
		{"ArtifactOverrides.Get invalid uuid", func() error { _, err := c.ArtifactOverrides.Get(ctx, "bad"); return err }()},
		{"ArtifactOverrides.Delete invalid uuid", func() error { return c.ArtifactOverrides.Delete(ctx, "bad") }()},
	}

	for _, tc := range checks {
		t.Run(tc.name, func(t *testing.T) {
			if tc.err == nil {
				t.Fatal("expected validation error, got nil")
			}
			var sdkErr *aisec.AISecSDKError
			if !errors.As(tc.err, &sdkErr) || sdkErr.ErrorType != aisec.UserRequestPayloadError {
				t.Fatalf("expected UserRequestPayloadError, got %v", tc.err)
			}
		})
	}
	if atomic.LoadInt32(&tokenCalls) != 0 || atomic.LoadInt32(&apiCalls) != 0 {
		t.Fatalf("expected zero network calls before validation failure; token=%d api=%d", tokenCalls, apiCalls)
	}
}

func TestSupplyChain_ZeroRetriesOnMutations(t *testing.T) {
	const id = "550e8400-e29b-41d4-a716-446655440000"
	ctx := context.Background()

	mutations := []struct {
		name string
		call func(*Client) error
	}{
		{"POST /v1/artifact-scans", func(c *Client) error {
			_, err := c.ArtifactScans.Create(ctx, schema.ArtifactScanCreateRequest{
				Name:   "skill-scan",
				Upload: schema.UploadSubmission{ScanUUID: id, ChecksumCrc32c: "yZRlqg=="},
			})
			return err
		}},
		{"POST /v1/artifact-scans/lookup", func(c *Client) error {
			_, err := c.ArtifactScans.Lookup(ctx, schema.ArtifactScanLookupRequest{Fingerprint: "abc", ScsgUUID: id})
			return err
		}},
		{"POST /v1/artifact-scans/upload-url", func(c *Client) error {
			_, err := c.ArtifactScans.CreateUploadURL(ctx)
			return err
		}},
		{"POST /v1/supply-chain-security-groups", func(c *Client) error {
			_, err := c.SupplyChainGroups.Create(ctx, schema.SupplyChainSecurityGroupCreateRequest{Name: "grp"})
			return err
		}},
		{"PATCH /v1/supply-chain-security-groups/{id}", func(c *Client) error {
			_, err := c.SupplyChainGroups.Update(ctx, id, schema.SupplyChainSecurityGroupPatchRequest{Name: aisec.Value("new")})
			return err
		}},
		{"DELETE /v1/supply-chain-security-groups/{id}", func(c *Client) error {
			return c.SupplyChainGroups.Delete(ctx, id)
		}},
		{"PATCH /v1/supply-chain-security-groups/{id}/rule-instances", func(c *Client) error {
			_, err := c.SupplyChainGroups.UpdateRuleInstances(ctx, id, schema.ScsgRuleInstancesBulkPatchRequest{
				RuleInstances: map[string]schema.ScsgRuleInstancePatchItem{},
			})
			return err
		}},
		{"POST /v1/artifact-overrides", func(c *Client) error {
			_, err := c.ArtifactOverrides.Create(ctx, schema.ArtifactOverrideCreateRequest{
				ArtifactName: "skill",
				ArtifactType: "SKILL",
				Decision:     schema.OverrideDecisionAllow,
				Fingerprint:  "abc",
				TrustedBy:    "user@example.com",
			})
			return err
		}},
		{"DELETE /v1/artifact-overrides/{id}", func(c *Client) error {
			return c.ArtifactOverrides.Delete(ctx, id)
		}},
	}

	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			var hits int32
			tok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(`{"access_token":"tok","expires_in":3600}`))
			}))
			defer tok.Close()
			api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				atomic.AddInt32(&hits, 1)
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"message":"transient"}`))
			}))
			defer api.Close()

			c, err := NewClient(Opts{
				ClientID:      "id",
				ClientSecret:  "secret",
				TsgID:         "123",
				DataEndpoint:  api.URL,
				MgmtEndpoint:  api.URL,
				TokenEndpoint: tok.URL,
				NumRetries:    3,
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := tc.call(c); err == nil {
				t.Fatal("expected error on 500")
			}
			if got := atomic.LoadInt32(&hits); got != 1 {
				t.Fatalf("mutation sent %d times; want exactly 1 (zero automatic retries)", got)
			}
		})
	}
}

func TestSupplyChain_PaginationAndCountCapped(t *testing.T) {
	const id = "550e8400-e29b-41d4-a716-446655440000"

	t.Run("ArtifactScans.ListAll ignores capped total_items", func(t *testing.T) {
		var skips []int
		tok, srv := newTestServers(t, func(w http.ResponseWriter, r *http.Request) {
			skip, _ := strconv.Atoi(r.URL.Query().Get("skip"))
			skips = append(skips, skip)
			var scans []map[string]any
			if skip == 0 {
				scans = []map[string]any{
					{"uuid": id, "tsg_id": "123", "name": "s1", "channel": "CLI", "source_type": "LOCAL", "status": "COMPLETED", "created_at": "t", "updated_at": "t"},
					{"uuid": id, "tsg_id": "123", "name": "s2", "channel": "CLI", "source_type": "LOCAL", "status": "COMPLETED", "created_at": "t", "updated_at": "t"},
				}
			} else if skip == 2 {
				scans = []map[string]any{
					{"uuid": id, "tsg_id": "123", "name": "s3", "channel": "CLI", "source_type": "LOCAL", "status": "COMPLETED", "created_at": "t", "updated_at": "t"},
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"scans":        scans,
				"pagination":   map[string]any{"total_items": 2},
				"count_capped": true,
			})
		})
		defer tok.Close()
		defer srv.Close()

		c := newTestClient(t, tok.URL, srv.URL, srv.URL)
		items, err := c.ArtifactScans.ListAll(context.Background(), ArtifactScanListOpts{}, aisec.CollectOptions{Limit: 2})
		if err != nil {
			t.Fatal(err)
		}
		if len(items) != 3 || len(skips) != 2 || skips[0] != 0 || skips[1] != 2 {
			t.Fatalf("items=%d skips=%v; want 3 items over skips [0 2]", len(items), skips)
		}
	})

	t.Run("Scans.ListAll ignores capped total_items", func(t *testing.T) {
		var skips []int
		tok, srv := newTestServers(t, func(w http.ResponseWriter, r *http.Request) {
			skip, _ := strconv.Atoi(r.URL.Query().Get("skip"))
			skips = append(skips, skip)
			var scans []map[string]any
			if skip == 0 {
				scans = []map[string]any{{"uuid": "s1"}, {"uuid": "s2"}}
			} else if skip == 2 {
				scans = []map[string]any{{"uuid": "s3"}}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"scans":        scans,
				"pagination":   map[string]any{"total_items": 2},
				"count_capped": true,
			})
		})
		defer tok.Close()
		defer srv.Close()

		c := newTestClient(t, tok.URL, srv.URL, srv.URL)
		items, err := c.Scans.ListAll(context.Background(), ScanListOpts{}, aisec.CollectOptions{Limit: 2})
		if err != nil {
			t.Fatal(err)
		}
		if len(items) != 3 || len(skips) != 2 {
			t.Fatalf("items=%d skips=%v; want 3 items over 2 pages", len(items), skips)
		}
	})

	t.Run("Artifacts, SupplyChainGroups, RuleInstances, and ArtifactOverrides ListAll", func(t *testing.T) {
		tok, srv := newTestServers(t, func(w http.ResponseWriter, r *http.Request) {
			skip, _ := strconv.Atoi(r.URL.Query().Get("skip"))
			switch r.URL.Path {
			case "/v1/artifacts":
				var items []map[string]any
				if skip == 0 {
					items = []map[string]any{{"uuid": id, "tsg_id": "123", "name": "a1", "created_at": "t", "updated_at": "t"}}
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"artifacts": items, "pagination": map[string]any{"total_items": 1}, "count_capped": false})
			case "/v1/supply-chain-security-groups":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"supply_chain_security_groups": []map[string]any{{"uuid": id, "tsg_id": "123", "name": "g1", "description": "", "state": "ACTIVE", "is_tombstone": false, "version": 1, "created_at": "t", "updated_at": "t"}},
					"pagination":                   map[string]any{"total_items": 1},
				})
			case "/v1/supply-chain-security-groups/" + id + "/rule-instances":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"rule_instances": []map[string]any{{"uuid": id, "tsg_id": "123", "artifact_type": "SKILL", "security_group_uuid": id, "state": "BLOCKING", "created_at": "t", "updated_at": "t"}},
					"pagination":     map[string]any{"total_items": 1},
				})
			case "/v1/artifact-overrides":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"artifact_overrides": []map[string]any{{"uuid": id, "tsg_id": "123", "artifact_name": "sk", "artifact_type": "SKILL", "decision": "ALLOW", "fingerprint": "fp", "trusted_by": "u@e.com", "created_by": "u", "version": 1, "created_at": "t", "updated_at": "t"}},
					"pagination":         map[string]any{"total_items": 1},
				})
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		})
		defer tok.Close()
		defer srv.Close()

		c := newTestClient(t, tok.URL, srv.URL, srv.URL)
		ctx := context.Background()

		arts, err := c.Artifacts.ListAll(ctx, ArtifactListOpts{ArtifactType: "SKILL"}, aisec.CollectOptions{Limit: 10})
		if err != nil || len(arts) != 1 {
			t.Fatalf("Artifacts.ListAll = %d, %v", len(arts), err)
		}
		groups, err := c.SupplyChainGroups.ListAll(ctx, SupplyChainGroupListOpts{}, aisec.CollectOptions{Limit: 10})
		if err != nil || len(groups) != 1 {
			t.Fatalf("SupplyChainGroups.ListAll = %d, %v", len(groups), err)
		}
		ris, err := c.SupplyChainGroups.ListAllRuleInstances(ctx, id, SupplyChainRuleInstanceListOpts{}, aisec.CollectOptions{Limit: 10})
		if err != nil || len(ris) != 1 {
			t.Fatalf("SupplyChainGroups.ListAllRuleInstances = %d, %v", len(ris), err)
		}
		ovs, err := c.ArtifactOverrides.ListAll(ctx, ArtifactOverrideListOpts{}, aisec.CollectOptions{Limit: 10})
		if err != nil || len(ovs) != 1 {
			t.Fatalf("ArtifactOverrides.ListAll = %d, %v", len(ovs), err)
		}
	})
}

func TestModelSecurity_Dec2026FiltersAndNewFields(t *testing.T) {
	const id = "550e8400-e29b-41d4-a716-446655440000"
	const other = "660e8400-e29b-41d4-a716-446655440000"

	tok, srv := newTestServers(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/scans":
			q := r.URL.Query()
			if q.Get("model_uuid") != id || q.Get("supply_chain_security_group_uuid") != other {
				t.Errorf("unexpected scan list query: %s", r.URL.RawQuery)
			}
			_, _ = w.Write([]byte(`{"scans":[],"pagination":{"total_items":0}}`))
		case "/v1/scans/" + id:
			_, _ = w.Write([]byte(`{"uuid":"` + id + `","tsg_id":"123","created_at":"c","updated_at":"u","model_uri":"s3://m","owner":"o","scan_origin":"MODEL_SECURITY_SDK","security_group_uuid":"` + other + `","security_group_name":"g","eval_outcome":"ALLOWED","source_type":"LOCAL","channel":"CI_CD","model_uuid":"` + other + `","supply_chain_security_group_uuid":"` + id + `","supply_chain_security_group_name":"scsg"}`))
		case "/v1/evaluations/" + id:
			_, _ = w.Write([]byte(`{"uuid":"` + id + `","tsg_id":"123","created_at":"c","updated_at":"u","result":"SKIPPED","violation_count":0,"rule_instance_uuid":"` + other + `","scan_uuid":"` + other + `","rule_name":"r","rule_description":"d","rule_instance_state":"BLOCKING","analysis_type":"dynamic"}`))
		case "/v1/security-rules":
			if r.URL.Query().Get("artifact_type") != "SKILL" {
				t.Errorf("expected artifact_type=SKILL, got %q", r.URL.RawQuery)
			}
			_, _ = w.Write([]byte(`{"rules":[],"pagination":{"total_items":0}}`))
		case "/v1/custom-rules":
			if r.URL.Query().Get("artifact_type") != "SKILL" {
				t.Errorf("expected artifact_type=SKILL, got %q", r.URL.RawQuery)
			}
			_, _ = w.Write([]byte(`{"custom_rules":[],"pagination":{"total_items":0}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	defer tok.Close()
	defer srv.Close()

	c := newTestClient(t, tok.URL, srv.URL, srv.URL)
	ctx := context.Background()

	if _, err := c.Scans.List(ctx, ScanListOpts{ModelUUID: id, SupplyChainSecurityGroupUUID: other}); err != nil {
		t.Fatal(err)
	}
	scan, err := c.Scans.Get(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if scan.Channel == nil || *scan.Channel != schema.ChannelCiCd {
		t.Errorf("Channel = %v; want CI_CD", scan.Channel)
	}
	if scan.ModelUUID != other || scan.SupplyChainSecurityGroupUUID != id || scan.SupplyChainSecurityGroupName != "scsg" {
		t.Errorf("unexpected new scan fields: %+v", scan)
	}

	eval, err := c.Scans.GetEvaluation(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if eval.Result != RuleEvaluationResultSkipped {
		t.Errorf("Result = %q; want SKIPPED", eval.Result)
	}
	if eval.AnalysisType == nil || *eval.AnalysisType != schema.AnalysisTypeDynamic {
		t.Errorf("AnalysisType = %v; want dynamic", eval.AnalysisType)
	}

	if _, err := c.SecurityRules.List(ctx, RuleListOpts{ArtifactType: "SKILL"}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.CustomRules.List(ctx, CustomRuleListOpts{ArtifactType: "SKILL"}); err != nil {
		t.Fatal(err)
	}
}

func TestModelSecurity_TolerantRuleDecoding(t *testing.T) {
	const id = "550e8400-e29b-41d4-a716-446655440000"
	const other = "660e8400-e29b-41d4-a716-446655440000"

	// Server response omitting editable_fields, constant_values, default_values and using future open enums.
	omittedRuleJSON := `{"uuid":"` + id + `","name":"rule","description":"desc","rule_type":"FUTURE_TYPE","compatible_sources":[],"default_state":"FUTURE_STATE","remediation":{"description":"fix","steps":[],"url":"https://example.test/fix"}}`
	nullRuleJSON := `{"uuid":"` + id + `","name":"rule-null","description":"desc","rule_type":"ARTIFACT","compatible_sources":["LOCAL"],"default_state":"BLOCKING","remediation":null,"editable_fields":null,"constant_values":null,"default_values":null,"analysis_type":"static","artifact_type":"SKILL"}`
	instanceJSON := `{"uuid":"` + id + `","tsg_id":"123","created_at":"c","updated_at":"u","security_group_uuid":"` + other + `","state":"BLOCKING","rule":` + omittedRuleJSON + `}`
	scsgInstanceJSON := `{"uuid":"` + id + `","tsg_id":"123","created_at":"c","updated_at":"u","artifact_type":"SKILL","security_group_uuid":"` + other + `","state":"BLOCKING","rule":` + omittedRuleJSON + `}`

	tok, srv := newTestServers(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/security-rules/" + id:
			_, _ = w.Write([]byte(omittedRuleJSON))
		case "/v1/security-rules":
			_, _ = w.Write([]byte(`{"rules":[` + omittedRuleJSON + `,` + nullRuleJSON + `],"pagination":{"total_items":2}}`))
		case "/v1/security-groups/" + other + "/rule-instances/" + id:
			_, _ = w.Write([]byte(instanceJSON))
		case "/v1/security-groups/" + other + "/rule-instances":
			_, _ = w.Write([]byte(`{"rule_instances":[` + instanceJSON + `],"pagination":{"total_items":1}}`))
		case "/v1/supply-chain-security-groups/" + other + "/rule-instances/" + id:
			_, _ = w.Write([]byte(scsgInstanceJSON))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	defer tok.Close()
	defer srv.Close()

	c := newTestClient(t, tok.URL, srv.URL, srv.URL)
	ctx := context.Background()

	rule, err := c.SecurityRules.Get(ctx, id)
	if err != nil {
		t.Fatalf("SecurityRules.Get failed on omitted rule fields: %v", err)
	}
	if rule.RuleType != RuleType("FUTURE_TYPE") || rule.DefaultState != RuleState("FUTURE_STATE") {
		t.Errorf("unexpected future enum decoding: %+v", rule)
	}
	if len(rule.EditableFields) != 0 || len(rule.ConstantValues) != 0 || len(rule.DefaultValues) != 0 {
		t.Errorf("expected empty omitted fields, got %+v", rule)
	}

	detailRule, err := c.SecurityRules.GetDetails(ctx, id)
	if err != nil {
		t.Fatalf("SecurityRules.GetDetails failed on omitted rule fields: %v", err)
	}
	if detailRule.EditableFields != nil || detailRule.ConstantValues != nil || detailRule.DefaultValues != nil {
		t.Errorf("expected nil optional pointers when omitted, got %+v", detailRule)
	}

	list, err := c.SecurityRules.List(ctx, RuleListOpts{})
	if err != nil || len(list.Items) != 2 {
		t.Fatalf("SecurityRules.List failed: %v, len=%d", err, len(list.Items))
	}
	if list.Items[1].ArtifactType == nil || *list.Items[1].ArtifactType != schema.SupplyChainArtifactTypeSkill {
		t.Errorf("expected ArtifactType=SKILL on second item, got %+v", list.Items[1])
	}

	detailList, err := c.SecurityRules.ListDetails(ctx, RuleListOpts{})
	if err != nil || len(detailList.Rules) != 2 {
		t.Fatalf("SecurityRules.ListDetails failed: %v", err)
	}

	ri, err := c.SecurityGroups.GetRuleInstance(ctx, other, id)
	if err != nil || ri.Rule == nil || ri.Rule.RuleType != RuleType("FUTURE_TYPE") {
		t.Fatalf("SecurityGroups.GetRuleInstance failed: ri=%+v err=%v", ri, err)
	}
	if _, err := c.SecurityGroups.ListRuleInstances(ctx, other, RuleInstanceListOpts{}); err != nil {
		t.Fatalf("SecurityGroups.ListRuleInstances failed: %v", err)
	}
	if _, err := c.SecurityGroups.GetRuleInstanceDetails(ctx, other, id); err != nil {
		t.Fatalf("SecurityGroups.GetRuleInstanceDetails failed: %v", err)
	}
	if _, err := c.SecurityGroups.ListRuleInstanceDetails(ctx, other, RuleInstanceListOpts{}); err != nil {
		t.Fatalf("SecurityGroups.ListRuleInstanceDetails failed: %v", err)
	}

	scsgRI, err := c.SupplyChainGroups.GetRuleInstance(ctx, other, id)
	if err != nil {
		t.Fatalf("SupplyChainGroups.GetRuleInstance failed: %v", err)
	}
	embedded, ok := scsgRI.Rule.Get()
	if !ok || embedded.RuleType != schema.RuleType("FUTURE_TYPE") {
		t.Fatalf("expected embedded SCSG rule with FUTURE_TYPE, got %+v", scsgRI.Rule)
	}
}
