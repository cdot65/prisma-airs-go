package dlp_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/cdot65/prisma-airs-go/aisec"
	"github.com/cdot65/prisma-airs-go/aisec/dlp"
	"github.com/cdot65/prisma-airs-go/aisec/dlp/schema"
	parity "github.com/cdot65/prisma-airs-go/aisec/parity/schema"
	"github.com/cdot65/prisma-airs-go/aisec/runtime"
)

func newTestServers(t *testing.T, handler http.HandlerFunc) (*httptest.Server, *httptest.Server) {
	t.Helper()
	tok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"access_token":"test-token","expires_in":3600,"token_type":"Bearer"}`))
	}))
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			t.Errorf("missing Bearer auth: %q", r.Header.Get("Authorization"))
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		handler(w, r)
	}))
	t.Cleanup(tok.Close)
	t.Cleanup(api.Close)
	return tok, api
}

func newTestClient(t *testing.T, tokenURL, apiURL string) *dlp.Client {
	t.Helper()
	c, err := dlp.NewClient(dlp.Opts{
		ClientID:      "id",
		ClientSecret:  "secret",
		TsgID:         "123",
		Endpoint:      apiURL,
		TokenEndpoint: tokenURL,
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func boolPtr(v bool) *bool    { return &v }
func intPtr(v int) *int       { return &v }
func strPtr(v string) *string { return &v }

func TestSubClients_AllPresent(t *testing.T) {
	tok, api := newTestServers(t, func(w http.ResponseWriter, _ *http.Request) {})
	c := newTestClient(t, tok.URL, api.URL)
	if c.DataFilteringProfiles == nil {
		t.Error("DataFilteringProfiles is nil")
	}
	if c.DataPatterns == nil {
		t.Error("DataPatterns is nil")
	}
	if c.DataProfiles == nil {
		t.Error("DataProfiles is nil")
	}
	if c.Dictionaries == nil {
		t.Error("Dictionaries is nil")
	}
	if c.Peripherals == nil {
		t.Error("Peripherals is nil")
	}
	if c.OcrEnablement == nil {
		t.Error("OcrEnablement is nil")
	}
	if c.EndpointPolicies == nil {
		t.Error("EndpointPolicies is nil")
	}
	if c.DocumentTypes == nil {
		t.Error("DocumentTypes is nil")
	}
	if c.EdmDatasets == nil {
		t.Error("EdmDatasets is nil")
	}
	if c.Reports == nil {
		t.Error("Reports is nil")
	}
	if c.Incidents == nil {
		t.Error("Incidents is nil")
	}
	if c.LegacyIncidents == nil {
		t.Error("LegacyIncidents is nil")
	}
}

func TestNewClient_CredentialsAndEndpointPrecedence(t *testing.T) {
	t.Run("PANW_DLP_* overrides PANW_MGMT_* and PANW_DLP_ENDPOINT overrides PANW_MGMT_DLP_ENDPOINT", func(t *testing.T) {
		var gotAuth string
		var dlpHits, fallbackHits int32
		tok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotAuth = r.Header.Get("Authorization")
			_, _ = w.Write([]byte(`{"access_token":"tok","expires_in":3600}`))
		}))
		defer tok.Close()
		dlpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			atomic.AddInt32(&dlpHits, 1)
			_, _ = w.Write([]byte(`{"ocr_enablement":"ENABLED"}`))
		}))
		defer dlpSrv.Close()
		fallbackSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			atomic.AddInt32(&fallbackHits, 1)
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer fallbackSrv.Close()

		t.Setenv(aisec.EnvMgmtClientID, "mgmt-id")
		t.Setenv(aisec.EnvMgmtClientSecret, "mgmt-secret")
		t.Setenv(aisec.EnvMgmtTsgID, "999")
		t.Setenv(aisec.EnvDLPEndpoint, fallbackSrv.URL)
		t.Setenv(aisec.EnvDLPClientID, "dlp-id")
		t.Setenv(aisec.EnvDLPClientSecret, "dlp-secret")
		t.Setenv(aisec.EnvDLPTsgID, "111")
		t.Setenv(aisec.EnvDLPAPIEndpoint, dlpSrv.URL)
		t.Setenv(aisec.EnvDLPTokenEndpoint, tok.URL)

		c, err := dlp.NewClient(dlp.Opts{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.OcrEnablement.Get(context.Background(), "prisma-access"); err != nil {
			t.Fatal(err)
		}
		if atomic.LoadInt32(&dlpHits) != 1 || atomic.LoadInt32(&fallbackHits) != 0 {
			t.Fatalf("dlpHits=%d fallbackHits=%d; want 1, 0", dlpHits, fallbackHits)
		}
		if gotAuth == "" {
			t.Fatal("expected OAuth token request")
		}
	})

	t.Run("falls back to PANW_MGMT_* and PANW_MGMT_DLP_ENDPOINT", func(t *testing.T) {
		var hits int32
		tok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"access_token":"tok","expires_in":3600}`))
		}))
		defer tok.Close()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			atomic.AddInt32(&hits, 1)
			_, _ = w.Write([]byte(`{"ocr_enablement":"ENABLED"}`))
		}))
		defer srv.Close()

		t.Setenv(aisec.EnvDLPClientID, "")
		t.Setenv(aisec.EnvDLPClientSecret, "")
		t.Setenv(aisec.EnvDLPTsgID, "")
		t.Setenv(aisec.EnvDLPAPIEndpoint, "")
		t.Setenv(aisec.EnvDLPTokenEndpoint, "")
		t.Setenv(aisec.EnvMgmtClientID, "mgmt-id")
		t.Setenv(aisec.EnvMgmtClientSecret, "mgmt-secret")
		t.Setenv(aisec.EnvMgmtTsgID, "999")
		t.Setenv(aisec.EnvDLPEndpoint, srv.URL)
		t.Setenv(aisec.EnvMgmtTokenEndpoint, tok.URL)

		c, err := dlp.NewClient(dlp.Opts{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.OcrEnablement.Get(context.Background(), ""); err != nil {
			t.Fatal(err)
		}
		if atomic.LoadInt32(&hits) != 1 {
			t.Fatalf("hits=%d; want 1", hits)
		}
	})

	t.Run("rejects invalid endpoint", func(t *testing.T) {
		_, err := dlp.NewClient(dlp.Opts{
			ClientID:     "id",
			ClientSecret: "secret",
			TsgID:        "123",
			Endpoint:     "http://insecure.example.com",
		})
		if err == nil {
			t.Fatal("expected error for insecure non-loopback endpoint")
		}
	})
}

func TestDLP_All57SpecOperations(t *testing.T) {
	ctx := context.Background()
	usbReq, err := schema.NewPeripheralRequestFromUsbPeripheralRequest(schema.UsbPeripheralRequest{
		Type: "usb",
		Name: "test-usb",
	})
	if err != nil {
		t.Fatal(err)
	}
	var dpReq parity.DataPatternRequest
	if err := json.Unmarshal([]byte(`{"name":"pat","type":"predefined","detection_config":{"technique":"edm"}}`), &dpReq); err != nil {
		t.Fatal(err)
	}
	var dpPatchReq parity.DataPatternPatchRequest
	if err := json.Unmarshal([]byte(`{"name":"pat2","type":"predefined","detection_config":{"technique":"edm"}}`), &dpPatchReq); err != nil {
		t.Fatal(err)
	}
	var profReq parity.AdvancedDataProfileRequest
	if err := json.Unmarshal([]byte(`{"name":"prof","detection_rules":[{"rule_type":"expression_tree","expression_tree":{"operator_type":"and","rule_item":{"detection_technique":"regex","match_type":"include"}}}]}`), &profReq); err != nil {
		t.Fatal(err)
	}
	var filterReq parity.DataFilteringProfileRequest
	if err := json.Unmarshal([]byte(`{"name":"dfp"}`), &filterReq); err != nil {
		t.Fatal(err)
	}

	type opCase struct {
		name      string
		method    string
		template  string
		wantPath  string
		wantQuery map[string][]string
		wantCT    string
		status    int
		reply     string
		call      func(*dlp.Client) error
	}

	cases := []opCase{
		// Baseline 4 clients (20 ops)
		{"GET /v2/api/data-filtering-profiles", "GET", "/v2/api/data-filtering-profiles", "/v2/api/data-filtering-profiles",
			map[string][]string{"page": {"0"}, "size": {"10"}, "sort": {"name,asc"}, "status": {"enabled"}, "name": {"corp"}}, "", 200, `{"content":[],"last":true}`,
			func(c *dlp.Client) error {
				_, err := c.DataFilteringProfiles.List(ctx, dlp.DataFilteringProfileListOptions{Page: intPtr(0), Size: intPtr(10), Sort: []string{"name,asc"}, Status: "enabled", Name: "corp"})
				return err
			}},
		{"GET /v2/api/data-filtering-profiles/{resourceId}", "GET", "/v2/api/data-filtering-profiles/{resourceId}", "/v2/api/data-filtering-profiles/id%2F1",
			nil, "", 200, `{"id":"id/1","name":"corp"}`,
			func(c *dlp.Client) error { _, err := c.DataFilteringProfiles.Get(ctx, "id/1"); return err }},
		{"PUT /v2/api/data-filtering-profiles/{resourceId}", "PUT", "/v2/api/data-filtering-profiles/{resourceId}", "/v2/api/data-filtering-profiles/id-1",
			nil, "application/json", 200, `{"id":"id-1","name":"dfp"}`,
			func(c *dlp.Client) error {
				_, err := c.DataFilteringProfiles.Replace(ctx, "id-1", filterReq)
				return err
			}},

		{"GET /v2/api/data-patterns", "GET", "/v2/api/data-patterns", "/v2/api/data-patterns",
			map[string][]string{"page": {"1"}, "size": {"20"}}, "", 200, `{"content":[],"last":true}`,
			func(c *dlp.Client) error {
				_, err := c.DataPatterns.List(ctx, dlp.ListOptions{Page: intPtr(1), Size: intPtr(20)})
				return err
			}},
		{"POST /v2/api/data-patterns", "POST", "/v2/api/data-patterns", "/v2/api/data-patterns",
			nil, "application/json", 201, `{"id":"pat-1","name":"pat"}`,
			func(c *dlp.Client) error { _, err := c.DataPatterns.Create(ctx, dpReq); return err }},
		{"GET /v2/api/data-patterns/{resourceId}", "GET", "/v2/api/data-patterns/{resourceId}", "/v2/api/data-patterns/pat-1",
			nil, "", 200, `{"id":"pat-1","name":"pat"}`,
			func(c *dlp.Client) error { _, err := c.DataPatterns.Get(ctx, "pat-1"); return err }},
		{"PUT /v2/api/data-patterns/{resourceId}", "PUT", "/v2/api/data-patterns/{resourceId}", "/v2/api/data-patterns/pat-1",
			nil, "application/json", 200, `{"id":"pat-1","name":"pat"}`,
			func(c *dlp.Client) error { _, err := c.DataPatterns.Replace(ctx, "pat-1", dpReq); return err }},
		{"PATCH /v2/api/data-patterns/{resourceId}", "PATCH", "/v2/api/data-patterns/{resourceId}", "/v2/api/data-patterns/pat-1",
			nil, "application/merge-patch+json", 200, `{"id":"pat-1","name":"pat2"}`,
			func(c *dlp.Client) error {
				_, err := c.DataPatterns.Patch(ctx, "pat-1", dpPatchReq)
				return err
			}},
		{"DELETE /v2/api/data-patterns/{resourceId}", "DELETE", "/v2/api/data-patterns/{resourceId}", "/v2/api/data-patterns/pat-1",
			nil, "", 204, "",
			func(c *dlp.Client) error { return c.DataPatterns.Delete(ctx, "pat-1") }},

		{"GET /v2/api/data-profiles", "GET", "/v2/api/data-profiles", "/v2/api/data-profiles",
			nil, "", 200, `{"content":[],"last":true}`,
			func(c *dlp.Client) error { _, err := c.DataProfiles.List(ctx, dlp.ListOptions{}); return err }},
		{"POST /v2/api/data-profiles", "POST", "/v2/api/data-profiles", "/v2/api/data-profiles",
			nil, "application/json", 201, `{"id":"prof-1","name":"prof"}`,
			func(c *dlp.Client) error { _, err := c.DataProfiles.Create(ctx, profReq); return err }},
		{"GET /v2/api/data-profiles/{resourceId}", "GET", "/v2/api/data-profiles/{resourceId}", "/v2/api/data-profiles/prof-1",
			nil, "", 200, `{"id":"prof-1","name":"prof"}`,
			func(c *dlp.Client) error { _, err := c.DataProfiles.Get(ctx, "prof-1"); return err }},
		{"PUT /v2/api/data-profiles/{resourceId}", "PUT", "/v2/api/data-profiles/{resourceId}", "/v2/api/data-profiles/prof-1",
			nil, "application/json", 200, `{"id":"prof-1","name":"prof"}`,
			func(c *dlp.Client) error { _, err := c.DataProfiles.Replace(ctx, "prof-1", profReq); return err }},
		{"PATCH /v2/api/data-profiles/{resourceId}", "PATCH", "/v2/api/data-profiles/{resourceId}", "/v2/api/data-profiles/prof-1",
			nil, "application/merge-patch+json", 200, `{"id":"prof-1","name":"prof2"}`,
			func(c *dlp.Client) error {
				_, err := c.DataProfiles.Patch(ctx, "prof-1", parity.DataProfilePatchRequest{Name: "prof2", ProfileType: "basic"})
				return err
			}},

		{"GET /v2/api/dictionaries", "GET", "/v2/api/dictionaries", "/v2/api/dictionaries",
			map[string][]string{"keywords": {"false"}}, "", 200, `{"content":[],"last":true}`,
			func(c *dlp.Client) error {
				_, err := c.Dictionaries.List(ctx, dlp.ListOptions{Keywords: boolPtr(false)})
				return err
			}},
		{"POST /v2/api/dictionaries", "POST", "/v2/api/dictionaries", "/v2/api/dictionaries",
			map[string][]string{"keywords": {"true"}}, "multipart/form-data", 201, `{"id":"dict-1","name":"d"}`,
			func(c *dlp.Client) error {
				_, err := c.Dictionaries.Create(ctx, dlp.DictionaryUpload{
					Metadata:        parity.DictionaryRequest{Name: "d", Category: "Confidential", OriginalFileName: "terms.txt", RegionName: "us", IsCaseSensitive: boolPtr(false)},
					File:            []byte("alpha\nbeta\n"),
					IncludeKeywords: boolPtr(true),
				})
				return err
			}},
		{"GET /v2/api/dictionaries/{resourceId}", "GET", "/v2/api/dictionaries/{resourceId}", "/v2/api/dictionaries/dict-1",
			map[string][]string{"keywords": {"true"}}, "", 200, `{"id":"dict-1","name":"d"}`,
			func(c *dlp.Client) error {
				_, err := c.Dictionaries.Get(ctx, "dict-1", dlp.DictionaryGetOptions{IncludeKeywords: boolPtr(true)})
				return err
			}},
		{"PUT /v2/api/dictionaries/{resourceId}", "PUT", "/v2/api/dictionaries/{resourceId}", "/v2/api/dictionaries/dict-1",
			nil, "multipart/form-data", 204, "",
			func(c *dlp.Client) error {
				_, err := c.Dictionaries.Replace(ctx, "dict-1", dlp.DictionaryUpload{
					Metadata: parity.DictionaryRequest{Name: "d", Category: "Confidential", OriginalFileName: "terms.txt", RegionName: "us"},
					File:     []byte("alpha\n"),
				})
				return err
			}},
		{"PATCH /v2/api/dictionaries/{resourceId}", "PATCH", "/v2/api/dictionaries/{resourceId}", "/v2/api/dictionaries/dict-1",
			nil, "application/merge-patch+json", 200, `{"id":"dict-1","name":"d2"}`,
			func(c *dlp.Client) error {
				_, err := c.Dictionaries.Patch(ctx, "dict-1", parity.DictionaryPatchRequest{Name: "d2", Category: "Confidential", OriginalFileName: "terms.txt"})
				return err
			}},
		{"DELETE /v2/api/dictionaries/{resourceId}", "DELETE", "/v2/api/dictionaries/{resourceId}", "/v2/api/dictionaries/dict-1",
			nil, "", 204, "",
			func(c *dlp.Client) error { return c.Dictionaries.Delete(ctx, "dict-1") }},

		// 8 new clients (37 ops)
		// 1. Peripherals (5)
		{"GET /v2/api/peripherals", "GET", "/v2/api/peripherals", "/v2/api/peripherals",
			map[string][]string{"page": {"0"}, "size": {"5"}, "peripheral-type": {"usb"}, "with-groups": {"true"}}, "", 200, `{"content":[],"last":true}`,
			func(c *dlp.Client) error {
				_, err := c.Peripherals.List(ctx, dlp.PeripheralListOptions{Page: intPtr(0), Size: intPtr(5), PeripheralType: "usb", WithGroups: boolPtr(true)})
				return err
			}},
		{"POST /v2/api/peripherals", "POST", "/v2/api/peripherals", "/v2/api/peripherals",
			nil, "application/json", 201, `{"id":"per-1","name":"test-usb","type":"usb"}`,
			func(c *dlp.Client) error { _, err := c.Peripherals.Create(ctx, usbReq); return err }},
		{"GET /v2/api/peripherals/{resourceId}", "GET", "/v2/api/peripherals/{resourceId}", "/v2/api/peripherals/per-1",
			nil, "", 200, `{"id":"per-1","name":"test-usb","type":"usb"}`,
			func(c *dlp.Client) error { _, err := c.Peripherals.Get(ctx, "per-1"); return err }},
		{"PUT /v2/api/peripherals/{resourceId}", "PUT", "/v2/api/peripherals/{resourceId}", "/v2/api/peripherals/per-1",
			nil, "application/json", 200, `{"id":"per-1","name":"test-usb","type":"usb"}`,
			func(c *dlp.Client) error { _, err := c.Peripherals.Replace(ctx, "per-1", usbReq); return err }},
		{"DELETE /v2/api/peripherals/{resourceId}", "DELETE", "/v2/api/peripherals/{resourceId}", "/v2/api/peripherals/per-1",
			nil, "", 204, "",
			func(c *dlp.Client) error { return c.Peripherals.Delete(ctx, "per-1") }},

		// 2. OCR Enablement (2)
		{"GET /v2/api/ocr", "GET", "/v2/api/ocr", "/v2/api/ocr",
			map[string][]string{"target-service-name": {"prisma-access"}}, "", 200, `{"ocr_enablement":"ENABLED","service_name":"prisma-access"}`,
			func(c *dlp.Client) error { _, err := c.OcrEnablement.Get(ctx, "prisma-access"); return err }},
		{"PUT /v2/api/ocr", "PUT", "/v2/api/ocr", "/v2/api/ocr",
			nil, "application/json", 204, "",
			func(c *dlp.Client) error {
				return c.OcrEnablement.Update(ctx, schema.OcrEnablementRequest{OcrEnablement: "ENABLED", TargetServiceName: "prisma-access"})
			}},

		// 3. Endpoint Policies (6)
		{"GET /v2/api/endpoint-policies", "GET", "/v2/api/endpoint-policies", "/v2/api/endpoint-policies",
			map[string][]string{"page": {"0"}, "size": {"10"}, "enabled": {"false"}}, "", 200, `{"content":[],"last":true}`,
			func(c *dlp.Client) error {
				_, err := c.EndpointPolicies.List(ctx, dlp.EndpointPolicyListOptions{Page: intPtr(0), Size: intPtr(10), Enabled: boolPtr(false)})
				return err
			}},
		{"POST /v2/api/endpoint-policies", "POST", "/v2/api/endpoint-policies", "/v2/api/endpoint-policies",
			nil, "application/json", 201, `{"id":"ep-1","name":"ep"}`,
			func(c *dlp.Client) error {
				_, err := c.EndpointPolicies.Create(ctx, schema.EndpointPolicyRequest{Name: "ep"})
				return err
			}},
		{"GET /v2/api/endpoint-policies/{resourceId}", "GET", "/v2/api/endpoint-policies/{resourceId}", "/v2/api/endpoint-policies/ep-1",
			nil, "", 200, `{"id":"ep-1","name":"ep"}`,
			func(c *dlp.Client) error { _, err := c.EndpointPolicies.Get(ctx, "ep-1"); return err }},
		{"PUT /v2/api/endpoint-policies/{resourceId}", "PUT", "/v2/api/endpoint-policies/{resourceId}", "/v2/api/endpoint-policies/ep-1",
			nil, "application/json", 200, `{"id":"ep-1","name":"ep"}`,
			func(c *dlp.Client) error {
				_, err := c.EndpointPolicies.Replace(ctx, "ep-1", schema.EndpointPolicyRequest{Name: "ep"})
				return err
			}},
		{"PATCH /v2/api/endpoint-policies/{resourceId}", "PATCH", "/v2/api/endpoint-policies/{resourceId}", "/v2/api/endpoint-policies/ep-1",
			nil, "application/merge-patch+json", 200, `{"id":"ep-1","name":"ep2"}`,
			func(c *dlp.Client) error {
				_, err := c.EndpointPolicies.Patch(ctx, "ep-1", schema.EndpointPolicyPatchRequest{Name: aisec.Value("ep2"), Description: aisec.Null[string]()})
				return err
			}},
		{"DELETE /v2/api/endpoint-policies/{resourceId}", "DELETE", "/v2/api/endpoint-policies/{resourceId}", "/v2/api/endpoint-policies/ep-1",
			nil, "", 204, "",
			func(c *dlp.Client) error { return c.EndpointPolicies.Delete(ctx, "ep-1") }},

		// 4. Document Types (6)
		{"GET /v2/api/document-types", "GET", "/v2/api/document-types", "/v2/api/document-types",
			map[string][]string{"page": {"0"}, "size": {"10"}}, "", 200, `{"content":[],"last":true}`,
			func(c *dlp.Client) error {
				_, err := c.DocumentTypes.List(ctx, dlp.ListOptions{Page: intPtr(0), Size: intPtr(10)})
				return err
			}},
		{"POST /v2/api/document-types", "POST", "/v2/api/document-types", "/v2/api/document-types",
			nil, "multipart/form-data", 201, `{"id":"dt-1","name":"contracts"}`,
			func(c *dlp.Client) error {
				_, err := c.DocumentTypes.Create(ctx, dlp.DocumentTypeUpload{
					Metadata: schema.DocumentTypeRequest{Name: "contracts", Category: "Legal", OriginalFileName: "sample.zip", DetectionTechnique: "document_fingerprint"},
					File:     &dlp.BinaryFile{Filename: "sample.zip", ContentType: "application/zip", Data: []byte("PK")},
				})
				return err
			}},
		{"GET /v2/api/document-types/{resourceId}", "GET", "/v2/api/document-types/{resourceId}", "/v2/api/document-types/dt-1",
			nil, "", 200, `{"id":"dt-1","name":"contracts"}`,
			func(c *dlp.Client) error { _, err := c.DocumentTypes.Get(ctx, "dt-1"); return err }},
		{"PUT /v2/api/document-types/{resourceId}", "PUT", "/v2/api/document-types/{resourceId}", "/v2/api/document-types/dt-1",
			nil, "application/json", 200, `{"id":"dt-1","name":"contracts"}`,
			func(c *dlp.Client) error {
				_, err := c.DocumentTypes.Replace(ctx, "dt-1", schema.DocumentTypeRequest{Name: "contracts", Category: "Legal", OriginalFileName: "sample.zip", DetectionTechnique: "document_fingerprint"})
				return err
			}},
		{"PATCH /v2/api/document-types/{resourceId}", "PATCH", "/v2/api/document-types/{resourceId}", "/v2/api/document-types/dt-1",
			nil, "application/merge-patch+json", 200, `{"id":"dt-1","name":"contracts2"}`,
			func(c *dlp.Client) error {
				_, err := c.DocumentTypes.Patch(ctx, "dt-1", schema.DocumentTypePatchRequest{Name: aisec.Value("contracts2"), Description: aisec.Null[string]()})
				return err
			}},
		{"DELETE /v2/api/document-types/{resourceId}", "DELETE", "/v2/api/document-types/{resourceId}", "/v2/api/document-types/dt-1",
			nil, "", 204, "",
			func(c *dlp.Client) error { return c.DocumentTypes.Delete(ctx, "dt-1") }},

		// 5. EDM Datasets (3)
		{"GET /v2/api/edm-datasets", "GET", "/v2/api/edm-datasets", "/v2/api/edm-datasets",
			map[string][]string{"page": {"0"}, "size": {"10"}}, "", 200, `{"content":[],"last":true}`,
			func(c *dlp.Client) error {
				_, err := c.EdmDatasets.List(ctx, dlp.ListOptions{Page: intPtr(0), Size: intPtr(10)})
				return err
			}},
		{"GET /v2/api/edm-datasets/{resourceId}", "GET", "/v2/api/edm-datasets/{resourceId}", "/v2/api/edm-datasets/edm-1",
			nil, "", 200, `{"id":"edm-1","name":"customers"}`,
			func(c *dlp.Client) error { _, err := c.EdmDatasets.Get(ctx, "edm-1"); return err }},
		{"DELETE /v2/api/edm-datasets/{resourceId}", "DELETE", "/v2/api/edm-datasets/{resourceId}", "/v2/api/edm-datasets/edm-1",
			nil, "", 204, "",
			func(c *dlp.Client) error { return c.EdmDatasets.Delete(ctx, "edm-1") }},

		// 6. Reports (1)
		{"GET /v1/public/report/{reportId}", "GET", "/v1/public/report/{reportId}", "/v1/public/report/rep-1",
			map[string][]string{"fetchSnippets": {"true"}}, "", 200, `{"report_id":"rep-1","file_name":"doc.pdf"}`,
			func(c *dlp.Client) error { _, err := c.Reports.Get(ctx, "rep-1", boolPtr(true)); return err }},

		// 7. Incidents v4 (5)
		{"POST /v4/api/incidents", "POST", "/v4/api/incidents", "/v4/api/incidents",
			map[string][]string{"include_data_profiles": {"true"}}, "application/json", 200, `{"query_token":"tok-1","status":"COMPLETED"}`,
			func(c *dlp.Client) error {
				_, err := c.Incidents.Query(ctx, schema.IncidentInventoryRequest{TimeRange: "HOUR_24"}, boolPtr(true))
				return err
			}},
		{"GET /v4/api/incidents", "GET", "/v4/api/incidents", "/v4/api/incidents",
			map[string][]string{"token": {"tok-1"}, "offset": {"0"}, "pageSize": {"25"}, "include_data_profiles": {"false"}}, "", 200, `{"query_token":"tok-1","status":"COMPLETED"}`,
			func(c *dlp.Client) error {
				_, err := c.Incidents.Results(ctx, dlp.IncidentResultsOptions{Token: "tok-1", Offset: 0, PageSize: 25, IncludeDataProfiles: boolPtr(false)})
				return err
			}},
		{"POST /v4/api/incidents/download", "POST", "/v4/api/incidents/download", "/v4/api/incidents/download",
			nil, "application/json", 200, `{"download_url":"https://download.example/csv"}`,
			func(c *dlp.Client) error {
				_, err := c.Incidents.Export(ctx, schema.ResultsDownloadRequest{TimeRange: "HOUR_24", Token: strPtr("tok-1")})
				return err
			}},
		{"POST /v4/api/incidents/management", "POST", "/v4/api/incidents/management", "/v4/api/incidents/management",
			nil, "application/json", 200, `{"success":1}`,
			func(c *dlp.Client) error {
				_, err := c.Incidents.Update(ctx, schema.IncidentUpdateRequest{IncidentIds: []string{"inc-1"}})
				return err
			}},
		{"GET /v4/api/incidents/{id}", "GET", "/v4/api/incidents/{id}", "/v4/api/incidents/inc-1",
			map[string][]string{"includeSnippets": {"false"}}, "", 200, `{"incident":{"id":"inc-1"}}`,
			func(c *dlp.Client) error { _, err := c.Incidents.Get(ctx, "inc-1", boolPtr(false)); return err }},

		// 8. Legacy Incidents v1/v2 (9)
		{"GET /v2/api/incidents", "GET", "/v2/api/incidents", "/v2/api/incidents",
			map[string][]string{"ascending": {"true"}, "channel": {"prisma-access"}, "page_number": {"1"}, "page_size": {"10"}, "region": {"us"}, "report_ids": {"r1", "r2"}, "user_ids": {"u1"}}, "", 200, `{"incidents":[]}`,
			func(c *dlp.Client) error {
				_, err := c.LegacyIncidents.List(ctx, dlp.LegacyIncidentListOptions{
					Ascending: boolPtr(true), Channel: "prisma-access", PageNumber: intPtr(1), PageSize: intPtr(10),
					Region: "us", ReportIDs: []string{"r1", "r2"}, UserIDs: []string{"u1"},
				})
				return err
			}},
		{"GET /v2/api/incidents/{incidentID}", "GET", "/v2/api/incidents/{incidentID}", "/v2/api/incidents/inc-1",
			map[string][]string{"region": {"us"}}, "", 200, `{"incident_id":"inc-1"}`,
			func(c *dlp.Client) error { _, err := c.LegacyIncidents.Get(ctx, "inc-1", "us"); return err }},
		{"PUT /v1/api/incidents/{incidentID}/assignee", "PUT", "/v1/api/incidents/{incidentID}/assignee", "/v1/api/incidents/inc-1/assignee",
			map[string][]string{"region": {"us"}}, "application/json", 200, "",
			func(c *dlp.Client) error {
				return c.LegacyIncidents.SetAssignee(ctx, "inc-1", "analyst@example.com", "us")
			}},
		{"PUT /v1/api/incidents/{incidentID}/notes", "PUT", "/v1/api/incidents/{incidentID}/notes", "/v1/api/incidents/inc-1/notes",
			map[string][]string{"region": {"us"}}, "application/json", 200, "",
			func(c *dlp.Client) error { return c.LegacyIncidents.SetNotes(ctx, "inc-1", "investigating", "us") }},
		{"DELETE /v1/api/incidents/{incidentID}/notes", "DELETE", "/v1/api/incidents/{incidentID}/notes", "/v1/api/incidents/inc-1/notes",
			map[string][]string{"region": {"us"}}, "", 200, "",
			func(c *dlp.Client) error { return c.LegacyIncidents.DeleteNotes(ctx, "inc-1", "us") }},
		{"PUT /v1/api/incidents/{incidentID}/resolution-status", "PUT", "/v1/api/incidents/{incidentID}/resolution-status", "/v1/api/incidents/inc-1/resolution-status",
			map[string][]string{"region": {"us"}}, "application/json", 200, "",
			func(c *dlp.Client) error {
				return c.LegacyIncidents.SetResolutionStatus(ctx, "inc-1", "RESOLVED", "us")
			}},
		{"GET /v1/api/incidents/assignee", "GET", "/v1/api/incidents/assignee", "/v1/api/incidents/assignee",
			nil, "", 200, `[{"id":"a-1","status":"ACTIVE"}]`,
			func(c *dlp.Client) error {
				items, err := c.LegacyIncidents.ListAssignees(ctx)
				if err == nil && len(items) != 1 {
					t.Errorf("expected 1 assignee, got %d", len(items))
				}
				return err
			}},
		{"PUT /v1/api/incidents/assignee", "PUT", "/v1/api/incidents/assignee", "/v1/api/incidents/assignee",
			nil, "application/json", 200, "",
			func(c *dlp.Client) error {
				return c.LegacyIncidents.SaveAssignee(ctx, schema.IncidentAssigneeDto{EmailAddress: "a@e.com", FirstName: "A", LastName: "B", Status: "ACTIVE"})
			}},
		{"GET /v1/api/incidents/assignee/{assigneeId}", "GET", "/v1/api/incidents/assignee/{assigneeId}", "/v1/api/incidents/assignee/a-1",
			nil, "", 200, `{"id":"a-1","status":"ACTIVE"}`,
			func(c *dlp.Client) error { _, err := c.LegacyIncidents.GetAssignee(ctx, "a-1"); return err }},
	}

	seen := map[string]bool{}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			seen[tc.method+" "+tc.template] = true
			tok, api := newTestServers(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != tc.method || r.URL.EscapedPath() != tc.wantPath {
					t.Errorf("got %s %s; want %s %s", r.Method, r.URL.EscapedPath(), tc.method, tc.wantPath)
				}
				if tc.wantQuery != nil && !reflect.DeepEqual(map[string][]string(r.URL.Query()), tc.wantQuery) {
					t.Errorf("query = %v; want %v", r.URL.Query(), tc.wantQuery)
				}
				if tc.wantCT != "" && !strings.HasPrefix(r.Header.Get("Content-Type"), tc.wantCT) {
					t.Errorf("Content-Type = %q; want prefix %q", r.Header.Get("Content-Type"), tc.wantCT)
				}
				if tc.method == "PUT" && strings.HasPrefix(tc.wantPath, "/v1/api/incidents/inc-1/") {
					raw, _ := io.ReadAll(r.Body)
					var s string
					if err := json.Unmarshal(raw, &s); err != nil {
						t.Errorf("expected JSON string body, got %q (%v)", string(raw), err)
					}
				}
				w.WriteHeader(tc.status)
				if tc.reply != "" {
					_, _ = w.Write([]byte(tc.reply))
				}
			})
			c := newTestClient(t, tok.URL, api.URL)
			if err := tc.call(c); err != nil {
				t.Fatalf("call failed: %v", err)
			}
		})
	}

	// Verify 100% coverage of specs/contracts/dlp-v1.json and specs/contracts/dlp-v2.json!
	totalOps := 0
	for _, spec := range []string{"../../specs/contracts/dlp-v1.json", "../../specs/contracts/dlp-v2.json"} {
		raw, err := os.ReadFile(spec)
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Paths map[string]map[string]json.RawMessage `json:"paths"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		for path, item := range doc.Paths {
			for method := range item {
				switch method {
				case "get", "post", "put", "patch", "delete":
					totalOps++
					key := strings.ToUpper(method) + " " + path
					if !seen[key] {
						t.Errorf("uncovered DLP spec op: %s", key)
					}
				}
			}
		}
	}
	if totalOps != 57 {
		t.Fatalf("expected 57 DLP spec ops, found %d", totalOps)
	}
}

func TestDLP_TolerantRuleTypeDecoding(t *testing.T) {
	profileJSON := `{"id":"profile-1","name":"Confidential","detection_rules":[{"rule_type":"expression_tree","expression_tree":{"operator_type":"and","rule_item":{"detection_technique":"regex","match_type":"include"}}},{"rule_type":"future_rule","future_member":{"kept":true}}]}`

	// Frozen 0.34.0 parity root remains strict when invoked directly.
	if err := parity.ValidateJSON("DataProfileResponseSchema", []byte(profileJSON)); err == nil {
		t.Fatal("expected strict DataProfileResponseSchema to reject future_rule")
	}

	var tokenCalls, apiCalls int32
	tok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&tokenCalls, 1)
		_, _ = w.Write([]byte(`{"access_token":"test-token","expires_in":3600}`))
	}))
	defer tok.Close()
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&apiCalls, 1)
		switch r.URL.Path {
		case "/v2/api/data-profiles/profile-1":
			_, _ = w.Write([]byte(profileJSON))
		case "/v2/api/data-profiles":
			_, _ = w.Write([]byte(`{"content":[` + profileJSON + `],"last":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer api.Close()

	c := newTestClient(t, tok.URL, api.URL)
	ctx := context.Background()

	got, err := c.DataProfiles.Get(ctx, "profile-1")
	if err != nil {
		t.Fatalf("DataProfiles.Get failed on unfamiliar rule_type: %v", err)
	}
	encoded, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	var wantVal, gotVal any
	_ = json.Unmarshal([]byte(profileJSON), &wantVal)
	_ = json.Unmarshal(encoded, &gotVal)
	if !reflect.DeepEqual(gotVal, wantVal) {
		t.Fatalf("round-trip mismatch:\n got: %s\nwant: %s", encoded, profileJSON)
	}

	all, err := c.DataProfiles.ListAll(ctx, dlp.ListAllOptions{})
	if err != nil {
		t.Fatalf("DataProfiles.ListAll failed on unfamiliar rule_type: %v", err)
	}
	if len(all) != 1 {
		t.Fatalf("expected 1 profile, got %d", len(all))
	}

	// Requests stay strictly closed: unfamiliar rule_type rejected BEFORE OAuth/API call.
	beforeAPI := atomic.LoadInt32(&apiCalls)
	var invalidReq parity.AdvancedDataProfileRequest
	// Construct with raw unfamiliar rule_type via json.RawMessage directly.
	invalidReq.Name = "Confidential"
	invalidReq.DetectionRules = []parity.AdvancedDataProfileRequestDetectionRulesItem{
		parity.AdvancedDataProfileRequestDetectionRulesItem(`{"rule_type":"future_rule","future_member":{"kept":true}}`),
	}
	_, err = c.DataProfiles.Create(ctx, invalidReq)
	if err == nil {
		t.Fatal("expected request validation error on unfamiliar rule_type")
	}
	var sdkErr *aisec.AISecSDKError
	if !errors.As(err, &sdkErr) || sdkErr.ErrorType != aisec.UserRequestPayloadError {
		t.Fatalf("expected UserRequestPayloadError, got %v", err)
	}
	if atomic.LoadInt32(&apiCalls) != beforeAPI {
		t.Fatal("invalid request should not reach API")
	}
}

func TestDLP_PreAuthValidationAndReservedIDs(t *testing.T) {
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

	c := newTestClient(t, tok.URL, api.URL)
	ctx := context.Background()

	checks := []struct {
		name string
		err  error
	}{
		{"Peripherals.Get empty", func() error { _, err := c.Peripherals.Get(ctx, ""); return err }()},
		{"EndpointPolicies.Delete empty", func() error { return c.EndpointPolicies.Delete(ctx, "") }()},
		{"DocumentTypes.Get empty", func() error { _, err := c.DocumentTypes.Get(ctx, ""); return err }()},
		{"EdmDatasets.Delete empty", func() error { return c.EdmDatasets.Delete(ctx, "") }()},
		{"Reports.Get empty", func() error { _, err := c.Reports.Get(ctx, "", nil); return err }()},
		{"Incidents.Get reserved download", func() error { _, err := c.Incidents.Get(ctx, "download", nil); return err }()},
		{"Incidents.Get reserved management", func() error { _, err := c.Incidents.Get(ctx, "management", nil); return err }()},
		{"Incidents.Results missing token", func() error {
			_, err := c.Incidents.Results(ctx, dlp.IncidentResultsOptions{PageSize: 10})
			return err
		}()},
		{"Incidents.Results zero pageSize", func() error {
			_, err := c.Incidents.Results(ctx, dlp.IncidentResultsOptions{Token: "tok", PageSize: 0})
			return err
		}()},
		{"LegacyIncidents.SetAssignee reserved assignee", func() error { return c.LegacyIncidents.SetAssignee(ctx, "assignee", "a@e.com", "") }()},
		{"LegacyIncidents.SetNotes reserved assignee", func() error { return c.LegacyIncidents.SetNotes(ctx, "assignee", "note", "") }()},
		{"LegacyIncidents.DeleteNotes reserved assignee", func() error { return c.LegacyIncidents.DeleteNotes(ctx, "assignee", "") }()},
		{"LegacyIncidents.SetResolutionStatus reserved assignee", func() error { return c.LegacyIncidents.SetResolutionStatus(ctx, "assignee", "RESOLVED", "") }()},
		{"LegacyIncidents.GetAssignee empty", func() error { _, err := c.LegacyIncidents.GetAssignee(ctx, ""); return err }()},
		{"negative page", func() error {
			_, err := c.Peripherals.List(ctx, dlp.PeripheralListOptions{Page: intPtr(-1)})
			return err
		}()},
		{"zero size", func() error {
			_, err := c.Peripherals.List(ctx, dlp.PeripheralListOptions{Size: intPtr(0)})
			return err
		}()},
	}

	for _, tc := range checks {
		t.Run(tc.name, func(t *testing.T) {
			if tc.err == nil {
				t.Fatal("expected validation error")
			}
			var sdkErr *aisec.AISecSDKError
			if !errors.As(tc.err, &sdkErr) || sdkErr.ErrorType != aisec.UserRequestPayloadError {
				t.Fatalf("expected UserRequestPayloadError, got %v", tc.err)
			}
		})
	}
	if atomic.LoadInt32(&tokenCalls) != 0 || atomic.LoadInt32(&apiCalls) != 0 {
		t.Fatalf("expected 0 network calls; token=%d api=%d", tokenCalls, apiCalls)
	}
}

func TestDLP_ZeroRetriesOnMutations(t *testing.T) {
	ctx := context.Background()
	usbReq, _ := schema.NewPeripheralRequestFromUsbPeripheralRequest(schema.UsbPeripheralRequest{Type: "usb", Name: "u"})

	mutations := []struct {
		name string
		call func(*dlp.Client) error
	}{
		{"POST peripherals", func(c *dlp.Client) error { _, err := c.Peripherals.Create(ctx, usbReq); return err }},
		{"PUT ocr", func(c *dlp.Client) error {
			return c.OcrEnablement.Update(ctx, schema.OcrEnablementRequest{OcrEnablement: "ENABLED", TargetServiceName: "ngfw"})
		}},
		{"PATCH endpoint-policies", func(c *dlp.Client) error {
			_, err := c.EndpointPolicies.Patch(ctx, "ep-1", schema.EndpointPolicyPatchRequest{Name: aisec.Value("x")})
			return err
		}},
		{"DELETE edm-datasets", func(c *dlp.Client) error { return c.EdmDatasets.Delete(ctx, "edm-1") }},
		{"POST incidents/management", func(c *dlp.Client) error {
			_, err := c.Incidents.Update(ctx, schema.IncidentUpdateRequest{IncidentIds: []string{"i1"}})
			return err
		}},
	}
	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			var hits int32
			tok, api := newTestServers(t, func(w http.ResponseWriter, _ *http.Request) {
				atomic.AddInt32(&hits, 1)
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"message":"boom"}`))
			})
			c, err := dlp.NewClient(dlp.Opts{
				ClientID: "id", ClientSecret: "secret", TsgID: "123",
				Endpoint: api.URL, TokenEndpoint: tok.URL, NumRetries: 3,
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := tc.call(c); err == nil {
				t.Fatal("expected error")
			}
			if got := atomic.LoadInt32(&hits); got != 1 {
				t.Fatalf("mutation sent %d times; want 1", got)
			}
		})
	}
}

func TestDLP_SpringPaginationListAll(t *testing.T) {
	ctx := context.Background()
	tok, api := newTestServers(t, func(w http.ResponseWriter, r *http.Request) {
		page := r.URL.Query().Get("page")
		switch r.URL.Path {
		case "/v2/api/peripherals":
			if page == "0" {
				_, _ = w.Write([]byte(`{"content":[{"id":"p1"},{"id":"p2"}],"last":false,"totalPages":2}`))
			} else {
				_, _ = w.Write([]byte(`{"content":[{"id":"p3"}],"last":true,"totalPages":2}`))
			}
		case "/v2/api/endpoint-policies":
			_, _ = w.Write([]byte(`{"content":[{"id":"ep1"}],"last":true}`))
		case "/v2/api/document-types":
			_, _ = w.Write([]byte(`{"content":[{"id":"dt1"}],"last":true}`))
		case "/v2/api/edm-datasets":
			_, _ = w.Write([]byte(`{"content":[{"id":"edm1"}],"last":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	c := newTestClient(t, tok.URL, api.URL)

	peripherals, err := c.Peripherals.ListAll(ctx, dlp.PeripheralListOptions{Size: intPtr(2)}, dlp.ListAllOptions{Size: 2})
	if err != nil || len(peripherals) != 3 {
		t.Fatalf("Peripherals.ListAll = %d, %v; want 3", len(peripherals), err)
	}
	eps, err := c.EndpointPolicies.ListAll(ctx, dlp.EndpointPolicyListOptions{}, dlp.ListAllOptions{})
	if err != nil || len(eps) != 1 {
		t.Fatalf("EndpointPolicies.ListAll = %d, %v", len(eps), err)
	}
	dts, err := c.DocumentTypes.ListAll(ctx, dlp.ListAllOptions{})
	if err != nil || len(dts) != 1 {
		t.Fatalf("DocumentTypes.ListAll = %d, %v", len(dts), err)
	}
	edms, err := c.EdmDatasets.ListAll(ctx, dlp.ListAllOptions{})
	if err != nil || len(edms) != 1 {
		t.Fatalf("EdmDatasets.ListAll = %d, %v", len(edms), err)
	}
}

func TestRuntimeClientDLP_SharesOAuthAndTolerantRuleType(t *testing.T) {
	var tokenCalls int32
	tok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&tokenCalls, 1)
		_, _ = w.Write([]byte(`{"access_token":"shared-token","expires_in":3600}`))
	}))
	defer tok.Close()
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/mgmt/dlpprofiles":
			_, _ = w.Write([]byte(`{"dlp_profiles":[]}`))
		case "/v2/api/data-profiles/p1":
			_, _ = w.Write([]byte(`{"id":"p1","name":"Confidential","detection_rules":[{"rule_type":"future_rule","x":1}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer api.Close()

	rt, err := runtime.NewClient(runtime.Opts{
		ClientID:      "id",
		ClientSecret:  "secret",
		TsgID:         "123",
		APIEndpoint:   api.URL,
		DLPEndpoint:   api.URL,
		TokenEndpoint: tok.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := rt.DlpProfiles.List(ctx, runtime.ListOpts{}); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.DLP.DataProfiles.Get(ctx, "p1"); err != nil {
		t.Fatalf("runtime.Client.DLP.DataProfiles.Get failed on future_rule: %v", err)
	}
	if got := atomic.LoadInt32(&tokenCalls); got != 1 {
		t.Fatalf("expected shared OAuth token (1 call), got %d", got)
	}
}

func TestDLP_LiveWireCompatibility_OCRArrayAndEpochAuditTimestamps(t *testing.T) {
	tok, api := newTestServers(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/api/ocr":
			_, _ = w.Write([]byte(`[{"ocr_enablement":"ENABLED","ocr_enablement_banner":null,"service_name":"prisma-access","audit_metadata":{"created_at":1796598219280,"updated_at":1796598219280}}]`))
		case "/v2/api/document-types":
			_, _ = w.Write([]byte(`{"content":[{"id":"dt-1","name":"contracts","audit_metadata":{"created_at":1796598219280,"updated_at":"2026-12-17T00:00:00Z"}}],"last":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	c := newTestClient(t, tok.URL, api.URL)
	ctx := context.Background()

	ocr, err := c.OcrEnablement.Get(ctx, "prisma-access")
	if err != nil {
		t.Fatalf("OcrEnablement.Get failed on array response: %v", err)
	}
	if ocr.OcrEnablement == nil || *ocr.OcrEnablement != "ENABLED" {
		t.Fatalf("unexpected ocr response: %+v", ocr)
	}
	ocrList, err := c.OcrEnablement.List(ctx, "prisma-access")
	if err != nil || len(ocrList) != 1 {
		t.Fatalf("OcrEnablement.List = %d, %v", len(ocrList), err)
	}
	dts, err := c.DocumentTypes.List(ctx, dlp.ListOptions{})
	if err != nil || dts.Content == nil || len(*dts.Content) != 1 {
		t.Fatalf("DocumentTypes.List failed on numeric epoch audit_metadata: %+v, %v", dts, err)
	}
}
