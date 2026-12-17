package parity_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/cdot65/prisma-airs-go/aisec"
	"github.com/cdot65/prisma-airs-go/aisec/agentguard"
	"github.com/cdot65/prisma-airs-go/aisec/dlp"
	"github.com/cdot65/prisma-airs-go/aisec/gateway"
	"github.com/cdot65/prisma-airs-go/aisec/iam"
	"github.com/cdot65/prisma-airs-go/aisec/modelsecurity"
	"github.com/cdot65/prisma-airs-go/aisec/redteam"
	"github.com/cdot65/prisma-airs-go/aisec/runtime"
)

func TestDestinationPolicyEnforcedAcrossAllServiceClients(t *testing.T) {
	var hits atomic.Int32
	disallowed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer disallowed.Close()

	panwOnly := aisec.DefaultPANWDestinationPolicy()

	checkPolicyErr := func(t *testing.T, name string, err error) {
		t.Helper()
		var sdkErr *aisec.AISecSDKError
		if !errors.As(err, &sdkErr) || sdkErr.ErrorType != aisec.UserRequestPayloadError || sdkErr.RemoteOutcome != aisec.RemoteOutcomeNotSent {
			t.Errorf("%s: got err=%v, want UserRequestPayloadError + RemoteOutcomeNotSent", name, err)
		}
	}

	_, err := runtime.NewClient(runtime.Opts{ClientID: "id", ClientSecret: "sec", TsgID: "tsg", APIEndpoint: disallowed.URL, DestinationPolicy: panwOnly})
	checkPolicyErr(t, "runtime.NewClient", err)

	_, err = gateway.NewClient(gateway.Opts{ClientID: "id", ClientSecret: "sec", TsgID: "tsg", DataEndpoint: disallowed.URL, DestinationPolicy: panwOnly})
	checkPolicyErr(t, "gateway.NewClient(data)", err)

	_, err = gateway.NewClient(gateway.Opts{ClientID: "id", ClientSecret: "sec", TsgID: "tsg", AdminEndpoint: disallowed.URL, DestinationPolicy: panwOnly})
	checkPolicyErr(t, "gateway.NewClient(admin)", err)

	_, err = gateway.NewInferenceClient(gateway.InferenceOpts{Endpoint: disallowed.URL, APIKey: "k", DestinationPolicy: panwOnly})
	checkPolicyErr(t, "gateway.NewInferenceClient", err)

	_, err = gateway.NewAccessPoliciesClient(gateway.AccessPoliciesOpts{Endpoint: disallowed.URL, APIKey: "k", DestinationPolicy: panwOnly})
	checkPolicyErr(t, "gateway.NewAccessPoliciesClient", err)

	_, err = modelsecurity.NewClient(modelsecurity.Opts{ClientID: "id", ClientSecret: "sec", TsgID: "tsg", DataEndpoint: disallowed.URL, DestinationPolicy: panwOnly})
	checkPolicyErr(t, "modelsecurity.NewClient", err)

	_, err = redteam.NewClient(redteam.Opts{ClientID: "id", ClientSecret: "sec", TsgID: "tsg", BrokerEndpoint: disallowed.URL, DestinationPolicy: panwOnly})
	checkPolicyErr(t, "redteam.NewClient", err)

	_, err = agentguard.NewClient(agentguard.Opts{ClientID: "id", ClientSecret: "sec", TsgID: "tsg", DataEndpoint: disallowed.URL, MgmtEndpoint: "https://api.sase.paloaltonetworks.com/ag/mgmt", DestinationPolicy: panwOnly})
	checkPolicyErr(t, "agentguard.NewClient", err)

	_, err = iam.NewClient(iam.Opts{ClientID: "id", ClientSecret: "sec", TsgID: "tsg", Endpoint: disallowed.URL, DestinationPolicy: panwOnly})
	checkPolicyErr(t, "iam.NewClient", err)

	_, err = dlp.NewClient(dlp.Opts{ClientID: "id", ClientSecret: "sec", TsgID: "tsg", Endpoint: disallowed.URL, DestinationPolicy: panwOnly})
	checkPolicyErr(t, "dlp.NewClient", err)

	if hits.Load() != 0 {
		t.Fatalf("disallowed server received %d calls", hits.Load())
	}
}

func TestWithoutResponseDefaultsAndRelaxedResponseFormatsEndToEnd(t *testing.T) {
	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"access_token":"tok","expires_in":3600}`))
	}))
	defer tokenSrv.Close()

	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/configs/minimal":
			// Omit optional description, workspace_id, config, etc. — must remain nil/unset.
			_, _ = w.Write([]byte(`{"id":"cfg-1","slug":"minimal"}`))
		case "/v2/api/data-patterns/dp-1":
			// Omitted optional fields + live non-RFC3339 timestamp string must succeed under relaxed response validation.
			_, _ = w.Write([]byte(`{"id":"dp-1","name":"minimal-pattern","type":"custom","audit_metadata":{"created_at":"2026-12-17 04:00:00"}}`))
		default:
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer apiSrv.Close()

	originPolicy, err := aisec.NewOriginPolicy(tokenSrv.URL, apiSrv.URL)
	if err != nil {
		t.Fatal(err)
	}

	gwClient, err := gateway.NewClient(gateway.Opts{
		ClientID:                 "id",
		ClientSecret:             "secret",
		TsgID:                    "tsg",
		TokenEndpoint:            tokenSrv.URL,
		DataEndpoint:             apiSrv.URL,
		AdminEndpoint:            apiSrv.URL,
		IAMEndpoint:              apiSrv.URL,
		WorkspaceServiceEndpoint: apiSrv.URL,
		HTTPClient:               apiSrv.Client(),
		DestinationPolicy:        originPolicy,
	})
	if err != nil {
		t.Fatal(err)
	}
	if gwClient.ResponseDefaultsDisabled() {
		t.Fatal("default gateway client should not have WithoutResponseDefaults enabled")
	}
	driftGW := gwClient.WithoutResponseDefaults()
	if !driftGW.ResponseDefaultsDisabled() || gwClient.ResponseDefaultsDisabled() {
		t.Fatal("WithoutResponseDefaults() must return an immutable derived client")
	}
	cfgResp, err := driftGW.Configs.Get(context.Background(), "minimal")
	if err != nil {
		t.Fatalf("Configs.Get() error = %v", err)
	}
	if cfgResp.ID == nil || *cfgResp.ID != "cfg-1" || cfgResp.Name != nil || cfgResp.Config != nil {
		t.Fatalf("omitted optional fields should stay nil for drift accuracy: %+v", cfgResp)
	}

	dlpClient, err := dlp.NewClient(dlp.Opts{
		ClientID:                "id",
		ClientSecret:            "secret",
		TsgID:                   "tsg",
		TokenEndpoint:           tokenSrv.URL,
		Endpoint:                apiSrv.URL,
		HTTPClient:              apiSrv.Client(),
		DestinationPolicy:       originPolicy,
		WithoutResponseDefaults: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !dlpClient.ResponseDefaultsDisabled() {
		t.Fatal("dlp Opts.WithoutResponseDefaults did not enable drift-accurate mode")
	}
	dp, err := dlpClient.DataPatterns.Get(context.Background(), "dp-1")
	if err != nil {
		t.Fatalf("DataPatterns.Get() with non-RFC3339 timestamp failed: %v", err)
	}
	if dp.Description.IsSet() {
		t.Fatalf("omitted description should remain unset: %+v", dp.Description)
	}

	// Verify fluent WithoutResponseDefaults() exists on all remaining service clients too.
	rtClient, err := runtime.NewClient(runtime.Opts{ClientID: "id", ClientSecret: "sec", TsgID: "tsg", TokenEndpoint: tokenSrv.URL, APIEndpoint: apiSrv.URL, DashboardEndpoint: apiSrv.URL, DLPEndpoint: apiSrv.URL, DestinationPolicy: originPolicy})
	if err != nil || !rtClient.WithoutResponseDefaults().ResponseDefaultsDisabled() {
		t.Fatalf("runtime WithoutResponseDefaults failed: err=%v", err)
	}
	msClient, err := modelsecurity.NewClient(modelsecurity.Opts{ClientID: "id", ClientSecret: "sec", TsgID: "tsg", TokenEndpoint: tokenSrv.URL, DataEndpoint: apiSrv.URL, MgmtEndpoint: apiSrv.URL, DestinationPolicy: originPolicy})
	if err != nil || !msClient.WithoutResponseDefaults().ResponseDefaultsDisabled() {
		t.Fatalf("modelsecurity WithoutResponseDefaults failed: err=%v", err)
	}
	redClient, err := redteam.NewClient(redteam.Opts{ClientID: "id", ClientSecret: "sec", TsgID: "tsg", TokenEndpoint: tokenSrv.URL, DataEndpoint: apiSrv.URL, MgmtEndpoint: apiSrv.URL, BrokerEndpoint: apiSrv.URL, DestinationPolicy: originPolicy})
	if err != nil || !redClient.WithoutResponseDefaults().ResponseDefaultsDisabled() {
		t.Fatalf("redteam WithoutResponseDefaults failed: err=%v", err)
	}
	iamClient, err := iam.NewClient(iam.Opts{ClientID: "id", ClientSecret: "sec", TsgID: "tsg", TokenEndpoint: tokenSrv.URL, Endpoint: apiSrv.URL, DestinationPolicy: originPolicy})
	if err != nil || !iamClient.WithoutResponseDefaults().ResponseDefaultsDisabled() {
		t.Fatalf("iam WithoutResponseDefaults failed: err=%v", err)
	}
	agClient, err := agentguard.NewClient(agentguard.Opts{ClientID: "id", ClientSecret: "sec", TsgID: "tsg", TokenEndpoint: tokenSrv.URL, DataEndpoint: apiSrv.URL, MgmtEndpoint: apiSrv.URL, DestinationPolicy: originPolicy})
	if err != nil || !agClient.WithoutResponseDefaults().ResponseDefaultsDisabled() {
		t.Fatalf("agentguard WithoutResponseDefaults failed: err=%v", err)
	}
}
