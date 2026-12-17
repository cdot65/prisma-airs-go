package parity_test

import (
	"fmt"
	"strings"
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

func TestAllServiceOptsAndSecretModelsRedactedFormatting(t *testing.T) {
	const canary = "CANARY_SECRET_999"

	targets := []any{
		aisec.NewConfig(aisec.WithAPIKey(canary+"-ak"), aisec.WithAPIToken(canary+"-tok")),
		runtime.Opts{ClientID: "id", ClientSecret: canary + "-rt", TsgID: "tsg"},
		runtime.ApiKey{ApiKeyName: "k1", ApiKey: canary + "-apikey", AuthCode: canary + "-auth"},
		runtime.OAuthToken{ClientID: "id", AccessToken: canary + "-oauth"},
		runtime.APIKeyDPInfo{ApiKeyName: "k1", DpName: "dp", AuthCode: canary + "-dpauth"},
		gateway.Opts{ClientID: "id", ClientSecret: canary + "-gw", TsgID: "tsg", Inference: &gateway.InferenceOpts{Endpoint: "https://gw.example", APIKey: canary + "-inf"}},
		gateway.InferenceOpts{Endpoint: "https://gw.example", APIKey: canary + "-inf"},
		gateway.AccessPoliciesOpts{Endpoint: "https://gw.example", APIKey: canary + "-ap"},
		modelsecurity.Opts{ClientID: "id", ClientSecret: canary + "-ms", TsgID: "tsg"},
		modelsecurity.PyPIAuthResponse{URL: "https://user:" + canary + "@pypi.example/simple", ExpiresAt: "2026-12-31T00:00:00Z"},
		redteam.Opts{ClientID: "id", ClientSecret: canary + "-red", TsgID: "tsg"},
		redteam.RegistryCredentials{Token: canary + "-reg", Expiry: "2026-12-31T00:00:00Z"},
		agentguard.Opts{ClientID: "id", ClientSecret: canary + "-ag", TsgID: "tsg"},
		iam.Opts{ClientID: "id", ClientSecret: canary + "-iam", TsgID: "tsg"},
		dlp.Opts{ClientID: "id", ClientSecret: canary + "-dlp", TsgID: "tsg"},
	}

	for _, target := range targets {
		for _, verb := range []string{"%v", "%+v", "%#v"} {
			out := fmt.Sprintf(verb, target)
			if strings.Contains(out, canary) {
				t.Errorf("%T formatted with %s leaked secret: %s", target, verb, out)
			}
			if !strings.Contains(out, "[REDACTED]") {
				t.Errorf("%T formatted with %s missing [REDACTED]: %s", target, verb, out)
			}
		}
	}
}
