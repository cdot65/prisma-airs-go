package schema

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/cdot65/prisma-airs-go/aisec"
)

func TestValidateRejectsMalformedMissingAndStrictFields(t *testing.T) {
	for _, body := range []string{`{}`, `{"name":"test"}`, `{"name":"test","scope_name":"ws_test","unexpected":true}`, `{"name":"test","scope_name":"ws_test"} {}`} {
		if err := ValidateJSON("GatewayWorkspaceCreateRequestSchema", []byte(body)); err == nil {
			t.Fatalf("accepted %s", body)
		}
	}
	if err := ValidateJSON("GatewayWorkspaceCreateRequestSchema", []byte(`{"name":"test","scope_name":"ws_test"}`)); err != nil {
		t.Fatal(err)
	}
	if err := ValidateJSON("missing", []byte(`{}`)); err == nil {
		t.Fatal("accepted missing contract")
	}
}
func TestNullableUnknownFieldsAndTypedAdditionalProperties(t *testing.T) {
	var patch DataPatternPatchRequest
	if err := json.Unmarshal([]byte(`{"name":"test","type":"custom","detection_config":{"technique":"regex"},"description":null,"extra":{"keep":true}}`), &patch); err != nil {
		t.Fatal(err)
	}
	if !patch.Description.IsNull() || patch.AdditionalFields["extra"] == nil {
		t.Fatalf("lost explicit null or unknown fields: %#v", patch)
	}
	if err := Validate("DataPatternPatchRequestSchema", patch); err != nil {
		t.Fatal(err)
	}
	patch.Description = aisec.Value("")
	if err := Validate("DataPatternPatchRequestSchema", patch); err != nil {
		t.Fatal(err)
	}
	if err := Validate("GatewayRealtimeConnectRequestSchema", map[string]any{"model": "test", "other": 7}); err == nil {
		t.Fatal("accepted nonstring realtime parameter")
	}
}

func TestPinnedPatternCacheRetainsSuccessAndCompileErrors(t *testing.T) {
	for i := 0; i < 2; i++ {
		if ok, err := matchPattern(`^abc$`, "abc"); !ok || err != nil {
			t.Fatalf("matched=%v err=%v", ok, err)
		}
		if ok, err := matchPattern(`^abc$`, "def"); ok || err != nil {
			t.Fatalf("matched=%v err=%v", ok, err)
		}
		if _, err := matchPattern(`(?=unsupported)`, "test"); err == nil {
			t.Fatal("unsupported pinned pattern accepted")
		}
	}
}

func TestValidateReturnsValueFreeValidationDiagnosticWithJSONPath(t *testing.T) {
	const canary = "CANARY_SECRET_999"

	t.Run("nested_array_wrong_type_with_stage", func(t *testing.T) {
		payload := []byte(`{"model":"gpt-4o","messages":[{"role":"user","content":"ok"}, 12345]}`)
		err := ValidateJSONWithStage("GatewayInferenceInputCreateChatCompletionRequestSchema", payload, "request")
		if err == nil {
			t.Fatal("expected validation error")
		}
		var diag *aisec.ValidationDiagnostic
		if !errors.As(err, &diag) {
			t.Fatalf("expected *aisec.ValidationDiagnostic, got %T (%v)", err, err)
		}
		if diag.Stage != "request" {
			t.Errorf("Stage = %q, want request", diag.Stage)
		}
		if diag.Path != "$.messages[1]" {
			t.Errorf("Path = %q, want $.messages[1]", diag.Path)
		}
		if diag.ReceivedKind != "number" {
			t.Errorf("ReceivedKind = %q, want number", diag.ReceivedKind)
		}
	})

	t.Run("missing_required_field", func(t *testing.T) {
		err := ValidateJSONWithStage("GatewayWorkspaceCreateRequestSchema", []byte(`{"name":"test"}`), "request")
		var diag *aisec.ValidationDiagnostic
		if !errors.As(err, &diag) {
			t.Fatalf("expected *aisec.ValidationDiagnostic, got %T (%v)", err, err)
		}
		if diag.Path != "$.scope_name" || diag.Reason != "required" || diag.ReceivedKind != "missing" {
			t.Errorf("unexpected diag: %+v", diag)
		}
	})

	t.Run("secret_value_and_unknown_key_never_leak", func(t *testing.T) {
		// Invalid enum / string value containing canary secret
		err := ValidateJSONWithStage("DataPatternPatchRequestSchema", []byte(`{"name":"`+canary+`","type":"`+canary+`","detection_config":{"technique":"regex"}}`), "response")
		if err == nil {
			t.Fatal("expected enum validation error")
		}
		if strings.Contains(err.Error(), canary) {
			t.Fatalf("validation error leaked secret value: %s", err.Error())
		}
		var diag *aisec.ValidationDiagnostic
		if !errors.As(err, &diag) || diag.Stage != "response" || diag.Path != "$.type" || diag.Reason != "constraint" {
			t.Fatalf("unexpected diag: %+v (err=%v)", diag, err)
		}

		// Undeclared key containing canary secret on strict additionalProperties:false schema
		err2 := ValidateJSONWithStage("GatewayWorkspaceCreateRequestSchema", []byte(`{"name":"test","scope_name":"ws_1","`+canary+`":true}`), "request")
		if err2 == nil {
			t.Fatal("expected unexpected field error")
		}
		if strings.Contains(err2.Error(), canary) {
			t.Fatalf("validation error leaked unknown input key: %s", err2.Error())
		}
		var diag2 *aisec.ValidationDiagnostic
		if !errors.As(err2, &diag2) || diag2.Reason != "unexpected_field" {
			t.Fatalf("unexpected diag2: %+v (err=%v)", diag2, err2)
		}
	})
}
