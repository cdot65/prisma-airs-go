package iam

import (
	"errors"
	"strings"
	"testing"

	"github.com/cdot65/prisma-airs-go/aisec"
)

func TestTenantResourcePRN(t *testing.T) {
	got, err := TenantResourcePRN("1880179153")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "prn:1880179153::::" {
		t.Fatalf("got %q, want %q", got, "prn:1880179153::::")
	}

	invalid := []string{
		"",
		"abc",
		"123 456",
		"123-456",
		"123:456",
		strings.Repeat("1", 33),
	}
	for _, tsg := range invalid {
		_, err := TenantResourcePRN(tsg)
		var sdkErr *aisec.AISecSDKError
		if !errors.As(err, &sdkErr) || sdkErr.ErrorType != aisec.UserRequestPayloadError {
			t.Errorf("TenantResourcePRN(%q): got err=%v, want UserRequestPayloadError", tsg, err)
		}
		if tsg != "" && err != nil && strings.Contains(err.Error(), tsg) {
			t.Errorf("TenantResourcePRN(%q): error echoed caller input: %v", tsg, err)
		}
	}
}

func TestScopeResourcePRN(t *testing.T) {
	got, err := ScopeResourcePRN("1880179153", "ws_prod_a1b2c3")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "prn:1880179153::::ws_prod_a1b2c3" {
		t.Fatalf("got %q, want %q", got, "prn:1880179153::::ws_prod_a1b2c3")
	}

	cases := []struct {
		tsg   string
		scope string
	}{
		{"", "ws_prod_a1b2c3"},
		{"not-numeric", "ws_prod_a1b2c3"},
		{"1880179153", ""},
		{"1880179153", "ws_prod:1880179153"},
		{"1880179153", "../escape"},
		{"1880179153", "-leading-dash"},
		{"1880179153", "has space"},
	}
	for _, tc := range cases {
		_, err := ScopeResourcePRN(tc.tsg, tc.scope)
		var sdkErr *aisec.AISecSDKError
		if !errors.As(err, &sdkErr) || sdkErr.ErrorType != aisec.UserRequestPayloadError {
			t.Errorf("ScopeResourcePRN(%q, %q): got err=%v, want UserRequestPayloadError", tc.tsg, tc.scope, err)
		}
	}
}

func TestValidateAccessPolicyID(t *testing.T) {
	valid := []string{
		"550e8400-e29b-41d4-a716-446655440000",
		"policy_123.abc-4",
		"a",
	}
	for _, id := range valid {
		if err := ValidateAccessPolicyID(id); err != nil {
			t.Errorf("ValidateAccessPolicyID(%q): unexpected error: %v", id, err)
		}
	}

	invalid := []string{
		"",
		" ",
		".",
		"..",
		"../secret",
		"a/b",
		"a\\b",
		"-leading-dash",
		"_leading-underscore",
		"policy:tenant",
		"policy?query=1",
		"policy#frag",
		"policy\nid",
	}
	for _, id := range invalid {
		err := ValidateAccessPolicyID(id)
		var sdkErr *aisec.AISecSDKError
		if !errors.As(err, &sdkErr) || sdkErr.ErrorType != aisec.UserRequestPayloadError {
			t.Errorf("ValidateAccessPolicyID(%q): got err=%v, want UserRequestPayloadError", id, err)
		}
		if len(id) > 2 && err != nil && strings.Contains(err.Error(), id) {
			t.Errorf("ValidateAccessPolicyID(%q): error echoed caller input: %v", id, err)
		}
	}
}

func TestValidateScopeName(t *testing.T) {
	valid := []string{"ws_test_123abc", "Scope.1-a_b", "_leading_underscore"}
	for _, name := range valid {
		if err := ValidateScopeName(name); err != nil {
			t.Errorf("ValidateScopeName(%q): unexpected error: %v", name, err)
		}
	}

	invalid := []string{"", "name:123", "../x", ".hidden", "-dash", "a/b", "a b"}
	for _, name := range invalid {
		err := ValidateScopeName(name)
		var sdkErr *aisec.AISecSDKError
		if !errors.As(err, &sdkErr) || sdkErr.ErrorType != aisec.UserRequestPayloadError {
			t.Errorf("ValidateScopeName(%q): got err=%v, want UserRequestPayloadError", name, err)
		}
	}
}
