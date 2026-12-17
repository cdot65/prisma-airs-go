package aisec

import (
	"errors"
	"strings"
	"testing"
)

func TestDestinationPolicy_DefaultPANW(t *testing.T) {
	p := DefaultPANWDestinationPolicy()

	allowed := []string{
		"https://api.sase.paloaltonetworks.com",
		"https://api.sase.paloaltonetworks.com/aisec",
		"https://service.api.aisecurity.paloaltonetworks.com",
		"https://auth.apps.paloaltonetworks.com/oauth2/access_token",
		"https://API.SASE.PALOALTONETWORKS.COM/ai_gw/v2",
		"https://paloaltonetworks.com",
		"https://api.sase.paloaltonetworks.com.",
	}
	for _, u := range allowed {
		if err := p.ValidateEndpoint(u); err != nil {
			t.Errorf("DefaultPANWDestinationPolicy rejected valid URL %q: %v", u, err)
		}
	}

	rejected := []string{
		"https://evilpaloaltonetworks.com",
		"https://paloaltonetworks.com.evil.example",
		"http://api.sase.paloaltonetworks.com",
		"https://user:secretpass@api.sase.paloaltonetworks.com",
		"https://api.sase.paloaltonetworks.com?foo=bar",
		"https://api.sase.paloaltonetworks.com#frag",
		"http://127.0.0.1:8080",
		"http://localhost:8080",
		"https://example.com",
		"",
		"://bad",
	}
	for _, u := range rejected {
		err := p.ValidateEndpoint(u)
		if err == nil {
			t.Errorf("DefaultPANWDestinationPolicy accepted disallowed URL %q", u)
			continue
		}
		var sdkErr *AISecSDKError
		if !errors.As(err, &sdkErr) || sdkErr.ErrorType != UserRequestPayloadError || sdkErr.RemoteOutcome != RemoteOutcomeNotSent {
			t.Errorf("URL %q: got err=%+v, want UserRequestPayloadError + RemoteOutcomeNotSent", u, err)
		}
		if strings.Contains(err.Error(), "secretpass") || strings.Contains(err.Error(), "evilpaloaltonetworks.com") {
			t.Errorf("error echoed disallowed URL/credentials: %s", err.Error())
		}
	}
}

func TestDestinationPolicy_OriginPolicyAndLoopback(t *testing.T) {
	op, err := NewOriginPolicy("https://api.example.com:443/v1", "http://127.0.0.1:9000/test")
	if err != nil {
		t.Fatalf("NewOriginPolicy() error = %v", err)
	}
	if err := op.ValidateURL("https://api.example.com/other?x=1"); err != nil {
		t.Errorf("expected normalized :443 HTTPS origin allowed: %v", err)
	}
	if err := op.ValidateURL("http://127.0.0.1:9000/path"); err != nil {
		t.Errorf("expected loopback HTTP origin allowed: %v", err)
	}
	for _, bad := range []string{
		"https://api.example.com:8443/v1",
		"http://api.example.com/v1",
		"http://127.0.0.1:9001/test",
		"https://other.example.com/v1",
	} {
		if err := op.ValidateURL(bad); err == nil {
			t.Errorf("OriginPolicy accepted disallowed URL %q", bad)
		}
	}

	// Non-loopback HTTP endpoint rejected by NewOriginPolicy.
	if _, err := NewOriginPolicy("http://api.example.com"); err == nil {
		t.Fatal("NewOriginPolicy accepted non-loopback HTTP endpoint")
	}

	// Custom policy with IPv6 loopback HTTP opt-in.
	loopbackPolicy := &DestinationPolicy{
		AllowHosts:        []string{"::1", "localhost"},
		AllowLoopbackHTTP: true,
	}
	if err := loopbackPolicy.ValidateEndpoint("http://[::1]:8443"); err != nil {
		t.Errorf("expected IPv6 loopback allowed: %v", err)
	}
	if err := loopbackPolicy.ValidateEndpoint("http://127.0.0.1:8443"); err == nil {
		t.Error("expected unlisted loopback IP rejected when AllowHosts does not include it")
	}

	// Config functional option round-trip.
	cfg := NewConfig(WithDestinationPolicy(DefaultPANWDestinationPolicy()))
	if cfg.DestinationPolicy() == nil {
		t.Fatal("Config.DestinationPolicy() returned nil")
	}
}
