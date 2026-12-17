package internal

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/cdot65/prisma-airs-go/aisec"
)

// ValidateEndpoint rejects URLs that expose credentials through plaintext or URL components.
func ValidateEndpoint(endpoint string) error {
	return ValidateEndpointWithPolicy(endpoint, nil)
}

// ValidateEndpointWithPolicy validates endpoint against baseline URL safety rules and,
// when policy is non-nil, the caller's DestinationPolicy host/origin allowlist.
func ValidateEndpointWithPolicy(endpoint string, policy *aisec.DestinationPolicy) error {
	return policy.ValidateEndpoint(endpoint)
}

// ApplyDestinationPolicy returns an *http.Client that validates every redirect target
// against policy (when non-nil) and strips sensitive auth headers on cross-origin
// redirects without mutating base.
func ApplyDestinationPolicy(base *http.Client, policy *aisec.DestinationPolicy) *http.Client {
	if base == nil {
		base = DefaultHTTPClient()
	}
	if policy == nil {
		return base
	}
	cloned := *base
	prevCheck := base.CheckRedirect
	cloned.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if err := policy.ValidateURL(req.URL.String()); err != nil {
			return err
		}
		if len(via) > 0 && !sameOrigin(via[0].URL, req.URL) {
			req.Header.Del("Authorization")
			req.Header.Del(aisec.HeaderAPIKey)
			req.Header.Del("x-portkey-api-key")
			req.Header.Del(aisec.HeaderTsgID)
		}
		if prevCheck != nil {
			return prevCheck(req, via)
		}
		if len(via) >= 10 {
			return aisec.NewAISecSDKError("stopped after 10 redirects", aisec.ClientSideError)
		}
		return nil
	}
	return &cloned
}

func sameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	return strings.EqualFold(a.Scheme, b.Scheme) &&
		strings.EqualFold(a.Hostname(), b.Hostname()) &&
		effectivePort(a) == effectivePort(b)
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	switch strings.ToLower(u.Scheme) {
	case "https", "wss":
		return "443"
	case "http", "ws":
		return "80"
	default:
		return ""
	}
}
