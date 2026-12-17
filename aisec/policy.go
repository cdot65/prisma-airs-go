package aisec

import (
	"net"
	"net/url"
	"strings"
)

// DestinationPolicy restricts which destination URLs (API endpoints, OAuth token
// endpoints, Gateway inference endpoints, and HTTP redirects) an SDK client may contact.
//
// A nil *DestinationPolicy preserves default endpoint validation (HTTPS or loopback
// HTTP without host allowlisting). When non-nil, destinations must satisfy both the
// scheme rules and any configured AllowHosts, AllowHostSuffixes, or AllowOrigins rules
// before authentication or network I/O occurs.
type DestinationPolicy struct {
	// AllowHosts permits exact hostnames (case-insensitive, port-independent).
	AllowHosts []string
	// AllowHostSuffixes permits dot-bounded domain suffixes (case-insensitive, e.g.
	// ".paloaltonetworks.com" or "paloaltonetworks.com"). Lookalike suffixes such as
	// "evilpaloaltonetworks.com" are rejected.
	AllowHostSuffixes []string
	// AllowOrigins permits exact scheme://host[:port] origins (case-insensitive scheme
	// and hostname, default HTTPS :443 / HTTP :80 normalized).
	AllowOrigins []string
	// AllowLoopbackHTTP permits plain HTTP on literal loopback hosts (localhost,
	// 127.0.0.1, ::1, or any loopback IP).
	AllowLoopbackHTTP bool
}

// OriginPolicy is a DestinationPolicy configured with an explicit origin allowlist.
type OriginPolicy = DestinationPolicy

// DefaultPANWDestinationPolicy returns a DestinationPolicy permitting HTTPS requests
// only to Palo Alto Networks domains (*.paloaltonetworks.com).
func DefaultPANWDestinationPolicy() *DestinationPolicy {
	return &DestinationPolicy{
		AllowHostSuffixes: []string{".paloaltonetworks.com"},
	}
}

// NewOriginPolicy constructs an OriginPolicy permitting only the exact origins of the
// supplied endpoint URLs. Non-loopback HTTP endpoints, credentials in URLs, and invalid
// URLs are rejected. If any supplied endpoint uses loopback HTTP, AllowLoopbackHTTP is
// enabled automatically for those exact loopback origins.
func NewOriginPolicy(endpoints ...string) (*OriginPolicy, error) {
	if len(endpoints) == 0 {
		return nil, NewAISecSDKError("origin policy requires at least one endpoint", UserRequestPayloadError)
	}
	origins := make([]string, 0, len(endpoints))
	seen := make(map[string]struct{}, len(endpoints))
	allowLoopbackHTTP := false
	for _, raw := range endpoints {
		u, err := parseCleanURL(raw, false)
		if err != nil {
			return nil, err
		}
		scheme := strings.ToLower(u.Scheme)
		switch scheme {
		case "https":
		case "http":
			if !isLoopbackHost(u.Hostname()) {
				return nil, NewAISecSDKError("origin policy requires HTTPS except on loopback", UserRequestPayloadError)
			}
			allowLoopbackHTTP = true
		default:
			return nil, NewAISecSDKError("origin policy requires HTTPS or loopback HTTP", UserRequestPayloadError)
		}
		origin := normalizedOrigin(u)
		if _, ok := seen[origin]; !ok {
			seen[origin] = struct{}{}
			origins = append(origins, origin)
		}
	}
	return &DestinationPolicy{
		AllowOrigins:      origins,
		AllowLoopbackHTTP: allowLoopbackHTTP,
	}, nil
}

// ValidateEndpoint validates a configured base endpoint URL (rejecting credentials,
// query parameters, and fragments) against the policy.
func (p *DestinationPolicy) ValidateEndpoint(rawEndpoint string) error {
	return p.validate(rawEndpoint, false)
}

// ValidateURL validates a full request or redirect target URL (allowing query parameters
// while rejecting credentials and fragments) against the policy.
func (p *DestinationPolicy) ValidateURL(rawURL string) error {
	return p.validate(rawURL, true)
}

func (p *DestinationPolicy) validate(raw string, allowQuery bool) error {
	u, err := parseCleanURL(raw, allowQuery)
	if err != nil {
		return err
	}
	scheme := strings.ToLower(u.Scheme)
	// Map websocket schemes to their corresponding HTTP security tier.
	switch scheme {
	case "wss":
		scheme = "https"
	case "ws":
		scheme = "http"
	}
	host := normalizeHost(u.Hostname())
	loopback := isLoopbackHost(host)

	switch scheme {
	case "https":
	case "http":
		if !loopback || (p != nil && !p.AllowLoopbackHTTP) {
			return NewAISecSDKError("destination rejected by policy: HTTPS required", UserRequestPayloadError)
		}
	default:
		return NewAISecSDKError("destination rejected by policy: unsupported scheme", UserRequestPayloadError)
	}

	if p == nil {
		return nil
	}
	if len(p.AllowHosts) == 0 && len(p.AllowHostSuffixes) == 0 && len(p.AllowOrigins) == 0 {
		return nil
	}

	for _, allowedHost := range p.AllowHosts {
		if norm := normalizeHost(allowedHost); norm != "" && host == norm {
			return nil
		}
	}
	for _, allowedSuffix := range p.AllowHostSuffixes {
		suffix := strings.TrimPrefix(normalizeHost(allowedSuffix), ".")
		if suffix != "" && (host == suffix || strings.HasSuffix(host, "."+suffix)) {
			return nil
		}
	}
	if len(p.AllowOrigins) > 0 {
		targetOrigin := normalizedOriginWithScheme(scheme, u)
		for _, allowedOrigin := range p.AllowOrigins {
			if ao, err := parseCleanURL(allowedOrigin, false); err == nil {
				if targetOrigin == normalizedOrigin(ao) {
					return nil
				}
			} else if strings.EqualFold(strings.TrimSpace(allowedOrigin), targetOrigin) {
				return nil
			}
		}
	}
	return NewAISecSDKError("destination host is not permitted by DestinationPolicy", UserRequestPayloadError)
}

func parseCleanURL(raw string, allowQuery bool) (*url.URL, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, NewAISecSDKError("endpoint must be an absolute URL without credentials, query or fragment", UserRequestPayloadError)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || strings.Contains(raw, "#") {
		return nil, NewAISecSDKError("endpoint must be an absolute URL without credentials, query or fragment", UserRequestPayloadError)
	}
	if !allowQuery && (u.ForceQuery || u.RawQuery != "") {
		return nil, NewAISecSDKError("endpoint must be an absolute URL without credentials, query or fragment", UserRequestPayloadError)
	}
	return u, nil
}

func normalizeHost(h string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
}

func isLoopbackHost(h string) bool {
	host := normalizeHost(h)
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func normalizedOrigin(u *url.URL) string {
	return normalizedOriginWithScheme(strings.ToLower(u.Scheme), u)
}

func normalizedOriginWithScheme(scheme string, u *url.URL) string {
	host := normalizeHost(u.Hostname())
	port := u.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" {
		return scheme + "://" + host + ":" + port
	}
	return scheme + "://" + host
}
