package internal

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/cdot65/prisma-airs-go/aisec"
)

// RequestOptions for a scan API HTTP request.
type RequestOptions struct {
	Method     string
	Path       string
	Body       any
	Params     map[string]string
	Replayable bool
}

// Response wraps a typed HTTP response.
type Response[T any] struct {
	Status int
	Data   T
}

// DoRequest performs an HTTP request to the scan API with retry logic.
func DoRequest[T any](ctx context.Context, cfg *aisec.Config, opts RequestOptions) (*Response[T], error) {
	baseURL := cfg.Endpoint()
	if policy := cfg.DestinationPolicy(); policy != nil {
		if err := ValidateEndpointWithPolicy(baseURL, policy); err != nil {
			return nil, err
		}
	}

	u, err := url.Parse(baseURL + opts.Path)
	if err != nil {
		return nil, aisec.WrapError(fmt.Sprintf("invalid URL: %s%s", baseURL, opts.Path), aisec.AISecSDKInternalError, err).WithRemoteOutcome(aisec.RemoteOutcomeNotSent)
	}
	if policy := cfg.DestinationPolicy(); policy != nil {
		if err := policy.ValidateURL(u.String()); err != nil {
			return nil, err
		}
	}

	if opts.Params != nil {
		q := u.Query()
		for k, v := range opts.Params {
			q.Set(k, v)
		}
		u.RawQuery = q.Encode()
	}

	var bodyBytes []byte
	if opts.Body != nil {
		bodyBytes, err = json.Marshal(opts.Body)
		if err != nil {
			return nil, aisec.WrapError("failed to marshal request body", aisec.AISecSDKInternalError, err).WithRemoteOutcome(aisec.RemoteOutcomeNotSent)
		}
	}

	hc := ApplyDestinationPolicy(cfg.HTTPClient(), cfg.DestinationPolicy())

	maxRetries := 0
	if IsSafeHTTPMethod(opts.Method) || opts.Replayable {
		maxRetries = cfg.NumRetries()
	}

	resp, err := ExecuteWithRetry(RetryOptions{
		Ctx:        ctx,
		MaxRetries: maxRetries,
		Execute: func(attempt int) (*http.Response, error) {
			var bodyReader io.Reader
			if bodyBytes != nil {
				bodyReader = bytes.NewReader(bodyBytes)
			}

			req, err := http.NewRequestWithContext(ctx, opts.Method, u.String(), bodyReader)
			if err != nil {
				return nil, aisec.WrapError("failed to create request", aisec.AISecSDKInternalError, err).WithRemoteOutcome(aisec.RemoteOutcomeNotSent)
			}

			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("User-Agent", aisec.UserAgent)

			if cfg.APIToken() != "" {
				req.Header.Set(aisec.HeaderAuthToken, aisec.Bearer+cfg.APIToken())
			}
			if cfg.APIKey() != "" {
				req.Header.Set(aisec.HeaderAPIKey, cfg.APIKey())
				if bodyBytes != nil {
					req.Header.Set(aisec.PayloadHash, aisec.GeneratePayloadHash(string(bodyBytes), cfg.APIKey()))
				}
			}

			return hc.Do(req)
		},
	})
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := readBoundedBody(resp.Body, maxResponseBytes)
	if err != nil {
		return nil, err
	}

	var data T
	if len(respBody) > 0 {
		if err := json.Unmarshal(respBody, &data); err != nil {
			return nil, aisec.WrapError("failed to parse response JSON", aisec.AISecSDKInternalError, err)
		}
	}

	return &Response[T]{Status: resp.StatusCode, Data: data}, nil
}

// DefaultResponseHeaderTimeout is how long the default client waits for response headers.
var DefaultResponseHeaderTimeout = 5 * time.Minute

// DefaultHTTPClient returns the HTTP client used when the caller does not
// supply one. It has no overall Timeout (callers bound requests with their
// context), but its transport keeps up to aisec.MaxConnectionPoolSize idle
// connections per host and applies connection-establishment timeouts so a dead
// endpoint cannot hang a request indefinitely.
func DefaultHTTPClient() *http.Client {
	return defaultHTTPClient
}

var defaultHTTPClient = &http.Client{Transport: newDefaultTransport()}

func newDefaultTransport() http.RoundTripper {
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return http.DefaultTransport
	}
	t := base.Clone()
	t.MaxIdleConnsPerHost = aisec.MaxConnectionPoolSize
	t.MaxIdleConns = aisec.MaxConnectionPoolSize
	// A server that accepts the connection but never answers would otherwise
	// hang any call whose context has no deadline. Slow-but-alive endpoints
	// still get five minutes; supply Opts.HTTPClient to change this.
	t.ResponseHeaderTimeout = DefaultResponseHeaderTimeout
	return t
}
