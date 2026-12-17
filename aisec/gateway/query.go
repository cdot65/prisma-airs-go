package gateway

import (
	"encoding/json"
	"io"
	"net/url"
	"strings"

	"github.com/cdot65/prisma-airs-go/aisec"
)

// APIKeyKind separates user and service key ownership.
type APIKeyKind string

const (
	APIKeyService APIKeyKind = "service"
	APIKeyUser    APIKeyKind = "user"
)

const maxTagsFilterBytes = 8192

// MCPTagsFilter encodes a map of key-value tags as the deterministic, key-sorted
// JSON object string accepted by the Gateway `tags` query filter on Integrations,
// MCPIntegrations, and MCPServers list operations.
func MCPTagsFilter(tags map[string]string) (string, error) {
	if tags == nil {
		tags = map[string]string{}
	}
	b, err := json.Marshal(tags)
	if err != nil {
		return "", aisec.WrapError("failed to encode tags filter", aisec.UserRequestPayloadError, err)
	}
	encoded := string(b)
	if err := validateTagsFilter(encoded); err != nil {
		return "", err
	}
	return encoded, nil
}

// validateTagsFilter ensures filter is a bounded JSON object with unique string
// keys and string values before authentication or network dispatch.
func validateTagsFilter(filter string) error {
	if len(filter) > maxTagsFilterBytes {
		return invalidInput("tags filter exceeds maximum size")
	}
	dec := json.NewDecoder(strings.NewReader(filter))
	tok, err := dec.Token()
	if err != nil {
		return invalidInput("tags filter must be a valid JSON object of string values")
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return invalidInput("tags filter must be a JSON object")
	}
	seen := map[string]struct{}{}
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return invalidInput("tags filter contains invalid key")
		}
		key, ok := keyTok.(string)
		if !ok {
			return invalidInput("tags filter keys must be strings")
		}
		if _, dup := seen[key]; dup {
			return invalidInput("tags filter contains duplicate key")
		}
		seen[key] = struct{}{}
		valTok, err := dec.Token()
		if err != nil {
			return invalidInput("tags filter contains invalid value")
		}
		if _, ok := valTok.(string); !ok {
			return invalidInput("tags filter values must be strings")
		}
	}
	endTok, err := dec.Token()
	if err != nil {
		return invalidInput("tags filter is malformed")
	}
	if endDelim, ok := endTok.(json.Delim); !ok || endDelim != '}' {
		return invalidInput("tags filter is malformed")
	}
	if _, err := dec.Token(); err != io.EOF {
		return invalidInput("tags filter contains trailing data")
	}
	return nil
}

// withWorkspaceQuery sets workspace_id=<workspaceID> on query when workspaceID
// is non-empty and the caller did not already supply a non-empty workspace_id.
func withWorkspaceQuery(query url.Values, workspaceID string) url.Values {
	if workspaceID == "" {
		return query
	}
	if query != nil && strings.TrimSpace(query.Get("workspace_id")) != "" {
		return query
	}
	out := url.Values{}
	for k, vals := range query {
		copied := make([]string, len(vals))
		copy(copied, vals)
		out[k] = copied
	}
	out.Set("workspace_id", workspaceID)
	return out
}

func queryValues(opts any, deepKeys []string) (url.Values, error) {
	b, err := json.Marshal(opts)
	if err != nil {
		return nil, aisec.WrapError("failed to encode Gateway query", aisec.UserRequestPayloadError, err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(b, &fields); err != nil {
		return nil, aisec.WrapError("failed to encode Gateway query", aisec.UserRequestPayloadError, err)
	}
	query := url.Values{}
	deep := map[string]bool{}
	for _, key := range deepKeys {
		deep[key] = true
	}
	for key, raw := range fields {
		if string(raw) == "null" {
			continue
		}
		if deep[key] && len(raw) > 0 && raw[0] == '{' {
			var object map[string]json.RawMessage
			if err := json.Unmarshal(raw, &object); err != nil {
				return nil, aisec.WrapError("invalid deep-object query", aisec.UserRequestPayloadError, err)
			}
			for k, v := range object {
				query.Add(key+"["+k+"]", queryScalar(v))
			}
			continue
		}
		if len(raw) > 0 && raw[0] == '[' {
			var items []json.RawMessage
			if err := json.Unmarshal(raw, &items); err != nil {
				return nil, aisec.WrapError("invalid array query", aisec.UserRequestPayloadError, err)
			}
			for _, item := range items {
				query.Add(key, queryScalar(item))
			}
			continue
		}
		query.Add(key, queryScalar(raw))
	}
	return query, nil
}

func queryScalar(raw json.RawMessage) string {
	var value string
	if len(raw) > 0 && raw[0] == '"' && json.Unmarshal(raw, &value) == nil {
		return value
	}
	return string(raw)
}
