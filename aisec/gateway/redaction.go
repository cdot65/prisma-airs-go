package gateway

import (
	_ "embed"
	"encoding/json"
	"sync"
)

// GatewayRedacted is the stable marker used for operation-scoped secrets.
const GatewayRedacted = "[REDACTED]"

// GatewaySecretFieldRule records one secret path, including wildcard and one-time fields.
type GatewaySecretFieldRule struct {
	Path    []string `json:"path"`
	Redact  string   `json:"redact"`
	OneTime bool     `json:"oneTime,omitempty"`
}

// GatewaySecretOperationMetadata separates request from response rules.
type GatewaySecretOperationMetadata struct {
	Request  []GatewaySecretFieldRule `json:"request"`
	Response []GatewaySecretFieldRule `json:"response"`
}

//go:embed secret-fields.json
var secretFieldsJSON []byte

//go:embed official-secret-fields.json
var officialSecretFieldsJSON []byte

var secretFieldsOnce sync.Once
var secretFields map[string]GatewaySecretOperationMetadata
var secretFieldsErr error

func loadMergedSecretFields() (map[string]GatewaySecretOperationMetadata, error) {
	var base map[string]GatewaySecretOperationMetadata
	if err := json.Unmarshal(secretFieldsJSON, &base); err != nil {
		return nil, err
	}
	var official map[string]GatewaySecretOperationMetadata
	if err := json.Unmarshal(officialSecretFieldsJSON, &official); err != nil {
		return nil, err
	}
	for op, extra := range official {
		cur := base[op]
		cur.Request = append(cur.Request, extra.Request...)
		cur.Response = append(cur.Response, extra.Response...)
		base[op] = cur
	}
	return base, nil
}

// GatewaySecretFields returns a caller-owned copy of the Gateway secret catalog,
// combining the pinned TypeScript baseline with official Gateway specification additions.
func GatewaySecretFields() (map[string]GatewaySecretOperationMetadata, error) {
	return loadMergedSecretFields()
}

// GatewayOfficialSecretFields returns a caller-owned copy of the secret-field rules
// added by the official AI Gateway specification (such as provider OAuth client secrets).
func GatewayOfficialSecretFields() (map[string]GatewaySecretOperationMetadata, error) {
	var result map[string]GatewaySecretOperationMetadata
	err := json.Unmarshal(officialSecretFieldsJSON, &result)
	return result, err
}

// RedactAIGatewaySecrets returns a finite JSON clone with only the selected operation's secrets masked.
// Direction must be request or response. Returned SDK API values are not automatically redacted.
func RedactAIGatewaySecrets(operation string, input any, direction string) (any, error) {
	secretFieldsOnce.Do(func() { secretFields, secretFieldsErr = loadMergedSecretFields() })
	if secretFieldsErr != nil {
		return nil, secretFieldsErr
	}
	metadata, ok := secretFields[operation]
	if !ok {
		return nil, invalidInput("unknown secret operation")
	}
	rules := metadata.Request
	switch direction {
	case "", "request":
	case "response":
		rules = metadata.Response
	default:
		return nil, invalidInput("secret direction must be request or response")
	}
	value, err := cloneFinite(input)
	if err != nil {
		return nil, err
	}
	for _, rule := range rules {
		value = applySecretRule(value, rule.Path)
	}
	return value, nil
}

func applySecretRule(value any, path []string) any {
	if len(path) == 0 {
		return GatewayRedacted
	}
	switch v := value.(type) {
	case []any:
		if path[0] == "*" {
			for i, item := range v {
				v[i] = applySecretRule(item, path[1:])
			}
		}
	case map[string]any:
		if path[0] == "*" {
			for k, item := range v {
				v[k] = applySecretRule(item, path[1:])
			}
		} else if item, ok := v[path[0]]; ok {
			v[path[0]] = applySecretRule(item, path[1:])
		}
	}
	return value
}
