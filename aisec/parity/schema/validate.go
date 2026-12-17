package schema

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/mail"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/cdot65/prisma-airs-go/aisec"
)

//go:embed contracts.json
var contractJSON []byte
var once sync.Once
var contractSchemas map[string]any
var contractError error

// ValidateOptions configures schema validation stage tagging and format strictness.
type ValidateOptions struct {
	// Stage tags any resulting *aisec.ValidationDiagnostic ("request" or "response").
	Stage string
	// RelaxStringFormats skips strict string format refinements (uuid, date-time,
	// email, pattern) while keeping structural types, required fields, enums, and bounds.
	RelaxStringFormats bool
}

// Validate checks a typed request against its pinned TypeScript JSON-schema shape before authentication.
// Zod-only refinements and binary inputs require the endpoint's additional validation.
func Validate(name string, value any) error {
	return ValidateWithOptions(name, value, ValidateOptions{})
}

// ValidateWithStage checks a typed value against its pinned JSON-schema shape and tags
// any resulting *aisec.ValidationDiagnostic with stage ("request" or "response").
func ValidateWithStage(name string, value any, stage string) error {
	return ValidateWithOptions(name, value, ValidateOptions{Stage: stage})
}

// ValidateWithOptions checks a typed value against its pinned JSON-schema shape using opts.
func ValidateWithOptions(name string, value any, opts ValidateOptions) error {
	data, err := json.Marshal(value)
	if err != nil {
		return &aisec.ValidationDiagnostic{
			Stage:  opts.Stage,
			Path:   "$",
			Reason: "invalid_json",
		}
	}
	return ValidateJSONWithOptions(name, data, opts)
}

// ValidateJSON verifies required fields, declared types and schema constraints without returning confidential values.
func ValidateJSON(name string, data []byte) error {
	return ValidateJSONWithOptions(name, data, ValidateOptions{})
}

// ValidateJSONWithStage verifies required fields, declared types and schema constraints
// and returns a strictly value-free *aisec.ValidationDiagnostic tagged with stage.
func ValidateJSONWithStage(name string, data []byte, stage string) error {
	return ValidateJSONWithOptions(name, data, ValidateOptions{Stage: stage})
}

// ValidateJSONWithOptions verifies JSON bytes against the pinned schema using opts,
// returning a strictly value-free *aisec.ValidationDiagnostic on failure.
func ValidateJSONWithOptions(name string, data []byte, opts ValidateOptions) error {
	once.Do(func() {
		var d struct {
			Components struct {
				Schemas map[string]any `json:"schemas"`
			} `json:"components"`
		}
		contractError = json.Unmarshal(contractJSON, &d)
		contractSchemas = d.Components.Schemas
		if contractError == nil && contractSchemas != nil {
			registerTolerantDLPSchemas(contractSchemas)
		}
	})
	if contractError != nil {
		return &aisec.ValidationDiagnostic{
			Stage:  opts.Stage,
			Path:   "$",
			Reason: "schema_error",
		}
	}
	shape, ok := contractSchemas[name]
	if !ok {
		return &aisec.ValidationDiagnostic{
			Stage:  opts.Stage,
			Path:   "$",
			Reason: "unknown_schema",
		}
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return &aisec.ValidationDiagnostic{
			Stage:  opts.Stage,
			Path:   "$",
			Reason: "invalid_json",
		}
	}
	if dec.Decode(new(any)) != io.EOF {
		return &aisec.ValidationDiagnostic{
			Stage:  opts.Stage,
			Path:   "$",
			Reason: "invalid_json",
		}
	}
	if diag := validate(shape, value, "$", 0, opts); diag != nil {
		diag.Stage = opts.Stage
		return diag
	}
	return nil
}

func jsonKind(v any) string {
	switch v.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case json.Number, float64, int, int64:
		return "number"
	case string:
		return "string"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	default:
		return "unknown"
	}
}

func joinFieldPath(base, field string) string {
	if len(field) > 128 {
		return base + "[*]"
	}
	return base + "." + field
}

func joinIndexPath(base string, idx int) string {
	return base + "[" + strconv.Itoa(idx) + "]"
}

func validate(raw, value any, path string, depth int, opts ValidateOptions) *aisec.ValidationDiagnostic {
	if depth > 128 {
		return &aisec.ValidationDiagnostic{
			Path:         path,
			Reason:       "depth_limit",
			ReceivedKind: jsonKind(value),
		}
	}
	s, ok := raw.(map[string]any)
	if !ok {
		return nil
	}
	if ref, ok := s["$ref"].(string); ok {
		key := strings.TrimPrefix(ref, "#/components/schemas/")
		target, found := contractSchemas[key]
		if !found {
			return &aisec.ValidationDiagnostic{
				Path:         path,
				Reason:       "schema_error",
				ReceivedKind: jsonKind(value),
			}
		}
		return validate(target, value, path, depth+1, opts)
	}
	if value == nil {
		if s["nullable"] == true || s["type"] == "null" || len(s) == 0 {
			return nil
		}
	}
	for _, key := range []string{"anyOf", "oneOf", "allOf"} {
		if alternatives, ok := s[key].([]any); ok {
			matches := 0
			var firstDiag *aisec.ValidationDiagnostic
			for _, alt := range alternatives {
				if d := validate(alt, value, path, depth+1, opts); d == nil {
					matches++
				} else if firstDiag == nil {
					firstDiag = d
				}
			}
			if (key == "anyOf" && matches == 0) || (key == "oneOf" && matches != 1) || (key == "allOf" && matches != len(alternatives)) {
				if key == "allOf" && firstDiag != nil {
					return firstDiag
				}
				return &aisec.ValidationDiagnostic{
					Path:         path,
					Reason:       "constraint",
					ReceivedKind: jsonKind(value),
				}
			}
		}
	}
	if enum, ok := s["enum"].([]any); ok {
		found := false
		for _, candidate := range enum {
			if equalValue(value, candidate) {
				found = true
				break
			}
		}
		if !found {
			return &aisec.ValidationDiagnostic{
				Path:         path,
				Reason:       "constraint",
				ExpectedKind: expectedKindString(s["type"]),
				ReceivedKind: jsonKind(value),
			}
		}
	}
	if candidate, ok := s["const"]; ok && !equalValue(value, candidate) {
		return &aisec.ValidationDiagnostic{
			Path:         path,
			Reason:       "constraint",
			ExpectedKind: expectedKindString(s["type"]),
			ReceivedKind: jsonKind(value),
		}
	}
	if types, ok := s["type"].([]any); ok {
		for _, typ := range types {
			copyShape := make(map[string]any, len(s))
			for k, v := range s {
				copyShape[k] = v
			}
			copyShape["type"] = typ
			if validate(copyShape, value, path, depth+1, opts) == nil {
				return nil
			}
		}
		return &aisec.ValidationDiagnostic{
			Path:         path,
			Reason:       "wrong_type",
			ReceivedKind: jsonKind(value),
		}
	}
	switch s["type"] {
	case "null":
		if value != nil {
			return &aisec.ValidationDiagnostic{
				Path:         path,
				Reason:       "wrong_type",
				ExpectedKind: "null",
				ReceivedKind: jsonKind(value),
			}
		}
	case "object":
		obj, ok := value.(map[string]any)
		if !ok {
			return &aisec.ValidationDiagnostic{
				Path:         path,
				Reason:       "wrong_type",
				ExpectedKind: "object",
				ReceivedKind: jsonKind(value),
			}
		}
		props, _ := s["properties"].(map[string]any)
		if req, ok := s["required"].([]any); ok {
			for _, key := range req {
				fieldName := fmt.Sprint(key)
				if _, present := obj[fieldName]; !present {
					expKind := ""
					if propShape, ok := props[fieldName].(map[string]any); ok {
						expKind = expectedKindString(propShape["type"])
					}
					return &aisec.ValidationDiagnostic{
						Path:         joinFieldPath(path, fieldName),
						Reason:       "required",
						ExpectedKind: expKind,
						ReceivedKind: "missing",
					}
				}
			}
		}
		for key, item := range obj {
			shape, declared := props[key]
			var childPath string
			if declared {
				childPath = joinFieldPath(path, key)
			} else {
				// Never copy undeclared/arbitrary caller keys into diagnostics.
				childPath = path + "[*]"
				if s["additionalProperties"] == false {
					return &aisec.ValidationDiagnostic{
						Path:         childPath,
						Reason:       "unexpected_field",
						ReceivedKind: jsonKind(item),
					}
				}
				shape = s["additionalProperties"]
			}
			if diag := validate(shape, item, childPath, depth+1, opts); diag != nil {
				return diag
			}
		}
		if n, ok := s["minProperties"].(float64); ok && float64(len(obj)) < n {
			return &aisec.ValidationDiagnostic{
				Path:         path,
				Reason:       "constraint",
				ExpectedKind: "object",
				ReceivedKind: "object",
			}
		}
	case "array":
		items, ok := value.([]any)
		if !ok {
			return &aisec.ValidationDiagnostic{
				Path:         path,
				Reason:       "wrong_type",
				ExpectedKind: "array",
				ReceivedKind: jsonKind(value),
			}
		}
		if n, ok := s["minItems"].(float64); ok && float64(len(items)) < n {
			return &aisec.ValidationDiagnostic{
				Path:         path,
				Reason:       "constraint",
				ExpectedKind: "array",
				ReceivedKind: "array",
			}
		}
		if n, ok := s["maxItems"].(float64); ok && float64(len(items)) > n {
			return &aisec.ValidationDiagnostic{
				Path:         path,
				Reason:       "constraint",
				ExpectedKind: "array",
				ReceivedKind: "array",
			}
		}
		for i, item := range items {
			if diag := validate(s["items"], item, joinIndexPath(path, i), depth+1, opts); diag != nil {
				return diag
			}
		}
	case "string":
		str, ok := value.(string)
		if !ok {
			return &aisec.ValidationDiagnostic{
				Path:         path,
				Reason:       "wrong_type",
				ExpectedKind: "string",
				ReceivedKind: jsonKind(value),
			}
		}
		if !utf8.ValidString(str) {
			return &aisec.ValidationDiagnostic{
				Path:         path,
				Reason:       "constraint",
				ExpectedKind: "string",
				ReceivedKind: "string",
			}
		}
		if !opts.RelaxStringFormats {
			switch s["format"] {
			case "uuid":
				if ok, _ := matchPattern(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`, str); !ok {
					return &aisec.ValidationDiagnostic{
						Path:         path,
						Reason:       "constraint",
						ExpectedKind: "string",
						ReceivedKind: "string",
					}
				}
			case "date-time":
				if _, err := time.Parse(time.RFC3339Nano, str); err != nil {
					return &aisec.ValidationDiagnostic{
						Path:         path,
						Reason:       "constraint",
						ExpectedKind: "string",
						ReceivedKind: "string",
					}
				}
			case "email":
				if addr, err := mail.ParseAddress(str); err != nil || addr.Address != str {
					return &aisec.ValidationDiagnostic{
						Path:         path,
						Reason:       "constraint",
						ExpectedKind: "string",
						ReceivedKind: "string",
					}
				}
			}
		}
		size := float64(utf8.RuneCountInString(str))
		if n, ok := s["minLength"].(float64); ok && size < n {
			return &aisec.ValidationDiagnostic{
				Path:         path,
				Reason:       "constraint",
				ExpectedKind: "string",
				ReceivedKind: "string",
			}
		}
		if n, ok := s["maxLength"].(float64); ok && size > n {
			return &aisec.ValidationDiagnostic{
				Path:         path,
				Reason:       "constraint",
				ExpectedKind: "string",
				ReceivedKind: "string",
			}
		}
		if !opts.RelaxStringFormats {
			if p, ok := s["pattern"].(string); ok {
				matched, err := matchPattern(p, str)
				if err != nil {
					return &aisec.ValidationDiagnostic{
						Path:         path,
						Reason:       "schema_error",
						ExpectedKind: "string",
						ReceivedKind: "string",
					}
				}
				if !matched {
					return &aisec.ValidationDiagnostic{
						Path:         path,
						Reason:       "constraint",
						ExpectedKind: "string",
						ReceivedKind: "string",
					}
				}
			}
		}
	case "integer", "number":
		expected := fmt.Sprint(s["type"])
		n, ok := value.(json.Number)
		if !ok {
			return &aisec.ValidationDiagnostic{
				Path:         path,
				Reason:       "wrong_type",
				ExpectedKind: expected,
				ReceivedKind: jsonKind(value),
			}
		}
		f, err := n.Float64()
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return &aisec.ValidationDiagnostic{
				Path:         path,
				Reason:       "constraint",
				ExpectedKind: expected,
				ReceivedKind: "number",
			}
		}
		if s["type"] == "integer" && math.Trunc(f) != f {
			return &aisec.ValidationDiagnostic{
				Path:         path,
				Reason:       "wrong_type",
				ExpectedKind: "integer",
				ReceivedKind: "number",
			}
		}
		if bound, ok := s["minimum"].(float64); ok && (f < bound || (s["exclusiveMinimum"] == true && f == bound)) {
			return &aisec.ValidationDiagnostic{
				Path:         path,
				Reason:       "constraint",
				ExpectedKind: expected,
				ReceivedKind: "number",
			}
		}
		if bound, ok := s["maximum"].(float64); ok && (f > bound || (s["exclusiveMaximum"] == true && f == bound)) {
			return &aisec.ValidationDiagnostic{
				Path:         path,
				Reason:       "constraint",
				ExpectedKind: expected,
				ReceivedKind: "number",
			}
		}
		if step, ok := s["multipleOf"].(float64); ok && step > 0 {
			q := f / step
			if math.Abs(q-math.Round(q)) > 1e-9 {
				return &aisec.ValidationDiagnostic{
					Path:         path,
					Reason:       "constraint",
					ExpectedKind: expected,
					ReceivedKind: "number",
				}
			}
		}
	case "boolean":
		if _, ok := value.(bool); !ok {
			return &aisec.ValidationDiagnostic{
				Path:         path,
				Reason:       "wrong_type",
				ExpectedKind: "boolean",
				ReceivedKind: jsonKind(value),
			}
		}
	}
	return nil
}

func expectedKindString(t any) string {
	if s, ok := t.(string); ok {
		return s
	}
	return ""
}

func equalValue(a, b any) bool {
	if n, ok := a.(json.Number); ok {
		if f, ok := b.(float64); ok {
			parsed, err := n.Float64()
			return err == nil && parsed == f
		}
	}
	return reflect.DeepEqual(a, b)
}

var patternCache sync.Map

type cachedPattern struct {
	compiled *regexp.Regexp
	err      error
}

func matchPattern(pattern, value string) (bool, error) {
	entry, found := patternCache.Load(pattern)
	if !found {
		compiled, err := regexp.Compile(pattern)
		entry, _ = patternCache.LoadOrStore(pattern, cachedPattern{compiled: compiled, err: err})
	}
	cached := entry.(cachedPattern)
	if cached.err != nil {
		return false, cached.err
	}
	return cached.compiled.MatchString(value), nil
}

func registerTolerantDLPSchemas(schemas map[string]any) {
	if raw, ok := schemas["DataProfileResponseSchema"]; ok {
		cloned := deepCloneJSON(raw)
		appendTolerantRuleType(cloned)
		schemas["TolerantDataProfileResponseSchema"] = cloned
	}
	if raw, ok := schemas["PageDataProfileResponseSchema"]; ok {
		cloned := deepCloneJSON(raw)
		if obj, ok := cloned.(map[string]any); ok {
			if props, ok := obj["properties"].(map[string]any); ok {
				if content, ok := props["content"].(map[string]any); ok {
					appendTolerantRuleType(content["items"])
				}
			}
		}
		schemas["TolerantPageDataProfileResponseSchema"] = cloned
	}
}

func appendTolerantRuleType(profileSchema any) {
	obj, ok := profileSchema.(map[string]any)
	if !ok {
		return
	}
	props, ok := obj["properties"].(map[string]any)
	if !ok {
		return
	}
	rules, ok := props["detection_rules"].(map[string]any)
	if !ok {
		return
	}
	items, ok := rules["items"].(map[string]any)
	if !ok {
		return
	}
	anyOf, ok := items["anyOf"].([]any)
	if !ok {
		return
	}
	fallback := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"rule_type": map[string]any{"type": "string"},
		},
		"required":             []any{"rule_type"},
		"additionalProperties": true,
	}
	items["anyOf"] = append(anyOf, fallback)
}

func deepCloneJSON(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[k] = deepCloneJSON(val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			out[i] = deepCloneJSON(val)
		}
		return out
	default:
		return v
	}
}
