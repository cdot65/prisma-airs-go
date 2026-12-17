package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/cdot65/prisma-airs-go/aisec"
	gwschema "github.com/cdot65/prisma-airs-go/aisec/gateway/schema"
	"github.com/cdot65/prisma-airs-go/aisec/internal"
)

// CreateMessage calls POST /messages (Anthropic Messages API) using the explicitly
// configured runtime API key (`x-portkey-api-key`).
//
// The official December 2026 Gateway specification documents JSON responses only for
// POST /messages; requests with `Stream: true` are rejected before sending.
func (c *InferenceClient) CreateMessage(ctx context.Context, body gwschema.CreateAnthropicMessageRequest, opts InferenceRequestOptions) (*gwschema.CreateMessageResponse, error) {
	if (body.Stream != nil && *body.Stream) || hasStream(body) {
		return nil, invalidInput("POST /messages documents JSON responses only; stream=true is not supported")
	}
	if err := validateAnthropicMessagesInput(body.Model, body.Messages); err != nil {
		return nil, err
	}
	if body.MaxTokens <= 0 {
		return nil, invalidInput("max_tokens must be greater than zero")
	}
	if body.Temperature != nil && (*body.Temperature < 0 || *body.Temperature > 1) {
		return nil, invalidInput("temperature must be between 0 and 1")
	}
	return inferenceOfficialJSON[gwschema.CreateMessageResponse](ctx, c, http.MethodPost, aisec.GatewayInferenceMessagesPath, body, opts, nil)
}

// CountMessageTokens calls POST /messages/count_tokens to count input tokens for an
// Anthropic-format message using the explicitly configured runtime API key.
func (c *InferenceClient) CountMessageTokens(ctx context.Context, body gwschema.CountMessageTokensRequest, opts InferenceRequestOptions) (*gwschema.CountMessageTokensResponse, error) {
	if err := validateAnthropicMessagesInput(body.Model, body.Messages); err != nil {
		return nil, err
	}
	return inferenceOfficialJSON[gwschema.CountMessageTokensResponse](ctx, c, http.MethodPost, aisec.GatewayInferenceCountTokensPath, body, opts, nil)
}

// CreateDecisions calls POST /decisions to answer typed decision questions about a
// state using the explicitly configured runtime API key.
func (c *InferenceClient) CreateDecisions(ctx context.Context, body gwschema.CreateDecisionsRequest, opts InferenceRequestOptions) (*gwschema.CreateDecisionsResponse, error) {
	if strings.TrimSpace(body.Model) == "" {
		return nil, invalidInput("model is required")
	}
	if len(bytes.TrimSpace(body.State)) == 0 {
		return nil, invalidInput("state is required")
	}
	var stateCheck gwschema.CreateDecisionsRequestState
	if err := json.Unmarshal(body.State, &stateCheck); err != nil {
		return nil, invalidInput("state must be a string, object, or array")
	}
	if len(body.Questions) == 0 {
		return nil, invalidInput("questions must be non-empty")
	}
	for key, q := range body.Questions {
		if strings.TrimSpace(key) == "" {
			return nil, invalidInput("question key must be non-empty")
		}
		switch q.Type {
		case "noul", "choice", "score":
		default:
			return nil, invalidInput("question type must be one of noul, choice, or score")
		}
		if len(bytes.TrimSpace(q.Instructions)) == 0 {
			return nil, invalidInput("question instructions are required")
		}
		var instrCheck gwschema.DecisionsQuestionInstructions
		if err := json.Unmarshal(q.Instructions, &instrCheck); err != nil {
			return nil, invalidInput("question instructions must be a string, object, or array")
		}
	}
	return inferenceOfficialJSON[gwschema.CreateDecisionsResponse](ctx, c, http.MethodPost, aisec.GatewayInferenceDecisionsPath, body, opts, func(raw map[string]json.RawMessage) error {
		if _, ok := raw["model"]; !ok {
			return aisec.NewAISecSDKError("invalid decisions response: missing required model field", aisec.AISecSDKInternalError)
		}
		if _, ok := raw["answers"]; !ok {
			return aisec.NewAISecSDKError("invalid decisions response: missing required answers field", aisec.AISecSDKInternalError)
		}
		return nil
	})
}

func validateAnthropicMessagesInput(model string, messages []gwschema.AnthropicMessage) error {
	if strings.TrimSpace(model) == "" {
		return invalidInput("model is required")
	}
	if len(messages) == 0 {
		return invalidInput("messages must be non-empty")
	}
	for _, msg := range messages {
		if msg.Role != "user" && msg.Role != "assistant" {
			return invalidInput("message role must be user or assistant")
		}
		if len(bytes.TrimSpace(msg.Content)) == 0 {
			return invalidInput("message content is required")
		}
		var contentCheck gwschema.AnthropicMessageContent
		if err := json.Unmarshal(msg.Content, &contentCheck); err != nil {
			return invalidInput("message content must be a string or content block array")
		}
	}
	return nil
}

func inferenceOfficialJSON[T any](
	ctx context.Context,
	c *InferenceClient,
	method, path string,
	body any,
	opts InferenceRequestOptions,
	checkObject func(map[string]json.RawMessage) error,
) (*T, error) {
	encoded, err := json.Marshal(body)
	if err != nil {
		return nil, aisec.WrapError("invalid inference JSON", aisec.UserRequestPayloadError, err)
	}
	response, cancel, err := c.open(ctx, method, path, nil, encoded, "application/json", opts)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer func() { _ = response.Body.Close() }()

	data, err := internal.ReadBoundedResponse(response.Body)
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, aisec.NewAISecSDKError("expected runtime JSON response", aisec.AISecSDKInternalError)
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(data, &object); err != nil || object == nil {
		return nil, aisec.WrapError("invalid runtime JSON object response", aisec.AISecSDKInternalError, err)
	}
	if checkObject != nil {
		if err := checkObject(object); err != nil {
			return nil, err
		}
	}
	var result T
	if err := json.Unmarshal(data, &result); err != nil {
		return nil, aisec.WrapError("invalid runtime JSON response", aisec.AISecSDKInternalError, err)
	}
	return &result, nil
}
