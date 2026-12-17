package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/cdot65/prisma-airs-go/aisec"
	gwschema "github.com/cdot65/prisma-airs-go/aisec/gateway/schema"
)

func boolPtr(v bool) *bool          { return &v }
func float64Ptr(v float64) *float64 { return &v }

func TestInferenceCreateMessageContract(t *testing.T) {
	content, err := gwschema.NewAnthropicMessageContentFromString("Hello Claude")
	if err != nil {
		t.Fatal(err)
	}
	sysContent, err := gwschema.NewAnthropicSystemContentFromString("Be concise.")
	if err != nil {
		t.Fatal(err)
	}

	var gotBody map[string]any
	c := inferenceTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/messages" {
			t.Errorf("route = %s %s, want POST /messages", r.Method, r.URL.Path)
		}
		if r.Header.Get("x-portkey-api-key") != "runtime-secret" {
			t.Errorf("x-portkey-api-key = %q", r.Header.Get("x-portkey-api-key"))
		}
		if r.Header.Get("Authorization") != "" || r.Header.Get(aisec.HeaderTsgID) != "" {
			t.Error("SCM auth leaked onto inference /messages request")
		}
		if r.Header.Get("x-portkey-trace-id") != "trace-123" {
			t.Errorf("x-portkey-trace-id = %q, want trace-123", r.Header.Get("x-portkey-trace-id"))
		}
		if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
			t.Fatal(err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"id": "msg_01XYZ",
			"type": "message",
			"role": "assistant",
			"model": "claude-sonnet-4-20250514",
			"content": [{"type": "text", "text": "Hello!"}],
			"stop_reason": "end_turn",
			"stop_sequence": null,
			"usage": {"input_tokens": 12, "output_tokens": 5}
		}`))
	})

	headers := http.Header{}
	headers.Set("x-portkey-trace-id", "trace-123")
	resp, err := c.CreateMessage(context.Background(), gwschema.CreateAnthropicMessageRequest{
		Model:     "claude-sonnet-4-20250514",
		MaxTokens: 256,
		System:    &sysContent,
		Messages:  []gwschema.AnthropicMessage{{Role: "user", Content: content}},
	}, InferenceRequestOptions{Headers: headers})
	if err != nil {
		t.Fatalf("CreateMessage() error = %v", err)
	}
	if resp.ID == nil || *resp.ID != "msg_01XYZ" {
		t.Fatalf("resp.ID = %v, want msg_01XYZ", resp.ID)
	}
	if resp.Usage == nil || resp.Usage.InputTokens == nil || *resp.Usage.InputTokens != 12 {
		t.Fatalf("resp.Usage = %#v", resp.Usage)
	}
	if !resp.StopSequence.IsNull() {
		t.Fatalf("expected explicit null stop_sequence, got %#v", resp.StopSequence)
	}
	if gotBody["model"] != "claude-sonnet-4-20250514" || gotBody["max_tokens"] != float64(256) {
		t.Fatalf("unexpected request body: %#v", gotBody)
	}
}

func TestInferenceCreateMessageRejectsStreamAndInvalidInputBeforeNetwork(t *testing.T) {
	content, err := gwschema.NewAnthropicMessageContentFromString("hi")
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	c := inferenceTestClient(t, func(http.ResponseWriter, *http.Request) {
		calls.Add(1)
	})

	cases := []struct {
		name string
		req  gwschema.CreateAnthropicMessageRequest
		opts InferenceRequestOptions
	}{
		{
			name: "stream_true_rejected",
			req: gwschema.CreateAnthropicMessageRequest{
				Model:     "claude-sonnet-4-20250514",
				MaxTokens: 64,
				Stream:    boolPtr(true),
				Messages:  []gwschema.AnthropicMessage{{Role: "user", Content: content}},
			},
		},
		{
			name: "missing_model",
			req: gwschema.CreateAnthropicMessageRequest{
				MaxTokens: 64,
				Messages:  []gwschema.AnthropicMessage{{Role: "user", Content: content}},
			},
		},
		{
			name: "empty_messages",
			req: gwschema.CreateAnthropicMessageRequest{
				Model:     "claude-sonnet-4-20250514",
				MaxTokens: 64,
			},
		},
		{
			name: "non_positive_max_tokens",
			req: gwschema.CreateAnthropicMessageRequest{
				Model:     "claude-sonnet-4-20250514",
				MaxTokens: 0,
				Messages:  []gwschema.AnthropicMessage{{Role: "user", Content: content}},
			},
		},
		{
			name: "temperature_out_of_range",
			req: gwschema.CreateAnthropicMessageRequest{
				Model:       "claude-sonnet-4-20250514",
				MaxTokens:   64,
				Temperature: float64Ptr(1.5),
				Messages:    []gwschema.AnthropicMessage{{Role: "user", Content: content}},
			},
		},
		{
			name: "disallowed_header",
			req: gwschema.CreateAnthropicMessageRequest{
				Model:     "claude-sonnet-4-20250514",
				MaxTokens: 64,
				Messages:  []gwschema.AnthropicMessage{{Role: "user", Content: content}},
			},
			opts: InferenceRequestOptions{Headers: http.Header{"Authorization": []string{"Bearer bad"}}},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := c.CreateMessage(context.Background(), tc.req, tc.opts)
			if err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
			var sdkErr *aisec.AISecSDKError
			if !errors.As(err, &sdkErr) || sdkErr.ErrorType != aisec.UserRequestPayloadError {
				t.Fatalf("got err=%v, want UserRequestPayloadError", err)
			}
		})
	}
	if calls.Load() != 0 {
		t.Fatalf("expected 0 network calls for invalid requests, got %d", calls.Load())
	}
}

func TestInferenceCountMessageTokensContract(t *testing.T) {
	content, err := gwschema.NewAnthropicMessageContentFromString("Count my tokens")
	if err != nil {
		t.Fatal(err)
	}
	c := inferenceTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/messages/count_tokens" {
			t.Errorf("route = %s %s, want POST /messages/count_tokens", r.Method, r.URL.Path)
		}
		if r.Header.Get("x-portkey-api-key") != "runtime-secret" {
			t.Errorf("missing runtime key")
		}
		if r.Header.Get("Authorization") != "" || r.Header.Get(aisec.HeaderTsgID) != "" {
			t.Error("SCM auth leaked")
		}
		_, _ = w.Write([]byte(`{"input_tokens": 42}`))
	})

	resp, err := c.CountMessageTokens(context.Background(), gwschema.CountMessageTokensRequest{
		Model:    "claude-sonnet-4-20250514",
		Messages: []gwschema.AnthropicMessage{{Role: "user", Content: content}},
	}, InferenceRequestOptions{})
	if err != nil {
		t.Fatalf("CountMessageTokens() error = %v", err)
	}
	if resp.InputTokens == nil || *resp.InputTokens != 42 {
		t.Fatalf("InputTokens = %v, want 42", resp.InputTokens)
	}

	// Reject empty model / messages before transport.
	if _, err := c.CountMessageTokens(context.Background(), gwschema.CountMessageTokensRequest{}, InferenceRequestOptions{}); err == nil {
		t.Fatal("expected validation error for empty CountMessageTokensRequest")
	}
}

func TestInferenceCreateDecisionsContract(t *testing.T) {
	state, err := gwschema.NewCreateDecisionsRequestStateFromString("User asked to refund order #1234.")
	if err != nil {
		t.Fatal(err)
	}
	instr, err := gwschema.NewDecisionsQuestionInstructionsFromString("Classify the intent.")
	if err != nil {
		t.Fatal(err)
	}

	c := inferenceTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/decisions" {
			t.Errorf("route = %s %s, want POST /decisions", r.Method, r.URL.Path)
		}
		if r.Header.Get("x-portkey-api-key") != "runtime-secret" {
			t.Errorf("missing runtime key")
		}
		if r.Header.Get("Authorization") != "" || r.Header.Get(aisec.HeaderTsgID) != "" {
			t.Error("SCM auth leaked")
		}
		raw, _ := io.ReadAll(r.Body)
		var decoded map[string]any
		if err := json.Unmarshal(raw, &decoded); err != nil {
			t.Fatal(err)
		}
		if decoded["model"] != "gpt-4o-mini" {
			t.Errorf("model = %v", decoded["model"])
		}
		_, _ = w.Write([]byte(`{
			"model": "gpt-4o-mini",
			"provider": "openai",
			"answers": {
				"intent": {
					"type": "choice",
					"choice": "refund",
					"probabilities": {"refund": 0.96, "other": 0.04},
					"confidence": 0.96
				}
			},
			"usage": {"input_tokens": 30, "output_tokens": 8}
		}`))
	})

	resp, err := c.CreateDecisions(context.Background(), gwschema.CreateDecisionsRequest{
		Model: "gpt-4o-mini",
		State: state,
		Questions: map[string]gwschema.DecisionsQuestion{
			"intent": {Type: "choice", Instructions: instr},
		},
	}, InferenceRequestOptions{})
	if err != nil {
		t.Fatalf("CreateDecisions() error = %v", err)
	}
	if resp.Model != "gpt-4o-mini" || resp.Provider == nil || *resp.Provider != "openai" {
		t.Fatalf("unexpected decisions response: %#v", resp)
	}
	ans, ok := resp.Answers["intent"]
	if !ok {
		t.Fatal("missing intent answer")
	}
	choice, err := ans.AsDecisionsAnswerAlternative2()
	if err != nil {
		t.Fatalf("AsDecisionsAnswerAlternative2() error = %v", err)
	}
	if choice.Choice != "refund" || choice.Confidence != 0.96 {
		t.Fatalf("unexpected choice answer: %#v", choice)
	}
}

func TestInferenceMessagesAndDecisionsErrorAndZeroRetryBehavior(t *testing.T) {
	content, _ := gwschema.NewAnthropicMessageContentFromString("ping")
	state, _ := gwschema.NewCreateDecisionsRequestStateFromString("state")
	instr, _ := gwschema.NewDecisionsQuestionInstructionsFromString("rate it")

	t.Run("zero_retries_on_post_503", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attempts.Add(1)
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":{"message":"overloaded"}}`))
		}))
		defer srv.Close()

		c, err := NewInferenceClient(InferenceOpts{Endpoint: srv.URL, APIKey: "runtime-secret", NumRetries: 3})
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.CreateMessage(context.Background(), gwschema.CreateAnthropicMessageRequest{
			Model:     "claude-sonnet-4-20250514",
			MaxTokens: 32,
			Messages:  []gwschema.AnthropicMessage{{Role: "user", Content: content}},
		}, InferenceRequestOptions{})
		if err == nil {
			t.Fatal("expected 503 error")
		}
		var sdkErr *aisec.AISecSDKError
		if !errors.As(err, &sdkErr) || sdkErr.StatusCode != 503 {
			t.Fatalf("got err=%v, want status 503", err)
		}
		if attempts.Load() != 1 {
			t.Fatalf("POST /messages retried: attempts=%d, want 1", attempts.Load())
		}
	})

	t.Run("malformed_and_missing_required_response_rejected", func(t *testing.T) {
		c := inferenceTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/decisions" {
				_, _ = w.Write([]byte(`{"provider":"openai"}`)) // missing required model & answers
				return
			}
			_, _ = w.Write([]byte(`{"broken":`))
		})
		if _, err := c.CountMessageTokens(context.Background(), gwschema.CountMessageTokensRequest{
			Model:    "claude-sonnet-4-20250514",
			Messages: []gwschema.AnthropicMessage{{Role: "user", Content: content}},
		}, InferenceRequestOptions{}); err == nil {
			t.Fatal("expected error for malformed JSON")
		}
		if _, err := c.CreateDecisions(context.Background(), gwschema.CreateDecisionsRequest{
			Model:     "gpt-4o-mini",
			State:     state,
			Questions: map[string]gwschema.DecisionsQuestion{"q": {Type: "score", Instructions: instr}},
		}, InferenceRequestOptions{}); err == nil {
			t.Fatal("expected error for missing required model/answers fields")
		}
	})

	t.Run("redirects_blocked", func(t *testing.T) {
		c := inferenceTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://evil.example/steal", http.StatusFound)
		})
		_, err := c.CountMessageTokens(context.Background(), gwschema.CountMessageTokensRequest{
			Model:    "claude-sonnet-4-20250514",
			Messages: []gwschema.AnthropicMessage{{Role: "user", Content: content}},
		}, InferenceRequestOptions{})
		if err == nil {
			t.Fatal("expected redirect error")
		}
	})
}
