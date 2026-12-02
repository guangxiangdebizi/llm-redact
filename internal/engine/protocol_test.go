package engine

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestProtocolExtractionWhitelistsAndRoundTrip(t *testing.T) {
	for _, tt := range []struct {
		p              ProtocolID
		body, response string
	}{
		{ProtocolOpenAIChat, ` { "model":"13900000000", "extra":13900000000, "messages":[{"role":"user","content":[{"type":"text","text":"13900000000"},{"type":"image_url","image_url":{"url":"13900000000"}}]}] } `, `{"id":"13900000000","choices":[{"message":{"role":"assistant","content":"TOKEN"}}]}`},
		{ProtocolOpenAIResponses, `{"model":"13900000000","instructions":"13900000000","input":[{"type":"function_call","name":"13900000000","call_id":"13900000000","arguments":"{\"phone\":13900000000}"},{"type":"item_reference","id":"13900000000"},{"type":"message","role":"user","content":[{"type":"input_text","text":"13900000000"},{"type":"input_image","image_url":"13900000000"}]}]}`, `{"id":"13900000000","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"TOKEN"}]}]}`},
		{ProtocolAnthropicMessages, `{"model":"13900000000","system":"13900000000","messages":[{"role":"assistant","content":[{"type":"thinking","thinking":"13900000000","signature":"signed"},{"type":"text","text":"13900000000"},{"type":"tool_use","id":"13900000000","name":"13900000000","input":{"phone":13900000000}}]}]}`, `{"id":"13900000000","content":[{"type":"text","text":"TOKEN"},{"type":"thinking","thinking":"TOKEN","signature":"signed"}]}`},
		{ProtocolGoogleGenerateContent, `{"system_instruction":{"parts":[{"text":"13900000000"}]},"contents":[{"role":"user","parts":[{"text":"13900000000"},{"inlineData":{"mimeType":"image/png","data":"13900000000"}},{"functionResponse":{"name":"13900000000","response":{"phone":13900000000}}}]}]}`, `{"candidates":[{"content":{"role":"model","parts":[{"text":"TOKEN"},{"inlineData":{"mimeType":"image/png","data":"13900000000"}}]}}]}`},
	} {
		t.Run(string(tt.p), func(t *testing.T) {
			e, _ := New(Options{})
			r, err := e.RedactRequest(tt.p, []byte(tt.body))
			if err != nil || r.Decision != Redact || len(r.Session.Entries) == 0 {
				t.Fatal(r, err)
			}
			if !json.Valid(r.Body) {
				t.Fatal(string(r.Body))
			}
			for _, f := range r.Findings {
				if strings.Contains(f.Path, "signature") || strings.HasSuffix(f.Path, "/id") || strings.HasSuffix(f.Path, "/model") || strings.Contains(f.Path, "image_url") {
					t.Fatal("protocol identity was extracted", f)
				}
			}
			token := r.Session.Entries[0].Token
			response := strings.ReplaceAll(tt.response, "TOKEN", token)
			raw, err := r.Session.RestoreResponse(tt.p, []byte(response))
			if err != nil || !strings.Contains(string(raw), "13900000000") {
				t.Fatal(string(raw), err)
			}
			if tt.p == ProtocolAnthropicMessages && !strings.Contains(string(raw), `"thinking":"`+token+`"`) {
				t.Fatal("signed thinking changed", string(raw))
			}
		})
	}
}
func TestJSONPreservesUntouchedBytesAndRejectsUnsafe(t *testing.T) {
	e, _ := New(Options{})
	body := ` { "big":123456789012345678901234567890, "messages" : [ {"content":"13900000000","role":"user"} ], "esc":"\u0061" } `
	r, err := e.RedactRequest(ProtocolOpenAIChat, []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	tokenJSON, _ := json.Marshal(r.Session.Entries[0].Token)
	if strings.Replace(string(r.Body), string(tokenJSON), `"13900000000"`, 1) != body {
		t.Fatal("unrelated bytes changed", string(r.Body))
	}
	for _, body := range []string{`{"messages":[],"messages":[]}`, `{"messages":[],"m\u0065ssages":[]}`, `[]`, `null`, `{"messages":[}`, "{\"bad\":\"\xff\"}"} {
		if _, err := e.RedactRequest(ProtocolOpenAIChat, []byte(body)); err == nil {
			t.Fatal(body)
		}
	}
	if _, err := e.RedactRequest("unsupported", []byte(`{}`)); err == nil {
		t.Fatal("unsupported protocol")
	}
}
func TestNestedJSONRestorationEscapesOriginal(t *testing.T) {
	session, _ := newSession()
	value := "甲\"\\\n乙"
	token := session.add(value, "project", true, nil)
	inner, _ := json.Marshal(map[string]string{"value": token})
	body, _ := json.Marshal(map[string]any{"choices": []any{map[string]any{"message": map[string]any{"tool_calls": []any{map[string]any{"function": map[string]any{"arguments": string(inner)}}}}}}})
	raw, err := session.RestoreResponse(ProtocolOpenAIChat, body)
	if err != nil {
		t.Fatal(err)
	}
	var outer map[string]any
	if err = json.Unmarshal(raw, &outer); err != nil {
		t.Fatal(err)
	}
	args := outer["choices"].([]any)[0].(map[string]any)["message"].(map[string]any)["tool_calls"].([]any)[0].(map[string]any)["function"].(map[string]any)["arguments"].(string)
	var got map[string]string
	if err = json.Unmarshal([]byte(args), &got); err != nil || got["value"] != value {
		t.Fatal(args, got, err)
	}
}
