package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"
)

func testSession(t *testing.T) (*Session, string) {
	t.Helper()
	s, err := newSession()
	if err != nil {
		t.Fatal(err)
	}
	return s, s.add("13900000000", "cn_mobile", true, nil)
}
func eventJSON(v any) string {
	b, _ := json.Marshal(v)
	return "event: message\nid: seq\ndata: " + string(b) + "\n\n"
}
func chatDelta(index int, s string) any {
	return map[string]any{"choices": []any{map[string]any{"index": index, "delta": map[string]any{"content": s}}}}
}
func decodedEvents(t *testing.T, s string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, event := range strings.Split(s, "\n\n") {
		var data []string
		for _, l := range strings.Split(event, "\n") {
			if strings.HasPrefix(l, "data:") {
				data = append(data, strings.TrimSpace(strings.TrimPrefix(l, "data:")))
			}
		}
		if len(data) == 0 || strings.Join(data, "\n") == "[DONE]" {
			continue
		}
		var v map[string]any
		if err := json.Unmarshal([]byte(strings.Join(data, "\n")), &v); err != nil {
			t.Fatal(err, event)
		}
		out = append(out, v)
	}
	return out
}
func TestTextRestorerEverySplit(t *testing.T) {
	s, token := testSession(t)
	text := "前" + token + "后 " + token
	for split := 0; split <= len(text); split++ {
		r := s.NewTextRestorer()
		got := r.Push(text[:split]) + r.Push(text[split:]) + r.Flush()
		if got != "前13900000000后 13900000000" {
			t.Fatalf("split %d: %s", split, got)
		}
	}
	r := s.NewTextRestorer()
	if got := r.Push("unknown RDX_") + r.Flush(); got != "unknown RDX_" {
		t.Fatal(got)
	}
}

type byteReader struct{ r io.Reader }

func (r byteReader) Read(p []byte) (int, error) {
	if len(p) > 1 {
		p = p[:1]
	}
	return r.r.Read(p)
}
func TestSSEEveryTokenSplitAndByteTransport(t *testing.T) {
	s, token := testSession(t)
	for split := 0; split <= len(token); split++ {
		input := ": keepalive\r\n\r\n" + eventJSON(chatDelta(0, "前"+token[:split])) + eventJSON(chatDelta(0, token[split:]+"后")) + "data: [DONE]\n\n"
		var out bytes.Buffer
		if err := s.RestoreSSE(t.Context(), ProtocolOpenAIChat, byteReader{strings.NewReader(input)}, &out); err != nil {
			t.Fatal(split, err)
		}
		got := ""
		for _, e := range decodedEvents(t, out.String()) {
			got += e["choices"].([]any)[0].(map[string]any)["delta"].(map[string]any)["content"].(string)
		}
		if got != "前13900000000后" || !strings.Contains(out.String(), "id: seq") || !strings.Contains(out.String(), ": keepalive") {
			t.Fatalf("split %d %s", split, out.String())
		}
	}
}
func TestSSEChannelsDoNotMixAndOrderRemains(t *testing.T) {
	s, token := testSession(t)
	mid := len(token) / 2
	input := eventJSON(chatDelta(0, token[:mid])) + eventJSON(chatDelta(1, token[mid:])) + eventJSON(chatDelta(0, token[mid:])) + "data: [DONE]\n\n"
	var out bytes.Buffer
	if err := s.RestoreSSE(t.Context(), ProtocolOpenAIChat, strings.NewReader(input), &out); err != nil {
		t.Fatal(err)
	}
	texts := map[string]string{}
	events := decodedEvents(t, out.String())
	for _, e := range events {
		c := e["choices"].([]any)[0].(map[string]any)
		k := fmt.Sprint(c["index"])
		texts[k] += c["delta"].(map[string]any)["content"].(string)
	}
	if texts["0"] != "13900000000" || texts["1"] != token[mid:] || fmt.Sprint(events[1]["choices"].([]any)[0].(map[string]any)["index"]) != "1" {
		t.Fatal(texts, out.String())
	}
}
func TestSSEOtherProtocolsAndSnapshots(t *testing.T) {
	s, token := testSession(t)
	for _, p := range []ProtocolID{ProtocolOpenAIResponses, ProtocolAnthropicMessages, ProtocolGoogleGenerateContent} {
		var input string
		for _, part := range []string{token[:8], token[8:]} {
			var event any
			switch p {
			case ProtocolOpenAIResponses:
				event = map[string]any{"type": "response.output_text.delta", "output_index": 0, "content_index": 0, "delta": part}
			case ProtocolAnthropicMessages:
				event = map[string]any{"type": "content_block_delta", "index": 0, "delta": map[string]any{"type": "text_delta", "text": part}}
			case ProtocolGoogleGenerateContent:
				event = map[string]any{"candidates": []any{map[string]any{"index": 0, "content": map[string]any{"parts": []any{map[string]any{"text": part}}}}}}
			}
			input += eventJSON(event)
		}
		var out bytes.Buffer
		if err := s.RestoreSSE(t.Context(), p, strings.NewReader(input), &out); err != nil {
			t.Fatal(p, err)
		}
		if !strings.Contains(out.String(), "13900000000") || strings.Contains(out.String(), token) {
			t.Fatal(p, out.String())
		}
	}
	snapshot := eventJSON(map[string]any{"type": "response.output_text.done", "text": token})
	var out bytes.Buffer
	if err := s.RestoreSSE(t.Context(), ProtocolOpenAIResponses, strings.NewReader(snapshot), &out); err != nil || !strings.Contains(out.String(), "13900000000") {
		t.Fatal(out.String(), err)
	}
}
func TestSSEToolJSONEscapingAcrossEvents(t *testing.T) {
	s, _ := newSession()
	value := "甲\"\\\n乙"
	token := s.add(value, "project", true, nil)
	text := `{"value":"` + token + `"}`
	var input string
	for _, chunk := range []string{text[:13], text[13:24], text[24:]} {
		input += eventJSON(map[string]any{"choices": []any{map[string]any{"index": 0, "delta": map[string]any{"tool_calls": []any{map[string]any{"index": 0, "function": map[string]any{"arguments": chunk}}}}}}})
	}
	var out bytes.Buffer
	if err := s.RestoreSSE(t.Context(), ProtocolOpenAIChat, strings.NewReader(input), &out); err != nil {
		t.Fatal(err)
	}
	var args string
	for _, e := range decodedEvents(t, out.String()) {
		args += e["choices"].([]any)[0].(map[string]any)["delta"].(map[string]any)["tool_calls"].([]any)[0].(map[string]any)["function"].(map[string]any)["arguments"].(string)
	}
	var got map[string]string
	if err := json.Unmarshal([]byte(args), &got); err != nil || got["value"] != value {
		t.Fatal(args, got, err)
	}
}
func TestSSEErrorsAndIncompletePrefix(t *testing.T) {
	s, token := testSession(t)
	input := eventJSON(chatDelta(0, token[:12]))
	var out bytes.Buffer
	if err := s.RestoreSSE(t.Context(), ProtocolOpenAIChat, strings.NewReader(input), &out); err != nil {
		t.Fatal(out.String(), err)
	}
	events := decodedEvents(t, out.String())
	if events[0]["choices"].([]any)[0].(map[string]any)["delta"].(map[string]any)["content"] != token[:12] {
		t.Fatal(out.String())
	}
	for _, input := range []string{"data: {bad}\n\n", "data: " + strings.Repeat("x", (1<<20)+1) + "\n\n"} {
		if err := s.RestoreSSE(t.Context(), ProtocolOpenAIChat, strings.NewReader(input), io.Discard); err == nil {
			t.Fatal("accepted invalid SSE")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.RestoreSSE(ctx, ProtocolOpenAIChat, strings.NewReader(input), io.Discard); err == nil {
		t.Fatal("cancellation")
	}
}

func TestGeminiThoughtAndTextChannelsAreIndependent(t *testing.T) {
	s, token := testSession(t)
	mid := len(token) / 2
	chunk := func(text string, thought bool) string {
		return eventJSON(map[string]any{"candidates": []any{map[string]any{"index": 0, "content": map[string]any{"parts": []any{map[string]any{"text": text, "thought": thought}}}}}})
	}
	input := chunk(token[:mid], true) + chunk(token[mid:], false) + chunk(token[mid:], true)
	var out bytes.Buffer
	if err := s.RestoreSSE(t.Context(), ProtocolGoogleGenerateContent, strings.NewReader(input), &out); err != nil {
		t.Fatal(err)
	}
	parts := map[bool]string{}
	for _, event := range decodedEvents(t, out.String()) {
		p := event["candidates"].([]any)[0].(map[string]any)["content"].(map[string]any)["parts"].([]any)[0].(map[string]any)
		parts[p["thought"].(bool)] += p["text"].(string)
	}
	if parts[true] != "13900000000" || parts[false] != token[mid:] {
		t.Fatal(parts)
	}
}

func TestSSEChannelLimit(t *testing.T) {
	s, token := testSession(t)
	var input strings.Builder
	for i := 0; i < 1025; i++ {
		input.WriteString(eventJSON(chatDelta(i, token)))
	}
	if err := s.RestoreSSE(t.Context(), ProtocolOpenAIChat, strings.NewReader(input.String()), io.Discard); err == nil {
		t.Fatal("unbounded channels")
	}
}
