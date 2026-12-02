package engine

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"
)

func FuzzRequestTextRoundTrip(f *testing.F) {
	for _, s := range []string{"前13900000000后", "+86 139-0000-0000", fullwidth("13900000000"), "[unknown]", "api_key=your_api_key_here", "abc\x00def"} {
		f.Add(s)
	}
	e, _ := New(Options{})
	f.Fuzz(func(t *testing.T, s string) {
		if !utf8.ValidString(s) || len(s) > 4096 {
			t.Skip()
		}
		r, err := e.DryRunText(t.Context(), s)
		if err != nil {
			t.Fatal(err)
		}
		if !utf8.Valid(r.Body) {
			t.Fatal("invalid rewritten UTF-8")
		}
		if r.Session != nil {
			for _, entry := range r.Session.Entries {
				if !entry.Restore {
					return
				}
			}
			if got := r.Session.RestoreText(string(r.Body)); got != s {
				t.Fatalf("round trip %q != %q", got, s)
			}
		}
	})
}
func FuzzSSEChunkBoundaries(f *testing.F) {
	for _, width := range []uint8{1, 2, 3, 7, 31, 255} {
		for shape := range placeholderCases {
			f.Add(width, uint8(shape))
		}
	}
	f.Fuzz(func(t *testing.T, width, shape uint8) {
		tc := placeholderCases[int(shape)%len(placeholderCases)]
		session, _ := newSession()
		token := session.addStyled(tc.value, tc.kind, true, tc.value, tc.style, tc.secret)
		text := "前" + token + "后"
		n := int(width) + 1
		var input string
		for offset := 0; offset < len(text); {
			end := min(len(text), offset+n)
			for end < len(text) && !utf8.RuneStart(text[end]) {
				end++
			}
			input += eventJSON(chatDelta(0, text[offset:end]))
			offset = end
		}
		var out bytes.Buffer
		if err := session.RestoreSSE(t.Context(), ProtocolOpenAIChat, strings.NewReader(input), &out); err != nil {
			t.Fatal(err)
		}
		var got string
		for _, e := range decodedEvents(t, out.String()) {
			got += e["choices"].([]any)[0].(map[string]any)["delta"].(map[string]any)["content"].(string)
		}
		if got != "前"+tc.value+"后" {
			t.Fatal(got)
		}
	})
}

func FuzzSemanticJSONRoundTrip(f *testing.F) {
	for _, text := range []string{"a@b.cn", "13900000000", "192.0.2.9", "2001:db8::9", "https://service.example.com/path", "redis://:Pa55w0rd@cache.lan", "甲\"\\\n乙", `{"phone":13900000000}`} {
		f.Add(text)
	}
	e, _ := New(Options{Policy: Policy{Restore: Bool(true)}})
	f.Fuzz(func(t *testing.T, text string) {
		if !utf8.ValidString(text) || len(text) > 4096 {
			t.Skip()
		}
		body, _ := json.Marshal(map[string]any{"messages": []any{map[string]string{"content": text}}})
		r, err := e.RedactRequest(ProtocolOpenAIChat, body)
		if err != nil || !json.Valid(r.Body) {
			t.Fatal(string(r.Body), err)
		}
		var request struct{ Messages []struct{ Content string } }
		if err := json.Unmarshal(r.Body, &request); err != nil {
			t.Fatal(err)
		}
		if r.Session == nil {
			return
		}
		response, _ := json.Marshal(chatDelta(0, request.Messages[0].Content))
		restored, err := r.Session.RestoreResponse(ProtocolOpenAIChat, response)
		var event map[string]any
		if err != nil || json.Unmarshal(restored, &event) != nil || placeholderEventText(ProtocolOpenAIChat, event) != text {
			t.Fatalf("round trip %q: %s (%v)", text, restored, err)
		}
	})
}
