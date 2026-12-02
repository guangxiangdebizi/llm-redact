package engine

import (
	"bytes"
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
		f.Add(width)
	}
	f.Fuzz(func(t *testing.T, width uint8) {
		session, token := testSession(t)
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
		if got != "前13900000000后" {
			t.Fatal(got)
		}
	})
}
