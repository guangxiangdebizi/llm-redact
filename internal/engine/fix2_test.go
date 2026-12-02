package engine

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestRequestMetadataFieldsNeverRestore(t *testing.T) {
	const original = "li@corp-example.cn"
	for _, tc := range []struct {
		name     string
		protocol ProtocolID
		body     string
		path     string
	}{
		{"chat/user", ProtocolOpenAIChat, `{"user":%s}`, "/user"},
		{"chat/metadata", ProtocolOpenAIChat, `{"metadata":{"contact":%s}}`, "/metadata/contact"},
		{"chat/name", ProtocolOpenAIChat, `{"messages":[{"role":"user","name":%s,"content":"hello"}]}`, "/messages/0/name"},
		{"responses/user", ProtocolOpenAIResponses, `{"user":%s}`, "/user"},
		{"responses/metadata", ProtocolOpenAIResponses, `{"metadata":{"contact":%s}}`, "/metadata/contact"},
		{"responses/safety_identifier", ProtocolOpenAIResponses, `{"safety_identifier":%s}`, "/safety_identifier"},
		{"responses/prompt_cache_key", ProtocolOpenAIResponses, `{"prompt_cache_key":%s}`, "/prompt_cache_key"},
		{"anthropic/metadata.user_id", ProtocolAnthropicMessages, `{"metadata":{"user_id":%s}}`, "/metadata/user_id"},
		{"compact/user", ProtocolOpenAIResponsesCompact, `{"user":%s}`, "/user"},
		{"compact/metadata", ProtocolOpenAIResponsesCompact, `{"metadata":{"contact":%s}}`, "/metadata/contact"},
		{"compact/safety_identifier", ProtocolOpenAIResponsesCompact, `{"safety_identifier":%s}`, "/safety_identifier"},
		{"compact/prompt_cache_key", ProtocolOpenAIResponsesCompact, `{"prompt_cache_key":%s}`, "/prompt_cache_key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, paths := range [][]string{nil, {}, {"/unrelated"}} {
				// Metadata remains restricted even when other restoration is enabled.
				e, err := New(Options{Policy: Policy{Restore: Bool(true), NoRestorePaths: paths,
					Kinds: map[Kind]KindPolicy{"email": {Restore: Bool(true)}}}})
				if err != nil {
					t.Fatal(err)
				}
				// Encoded input must not evade detection or leave escaped originals.
				for _, literal := range []string{`"li@corp-example.cn"`, `"li\u0040corp-example.cn"`} {
					r, err := e.RedactRequest(tc.protocol, []byte(fmt.Sprintf(tc.body, literal)))
					if err != nil || r.Session == nil || r.Decision != Redact || !json.Valid(r.Body) {
						t.Fatal(r, err)
					}
					if len(r.Findings) != 1 || r.Findings[0].Path != tc.path || len(r.Session.Entries) != 1 {
						t.Fatal(r.Findings, r.Session)
					}
					if bytes.Contains(r.Body, []byte(original)) || bytes.Contains(r.Body, []byte("corp-example.cn")) {
						t.Fatal("metadata original reached rewritten body", string(r.Body))
					}
					assertMetadataNotRestored(t, tc.protocol, r.Session, original)
				}
			}
		})
	}
}

func assertMetadataNotRestored(t *testing.T, protocol ProtocolID, session *Session, original string) {
	t.Helper()
	raw, err := MarshalSession(session)
	if err != nil || bytes.Contains(raw, []byte(original)) {
		t.Fatal("mapping retained original", string(raw), err)
	}
	imported, err := ParseSession(raw)
	if err != nil {
		t.Fatal(err)
	}
	if protocol == ProtocolOpenAIResponsesCompact {
		protocol = ProtocolOpenAIResponses
	}
	for _, s := range []*Session{session, imported} {
		for _, entry := range s.Entries {
			if entry.Restore || entry.Value != "" || s.RestoreText(entry.Token) != entry.Token {
				t.Fatal("metadata can be restored", entry)
			}
			var response string
			switch protocol {
			case ProtocolOpenAIResponses:
				response = fmt.Sprintf(`{"output":[{"type":"message","content":[{"type":"output_text","text":%q}]}]}`, entry.Token)
			case ProtocolAnthropicMessages:
				response = fmt.Sprintf(`{"content":[{"type":"text","text":%q}]}`, entry.Token)
			default:
				response = fmt.Sprintf(`{"choices":[{"message":{"content":%q}}]}`, entry.Token)
			}
			restored, err := s.RestoreResponse(protocol, []byte(response))
			if err != nil || string(restored) != response {
				t.Fatal("reply changed", string(restored), err)
			}
			for split := 0; split <= len(entry.Token); split++ {
				r := s.NewTextRestorer()
				if got := r.Push(entry.Token[:split]) + r.Push(entry.Token[split:]) + r.Flush(); got != entry.Token {
					t.Fatal("text reply restored metadata", split, got)
				}
				input := eventJSON(placeholderEvent(protocol, entry.Token[:split])) + eventJSON(placeholderEvent(protocol, entry.Token[split:]))
				var out bytes.Buffer
				if err := s.RestoreSSE(t.Context(), protocol, byteReader{strings.NewReader(input)}, &out); err != nil {
					t.Fatal(err)
				}
				var got strings.Builder
				for _, event := range decodedEvents(t, out.String()) {
					got.WriteString(placeholderEventText(protocol, event))
				}
				if got.String() != entry.Token {
					t.Fatal("SSE reply restored metadata", split, got.String())
				}
			}
		}
	}
}

func TestMetadataSharesStrictestMappingWithContent(t *testing.T) {
	const original = "li@corp-example.cn"
	for _, tc := range []struct {
		protocol ProtocolID
		body     string
		paths    []string
	}{
		{ProtocolOpenAIChat, `{"user":"li@corp-example.cn","metadata":{"a":"li@corp-example.cn","b":"li\u0040corp-example.cn"},"messages":[{"role":"user","name":"li@corp-example.cn","content":"li@corp-example.cn"}]}`,
			[]string{"/user", "/metadata/a", "/metadata/b", "/messages/0/name", "/messages/0/content"}},
		{ProtocolOpenAIResponses, `{"input":"li@corp-example.cn","user":"li@corp-example.cn","metadata":{"a":"li@corp-example.cn"},"safety_identifier":"li@corp-example.cn","prompt_cache_key":"li@corp-example.cn"}`,
			[]string{"/input", "/user", "/metadata/a", "/safety_identifier", "/prompt_cache_key"}},
		{ProtocolAnthropicMessages, `{"metadata":{"user_id":"li@corp-example.cn"},"messages":[{"role":"user","content":"li@corp-example.cn"}]}`,
			[]string{"/metadata/user_id", "/messages/0/content"}},
	} {
		t.Run(string(tc.protocol), func(t *testing.T) {
			e, err := New(Options{})
			if err != nil {
				t.Fatal(err)
			}
			r, err := e.RedactRequest(tc.protocol, []byte(tc.body))
			if err != nil || r.Session == nil || len(r.Session.Entries) != 1 || !json.Valid(r.Body) {
				t.Fatal(r, err)
			}
			_, segments, err := extractDocument(tc.protocol, r.Body, InspectionOptions{})
			if err != nil || len(segments) != len(tc.paths) {
				t.Fatal(segments, err)
			}
			for _, seg := range segments {
				if !slices.Contains(tc.paths, seg.Path) || seg.Value != r.Session.Entries[0].Token {
					t.Fatal("same value got different tokens", seg, r.Session)
				}
			}
			assertMetadataNotRestored(t, tc.protocol, r.Session, original)
		})
	}
	// The new top-level prefixes must not change content-only restoration.
	e, _ := New(Options{})
	r, err := e.RedactRequest(ProtocolOpenAIChat, []byte(`{"user_label":"unused","messages":[{"content":"li@corp-example.cn"}]}`))
	if err != nil || r.Session == nil || r.Session.RestoreText(r.Session.Entries[0].Token) != original {
		t.Fatal(r, err)
	}
}

func TestMetadataExtractionTypeAndProtocolBoundaries(t *testing.T) {
	for _, tc := range []struct {
		protocol ProtocolID
		body     string
		paths    []string
	}{
		{ProtocolOpenAIChat, `{"user":123,"metadata":{"a/b~c":"READ","number":13900000000,"nested":{"x":"NEVER"},"array":["NEVER"],"null":null,"flag":true},"messages":[{"name":123},{"name":{"x":"NEVER"}}]}`, []string{"/metadata/a~1b~0c"}},
		{ProtocolOpenAIResponses, `{"user":["NEVER"],"metadata":{"a/b~c":"READ","number":13900000000,"nested":{"x":"NEVER"},"array":["NEVER"]},"safety_identifier":{},"prompt_cache_key":false}`, []string{"/metadata/a~1b~0c"}},
		{ProtocolAnthropicMessages, `{"metadata":{"user_id":"READ","other":"NEVER","nested":{"user_id":"NEVER"}},"user":"NEVER","safety_identifier":"NEVER"}`, []string{"/metadata/user_id"}},
		{ProtocolAnthropicMessages, `{"metadata":{"user_id":{"nested":"NEVER"}}}`, []string{}},
		{ProtocolGoogleGenerateContent, `{"user":"NEVER","metadata":{"user_id":"NEVER"},"safety_identifier":"NEVER","prompt_cache_key":"NEVER"}`, []string{}},
	} {
		t.Run(string(tc.protocol)+tc.body, func(t *testing.T) {
			got := extractedPaths(t, tc.protocol, tc.body, InspectionOptions{})
			if !slices.Equal(got, tc.paths) {
				t.Fatal(got, tc.paths)
			}
		})
	}
	e, _ := New(Options{})
	for _, p := range []ProtocolID{ProtocolOpenAIChat, ProtocolOpenAIResponses} {
		r, err := e.RedactRequest(p, []byte(`{"metad\u0061ta":{"a/b~c":"li\u0040corp-example.cn"}}`))
		if err != nil || r.Session == nil || !json.Valid(r.Body) || r.Findings[0].Path != "/metadata/a~1b~0c" {
			t.Fatal(r, err)
		}
		assertMetadataNotRestored(t, p, r.Session, "li@corp-example.cn")
	}
}

func TestMetadataEchoesAndUnmatchedValues(t *testing.T) {
	e, _ := New(Options{})
	request := `{"user":"li@corp-example.cn","metadata":{"contact":"li@corp-example.cn"},"safety_identifier":"li@corp-example.cn","prompt_cache_key":"li@corp-example.cn"}`
	r, err := e.RedactRequest(ProtocolOpenAIResponses, []byte(request))
	if err != nil || r.Session == nil {
		t.Fatal(r, err)
	}
	for _, s := range []string{string(r.Body), `{"type":"response.created","response":` + string(r.Body) + `}`, `{"type":"response.completed","response":` + string(r.Body) + `}`} {
		got, err := r.Session.RestoreResponse(ProtocolOpenAIResponses, []byte(s))
		if err != nil || string(got) != s {
			t.Fatal(string(got), err)
		}
		input := "data: " + s + "\n\n"
		var out bytes.Buffer
		if err := r.Session.RestoreSSE(t.Context(), ProtocolOpenAIResponses, byteReader{strings.NewReader(input)}, &out); err != nil || out.String() != input {
			t.Fatal(out.String(), err)
		}
	}
	for _, body := range []string{`{"user":"","metadata":{"env":"prod"},"messages":[{"content":"prod"}]}`, `{"user":"ordinary text","metadata":null}`} {
		r, err := e.RedactRequest(ProtocolOpenAIChat, []byte(body))
		if err != nil || r.Session != nil || string(r.Body) != body {
			t.Fatal(r, err)
		}
	}
	for _, body := range []string{`{"user":"a@b.cn","user":"c@d.cn"}`, `{"user":"a@b.cn","\u0075ser":"c@d.cn"}`} {
		if _, err := e.RedactRequest(ProtocolOpenAIChat, []byte(body)); err == nil {
			t.Fatal("duplicate metadata keys accepted", body)
		}
	}
}

func FuzzMetadataNeverRestore(f *testing.F) {
	for _, text := range []string{"li@corp-example.cn", "13900000000", "ordinary text", `redis://:${REDIS_PASS}@cache.lan`, "甲\"\\\n乙"} {
		f.Add(text)
	}
	e, _ := New(Options{Policy: Policy{Restore: Bool(true)}})
	f.Fuzz(func(t *testing.T, text string) {
		if !utf8.ValidString(text) || len(text) > 2048 {
			t.Skip()
		}
		body, err := json.Marshal(map[string]any{
			"user": text, "metadata": map[string]string{"contact": text},
			"messages": []any{map[string]string{"role": "user", "name": text, "content": text}},
		})
		if err != nil {
			t.Fatal(err)
		}
		r, err := e.RedactRequest(ProtocolOpenAIChat, body)
		if err != nil || !json.Valid(r.Body) {
			t.Fatal(r, err)
		}
		if r.Session != nil {
			for _, entry := range r.Session.Entries {
				if entry.Restore || entry.Value != "" || r.Session.RestoreText(entry.Token) != entry.Token {
					t.Fatal("metadata became restorable", entry)
				}
			}
		}
	})
}

func TestEmailExcludesURLUserinfoAndTemplates(t *testing.T) {
	e, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{
		`redis://:${REDIS_PASS}@cache.lan`, `redis://:{{REDIS_PASS}}@cache.lan`,
		`redis://user@cache.lan`, `redis://user:password@cache.lan:6379`,
		`redis://:p,ss@cache.lan`, `redis://:p;ss@cache.lan`,
		`(redis://user@cache.lan)`, `[redis://user@cache.lan]`, `redis://user@cache.lan!`,
		`custom+db://user@example.com:pass@cache.lan/path`,
		`custom+db://user:p@ss@cache.lan`, `${contact@example.com}`, `{{contact@example.com}}`,
		`${REDIS_PASS}@cache.lan`, `{{REDIS_PASS}}@cache.lan`,
	} {
		t.Run(text, func(t *testing.T) {
			for _, f := range candidates(t, text, "email") {
				t.Fatal("non-email context emitted email candidate", text, f)
			}
		})
	}
	for _, text := range []string{
		`a@b.cn`, `redis://:pass@cache.lan a@b.cn`, `a@b.cn redis://:pass@cache.lan`,
		`redis://:pass@cache.lan/a@b.cn`, `redis://:pass@cache.lan?q=a@b.cn`,
		`redis://:pass@cache.lan#a@b.cn`, `redis://cache.lan/a@b.cn`,
		`${PASS} a@b.cn`, `{{PASS}} a@b.cn`, `"redis://:pass@cache.lan", "a@b.cn"`,
		`redis://:${REDIS_PASS}@cache.lan,a@b.cn`, `redis://:${REDIS_PASS}@cache.lan;owner=a@b.cn`,
		`redis://:${REDIS_PASS}@cache.lan，负责人a@b.cn`,
	} {
		t.Run(text, func(t *testing.T) {
			fs := candidates(t, text, "email")
			if len(fs) != 1 || !strings.HasSuffix(text[fs[0].Start:fs[0].End], "a@b.cn") {
				t.Fatal("real address lost", text, fs)
			}
		})
	}
	for _, pass := range []string{"${REDIS_PASS}", "{{REDIS_PASS}}"} {
		r, err := e.DryRunText(t.Context(), "redis://:"+pass+"@cache.lan")
		if err != nil || !strings.Contains(string(r.Body), pass) || strings.Contains(string(r.Body), "cache.lan") {
			t.Fatal("template changed or hostname unprotected", string(r.Body), err)
		}
		for _, f := range r.Findings {
			if f.Kind == "email" || f.Rule == "url_password" {
				t.Fatal("template falsely reported", f)
			}
		}
	}
	custom, err := New(Options{Policy: Policy{Detectors: map[string]bool{"builtin": false}}, Regex: []RegexRule{{ID: "email", Kind: "email", Pattern: `REDIS_PASS`}}})
	if err != nil {
		t.Fatal(err)
	}
	fs, err := custom.Scan(`redis://:${REDIS_PASS}@cache.lan`)
	if err != nil || len(fs) != 2 || fs[0].Detector != "email" || fs[0].Action != Redact {
		t.Fatal("custom email rule was filtered", fs, err)
	}
	r, err := e.RedactRequest(ProtocolOpenAIChat, []byte(`{"messages":[{"content":"redis://:\u0024{REDIS_PASS}\u0040cache.lan"}]}`))
	if err != nil || !json.Valid(r.Body) {
		t.Fatal(r, err)
	}
	for _, f := range r.Findings {
		if f.Kind == "email" || f.Rule == "url_password" {
			t.Fatal("escaped template falsely reported", f)
		}
	}
}
