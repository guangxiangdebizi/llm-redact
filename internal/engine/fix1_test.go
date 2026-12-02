package engine

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

func TestAllKindDefaultsAndRestore(t *testing.T) {
	e, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range Kinds() {
		enabled, action, restore, _ := e.kindPolicy(kind.ID)
		if !kind.Enabled || !enabled || action != Redact || restore != (kind.Group != "credential" && kind.ID != "ip_address") {
			t.Fatal(kind, enabled, action, restore)
		}
	}
	for kind, text := range map[Kind]string{
		"email": "a@b.cn", "phone": "+1 202 555 0198", "cn_mobile": "13900000000",
		"landline": "(0571)00001234", "cn_id_card": "11010119900307451X", "cn_uscc": uscc("91990000A12345678"),
		"payment_card": "4111111111111111", "account": "account number: 000012345678",
		"common_secret": "api_key=" + generatedSecret, "ip_address": "192.0.2.8", "url": "https://service.example.com/path",
		"internal_domain": "cache.lan",
	} {
		t.Run(string(kind), func(t *testing.T) {
			fs, err := e.Scan(text)
			found := false
			for _, f := range fs {
				found = found || f.Kind == kind && f.Action == Redact && f.Suppression == ""
			}
			if err != nil || !found {
				t.Fatal(fs, err)
			}
		})
	}
	// Preset NER kinds are enabled, but still need a detector to emit them.
	for _, kind := range []Kind{"private_person", "private_address", "private_date"} {
		e, err := New(Options{Detectors: []Registration{{"ner", DetectorFunc(func(context.Context, []Segment) ([]Finding, error) {
			return []Finding{{Segment: 0, Start: 0, End: 3, Kind: kind, Confidence: 1}}, nil
		})}}})
		if err != nil {
			t.Fatal(err)
		}
		r, err := e.DryRunText(t.Context(), "abc")
		if err != nil || r.Decision != Redact || !r.Session.Entries[0].Restore {
			t.Fatal(r, err)
		}
	}
}

func TestURLPasswordsWithoutEntropyGate(t *testing.T) {
	e, _ := New(Options{})
	for _, pass := range []string{"a", "password", "Pa55w0rd", "your_api_key_here", "test", "aaaa", "xY", "x*x", "p%40ss", "%ZZ", "中文", "p@ss", "prefix${PASS}", "${PASS}suffix", "${PASS}extra}"} {
		for _, user := range []string{"", "user"} {
			text := "custom+db://" + user + ":" + pass + "@cache.lan:6379/path"
			fs, err := e.Scan(text)
			found := false
			for _, f := range fs {
				if f.Rule == "url_password" {
					found = true
					if f.Kind != "common_secret" || f.Action != Redact || text[f.Start:f.End] != pass {
						t.Fatal(text, f)
					}
				}
				if f.Kind == "email" && f.Suppression != "overlapped_by:common_secret" {
					t.Fatal("URL userinfo misclassified as active email", text, f)
				}
			}
			if err != nil || !found {
				t.Fatal(text, fs, err)
			}
		}
	}
	for _, pass := range []string{"${PASS}", "{{PASS}}", "<PASS>", "%PASS%", "*", "****", "x", "xxx", "XxX", "%24%7BPASS%7D", "%3CPASS%3E"} {
		for _, f := range candidates(t, "redis://:"+pass+"@db.example.com", "common_secret") {
			if f.Rule == "url_password" {
				t.Fatal("template treated as password", pass, f)
			}
		}
	}
	for _, text := range []string{"redis://:Pa55w0rd@cache.lan:6379", "https://user:short@host.example/path", "https://:p%40ss@host.example/path?email=a@b.cn"} {
		r, err := e.DryRunText(t.Context(), text)
		if err != nil || r.Session == nil {
			t.Fatal(r, err)
		}
		found := false
		for _, entry := range r.Session.Entries {
			if entry.Kind == "common_secret" {
				found = true
				if entry.Restore || entry.Value != "" || !strings.HasPrefix(entry.Token, "<SECRET_") {
					t.Fatal(entry)
				}
			}
		}
		if !found || strings.Contains(string(r.Body), "Pa55w0rd") || strings.Contains(r.Session.RestoreText(string(r.Body)), "short") {
			t.Fatal(r)
		}
	}
}

func TestExactOverlapPriorityAndReport(t *testing.T) {
	kinds := []Kind{"cn_id_card", "cn_uscc", "payment_card", "cn_mobile", "landline", "email"}
	for start := range kinds {
		for _, reverse := range []bool{false, true} {
			var hits []Finding
			for i := len(kinds) - 1; i >= start; i-- {
				hits = append(hits, Finding{Segment: 0, Start: 0, End: 6, Kind: kinds[i], Confidence: 1})
			}
			if reverse {
				for i, j := 0, len(hits)-1; i < j; i, j = i+1, j-1 {
					hits[i], hits[j] = hits[j], hits[i]
				}
			}
			e, _ := New(Options{Detectors: []Registration{{"overlap", DetectorFunc(func(context.Context, []Segment) ([]Finding, error) { return hits, nil })}}})
			r, err := e.DryRunText(t.Context(), "abcdef")
			if err != nil || len(r.Findings) != len(hits) || len(r.Session.Entries) != 1 || r.Session.Entries[0].Kind != kinds[start] {
				t.Fatal(r, err)
			}
			for _, f := range r.Findings {
				if f.Kind == kinds[start] {
					if f.Suppression != "" || f.Action != Redact {
						t.Fatal(f)
					}
				} else if f.Suppression != "overlapped_by:"+string(kinds[start]) || f.Action != Allow || f.WouldAction != Redact {
					t.Fatal(f)
				}
			}
		}
	}
	e, _ := New(Options{})
	fs, _ := e.Scan("11010119900307451X")
	if len(fs) != 2 || fs[0].Kind != "cn_id_card" || fs[0].Action != Redact || fs[1].Suppression != "overlapped_by:cn_id_card" {
		t.Fatal(fs)
	}
}

func TestOverlapKeepsStrictestSecurityPolicy(t *testing.T) {
	for _, block := range []bool{false, true} {
		action := Redact
		if block {
			action = Block
		}
		e, _ := New(Options{Detectors: []Registration{{"both", DetectorFunc(func(context.Context, []Segment) ([]Finding, error) {
			return []Finding{{Segment: 0, Start: 0, End: 6, Kind: "cn_id_card", Confidence: 1}, {Segment: 0, Start: 0, End: 6, Kind: "common_secret", Confidence: 1, Action: action}}, nil
		})}}})
		r, err := e.DryRunText(t.Context(), "abcdef")
		if block {
			if err != ErrBlocked || r.Decision != Block {
				t.Fatal(r, err)
			}
		} else if err != nil || r.Session.Entries[0].Restore || !strings.HasPrefix(string(r.Body), "<SECRET_") {
			t.Fatal(r, err)
		}
	}
}

func TestEmptyArraysAndDisabledEngine(t *testing.T) {
	for _, p := range []Policy{{}, {Enabled: Bool(false)}} {
		e, _ := New(Options{Policy: p})
		fs, err := e.Scan("nothing sensitive")
		raw, _ := json.Marshal(fs)
		if err != nil || string(raw) != "[]" {
			t.Fatal(string(raw), err)
		}
		r, err := e.DryRunText(t.Context(), "nothing sensitive")
		raw, _ = json.Marshal(r)
		if err != nil || !bytes.Contains(raw, []byte(`"findings":[]`)) {
			t.Fatal(string(raw), err)
		}
	}
	raw, _ := MarshalSession(&Session{Version: 2})
	if !bytes.Contains(raw, []byte(`"entries": []`)) {
		t.Fatal(string(raw))
	}
}

func TestHMACDedupCollisionAndSessionIsolation(t *testing.T) {
	s, _ := newSession()
	// Independently compute the first HMAC candidate from the frozen key.
	m := hmac.New(sha256.New, s.key[:])
	m.Write([]byte("llm-redact/v2\x00"))
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], 0)
	m.Write(counter[:])
	m.Write([]byte("13900000000"))
	first := placeholder("cn_mobile", "13900000000", m.Sum(nil), "token", false)
	token := s.add("13900000000", "cn_mobile", true, []byte("literal "+first))
	if token == first || !semanticTokenPattern.MatchString(token) {
		t.Fatal(token, first)
	}
	if same := s.add("13900000000", "cn_mobile", true, nil); same != token || len(s.Entries) != 1 {
		t.Fatal(same, token, s.Entries)
	}
	other, _ := newSession()
	if other.add("13900000000", "cn_mobile", true, nil) == token {
		t.Fatal("cross-session token reuse")
	}
	// Original JSON escaped literals must participate in collision checking.
	escaped := strings.ReplaceAll(first, "<", `\u003c`)
	decoded := collisionText(`{"key":"`+escaped+`","count":42}`, 0)
	if !strings.Contains(decoded, first) || collisionText("42", 0) != "42" {
		t.Fatal(decoded)
	}
	s, _ = newSession()
	var allIPv4 strings.Builder
	for _, prefix := range []string{"192.0.2.", "198.51.100.", "203.0.113."} {
		for last := 1; last <= 254; last++ {
			fmt.Fprintf(&allIPv4, "%s%d ", prefix, last)
		}
	}
	token = s.addStyled("198.51.100.9", "ip_address", false, allIPv4.String(), "natural", false)
	if !strings.HasPrefix(token, "<PRIVATE_IP_ADDRESS_") {
		t.Fatal("finite IP space did not fall back", token)
	}
}

func TestSameValueStrictestRestoreAndSecretShape(t *testing.T) {
	for _, restrictedFirst := range []bool{false, true} {
		paths := []string{"/messages/0/content"}
		if restrictedFirst {
			paths[0] = "/messages/1/content"
		}
		e, _ := New(Options{Policy: Policy{NoRestorePaths: paths}})
		body := []byte(`{"messages":[{"content":"13900000000"},{"content":"13900000000"}]}`)
		r, err := e.RedactRequest(ProtocolOpenAIChat, body)
		if err != nil || len(r.Session.Entries) != 1 || r.Session.Entries[0].Restore || r.Session.Entries[0].Value != "" {
			t.Fatal(r, err)
		}
		if r.Session.key != [32]byte{} || r.Session.byValue != nil {
			t.Fatal("generation secrets retained")
		}
	}
	e, _ := New(Options{Detectors: []Registration{{"two", DetectorFunc(func(context.Context, []Segment) ([]Finding, error) {
		return []Finding{{Segment: 0, Start: 0, End: 3, Kind: "project", Confidence: 1}, {Segment: 0, Start: 4, End: 7, Kind: "common_secret", Confidence: 1}}, nil
	})}}})
	r, err := e.DryRunText(t.Context(), "abc abc")
	if err != nil || len(r.Session.Entries) != 1 || r.Session.Entries[0].Restore || !strings.HasPrefix(string(r.Body), "<SECRET_") {
		t.Fatal(r, err)
	}
}

func TestPlaceholderStylePolicy(t *testing.T) {
	p := MergePolicies(Policy{Style: "token", Kinds: map[Kind]KindPolicy{"email": {Style: "token"}}}, Policy{Style: "natural", Kinds: map[Kind]KindPolicy{"email": {Style: "natural"}}})
	if p.Style != "natural" || p.Kinds["email"].Style != "natural" {
		t.Fatal(p)
	}
	for _, policy := range []Policy{{Style: "invalid"}, {Kinds: map[Kind]KindPolicy{"email": {Style: "invalid"}}}} {
		if _, err := New(Options{Policy: policy}); err == nil {
			t.Fatal("accepted invalid style")
		}
	}
	e, _ := New(Options{Policy: Policy{Style: "token"}})
	r, err := e.DryRunText(t.Context(), "a@b.cn")
	if err != nil || !strings.HasPrefix(string(r.Body), "<PRIVATE_EMAIL_") {
		t.Fatal(r, err)
	}
}

type placeholderCase struct {
	kind         Kind
	value, style string
	secret       bool
}

var placeholderCases = []placeholderCase{
	{"cn_mobile", "13900000000", "token", false},
	{"email", "a@b.cn", "natural", false},
	{"url", "https://service.example.com/path", "natural", false},
	{"ip_address", "192.0.2.9", "natural", false},
	{"ip_address", "2001:db8::9", "natural", false},
	{"common_secret", generatedSecret, "token", true},
	{"email", "a@b.cn", "token", false},
	{"project", "甲\"\\\n乙", "token", false},
}

func TestAllPlaceholderShapesJSONTextAndSSEEverySplit(t *testing.T) {
	for _, tc := range placeholderCases {
		t.Run(string(tc.kind)+tc.style+tc.value, func(t *testing.T) {
			s, _ := newSession()
			token := s.addStyled(tc.value, tc.kind, true, tc.value, tc.style, tc.secret)
			if !validToken(token, 2) || strings.Contains(tc.value, token) {
				t.Fatal(token)
			}
			if tc.kind == "ip_address" {
				address, err := netip.ParseAddr(token)
				if err != nil || address.Is6() != strings.Contains(tc.value, ":") {
					t.Fatal(token, err)
				}
			}
			raw, _ := MarshalSession(s)
			parsed, err := ParseSession(raw)
			if err != nil {
				t.Fatal(string(raw), err)
			}
			s = parsed
			for split := 0; split <= len(token); split++ {
				r := s.NewTextRestorer()
				if got := r.Push("前"+token[:split]) + r.Push(token[split:]+"后") + r.Flush(); got != "前"+tc.value+"后" {
					t.Fatal(split, got)
				}
			}
			for _, p := range []ProtocolID{ProtocolOpenAIChat, ProtocolOpenAIResponses, ProtocolAnthropicMessages, ProtocolGoogleGenerateContent} {
				for split := 0; split <= len(token); split++ {
					var input string
					for _, part := range []string{token[:split], token[split:]} {
						input += eventJSON(placeholderEvent(p, part))
					}
					var out bytes.Buffer
					if err := s.RestoreSSE(t.Context(), p, byteReader{strings.NewReader(input)}, &out); err != nil {
						t.Fatal(p, split, err)
					}
					got := ""
					for _, event := range decodedEvents(t, out.String()) {
						got += placeholderEventText(p, event)
					}
					if got != tc.value {
						t.Fatal(p, split, got)
					}
				}
				response, _ := json.Marshal(placeholderEvent(p, token))
				restored, err := s.RestoreResponse(p, response)
				var event map[string]any
				if err != nil || json.Unmarshal(restored, &event) != nil || placeholderEventText(p, event) != tc.value {
					t.Fatal(p, string(restored), err)
				}
			}
		})
	}
}

func placeholderEvent(p ProtocolID, text string) any {
	switch p {
	case ProtocolOpenAIResponses:
		return map[string]any{"type": "response.output_text.delta", "output_index": 0, "content_index": 0, "delta": text}
	case ProtocolAnthropicMessages:
		return map[string]any{"type": "content_block_delta", "index": 0, "delta": map[string]any{"type": "text_delta", "text": text}}
	case ProtocolGoogleGenerateContent:
		return map[string]any{"candidates": []any{map[string]any{"index": 0, "content": map[string]any{"parts": []any{map[string]any{"text": text}}}}}}
	}
	return chatDelta(0, text)
}

func placeholderEventText(p ProtocolID, event map[string]any) string {
	switch p {
	case ProtocolOpenAIResponses:
		return event["delta"].(string)
	case ProtocolAnthropicMessages:
		return event["delta"].(map[string]any)["text"].(string)
	case ProtocolGoogleGenerateContent:
		return event["candidates"].([]any)[0].(map[string]any)["content"].(map[string]any)["parts"].([]any)[0].(map[string]any)["text"].(string)
	}
	return event["choices"].([]any)[0].(map[string]any)["delta"].(map[string]any)["content"].(string)
}

func TestSessionVersionCompatibilityAndRejectInvalidMaps(t *testing.T) {
	legacy := `{"version":1,"entries":[{"token":"RDX_0123456789abcdef0123456789abcdef_0_END","value":"original","kind":"project","restore":true}]}`
	s, err := ParseSession([]byte(legacy))
	if err != nil || s.RestoreText(s.Entries[0].Token) != "original" {
		t.Fatal(s, err)
	}
	for _, token := range []string{"<PRIVATE_PROJECT_0123456789abcdef>", "<SECRET_0123456789abcdef>", "redacted-0123456789ab@private.invalid", "https://private.invalid/r/0123456789abcdef", "192.0.2.8", "2001:db8::8"} {
		if !validToken(token, 2) {
			t.Fatal(token)
		}
	}
	for _, token := range []string{"<PRIVATE_PROJECT_abc>", "<PRIVATE_PROJECT_0123456789abcdeg>", "redacted-0123456789ab@other.invalid", "https://other.invalid/r/0123456789abcdef", "127.0.0.1", "2001:db9::8", "RDX_0123456789abcdef0123456789abcdef_0_END"} {
		raw, _ := MarshalSession(&Session{Version: 2, Entries: []Entry{{Token: token, Kind: "project", Restore: true}}})
		if _, err := ParseSession(raw); err == nil {
			t.Fatal("accepted token", token)
		}
	}
	for _, entries := range [][]Entry{
		{{Token: "192.0.2.1", Kind: "ip_address"}, {Token: "192.0.2.10", Kind: "ip_address"}},
		{{Token: "<SECRET_0123456789abcdef>", Value: "secret", Kind: "common_secret", Restore: false}},
		{{Token: "192.0.2.1", Kind: "ip_address"}, {Token: "192.0.2.1", Kind: "ip_address"}},
	} {
		raw, _ := MarshalSession(&Session{Version: 2, Entries: entries})
		if _, err := ParseSession(raw); err == nil {
			t.Fatal("accepted unsafe mapping", string(raw))
		}
	}
}
