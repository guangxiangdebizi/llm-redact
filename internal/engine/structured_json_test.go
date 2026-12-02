// SPDX-License-Identifier: Apache-2.0
// Derived from AstrLink; see docs/PROVENANCE.md. Modified for this library.
package engine

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestScanStructuredJSONLiterals(t *testing.T) {
	const value = ` {"k\u00e9y": [-1.5e3, "a\"b", true, null], "x":""} `
	scanned := scanStructuredJSONLiterals(value)
	type literal struct {
		text   string
		number bool
		key    bool
	}
	got := make([]literal, 0, len(scanned.literals))
	for _, item := range scanned.literals {
		got = append(got, literal{text: value[item.start:item.end], number: item.number, key: item.key})
	}
	want := []literal{
		{text: `k\u00e9y`, key: true},
		{text: `-1.5e3`, number: true},
		{text: `a\"b`},
		{text: `x`, key: true},
		{text: ``},
	}
	if len(got) != len(want) {
		t.Fatalf("literals = %#v", got)
	}
	for index := range want {
		if got[index] != want[index] {
			t.Fatalf("literal %d = %#v, want %#v", index, got[index], want[index])
		}
	}
	if len(scanned.escapes) != 2 ||
		value[scanned.escapes[0][0]:scanned.escapes[0][1]] != `\u00e9` ||
		value[scanned.escapes[1][0]:scanned.escapes[1][1]] != `\"` {
		t.Fatalf("escapes = %#v", scanned.escapes)
	}
}

func TestStructuredSpansClipSyntaxAndEscapes(t *testing.T) {
	for _, pattern := range []string{`a\\u00`, `:".*"`, `[:{},]+`} {
		e, err := New(Options{Regex: []RegexRule{{ID: "custom", Kind: "project", Pattern: pattern}}})
		if err != nil {
			t.Fatal(err)
		}
		inner := `{"key":"a\u0031b","next":"other"}`
		body, _ := json.Marshal(map[string]any{"input": []any{map[string]any{"type": "function_call_output", "call_id": "call-fixture", "output": inner}}})
		r, err := e.RedactRequest(ProtocolOpenAIResponses, body)
		if err != nil || !json.Valid(r.Body) {
			t.Fatal(string(r.Body), err)
		}
		var outer struct {
			Input []struct {
				Output string `json:"output"`
			} `json:"input"`
		}
		_ = json.Unmarshal(r.Body, &outer)
		if !json.Valid([]byte(outer.Input[0].Output)) {
			t.Fatal(outer)
		}
		if pattern == `[:{},]+` && r.Decision != Allow {
			t.Fatal("syntax-only span changed", r)
		}
	}
}
func TestStructuredKeyRestoration(t *testing.T) {
	s, _ := newSession()
	original := "key\"\\甲"
	token := s.add(original, "project", true, nil)
	inner, _ := json.Marshal(map[string]string{token: "value"})
	got := s.restoreContent(string(inner), 0)
	var decoded map[string]string
	if err := json.Unmarshal([]byte(got), &decoded); err != nil || decoded[original] != "value" {
		t.Fatal(got, decoded, err)
	}
}
func TestDisabledPolicyNeverCallsDetector(t *testing.T) {
	called := false
	e, err := New(Options{Policy: Policy{Enabled: Bool(false)}, Detectors: []Registration{{"callback", DetectorFunc(func(context.Context, []Segment) ([]Finding, error) { called = true; return nil, nil })}}})
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.DryRunText(t.Context(), "13900000000")
	if err != nil || called || r.Decision != Allow || strings.Contains(string(r.Body), "RDX_") {
		t.Fatal(r, called, err)
	}
}
