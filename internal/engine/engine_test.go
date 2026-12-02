package engine

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
)

func TestActionsPrecedenceObserveAndSuppression(t *testing.T) {
	body := []byte(`{"messages":[{"role":"user","content":"13900000000"}]}`)
	for _, tt := range []struct{ global, kind, hit, want Action }{{Block, Warn, Allow, Allow}, {Warn, Redact, "", Redact}, {Redact, Warn, Block, Block}, {Allow, "", "", Allow}} {
		e, err := New(Options{Policy: Policy{Action: tt.global, Kinds: map[Kind]KindPolicy{"cn_mobile": {Action: tt.kind}}, Detectors: map[string]bool{"builtin": false}}, Detectors: []Registration{{"one", DetectorFunc(func(context.Context, []Segment) ([]Finding, error) {
			return []Finding{{Segment: 0, Start: 0, End: 11, Kind: "cn_mobile", Confidence: 1, Action: tt.hit}}, nil
		})}}})
		if err != nil {
			t.Fatal(err)
		}
		r, err := e.RedactRequest(ProtocolOpenAIChat, body)
		if r.Decision != tt.want || errors.Is(err, ErrBlocked) != (tt.want == Block) {
			t.Fatalf("%+v %+v %v", tt, r, err)
		}
	}
	e, _ := New(Options{Policy: Policy{Observe: Bool(true), Action: Block}})
	r, err := e.RedactRequest(ProtocolOpenAIChat, body)
	if err != nil || r.Decision != Allow || r.WouldDecision != Block || r.Session != nil || string(r.Body) != string(body) || r.Findings[0].Suppression != "observe" {
		t.Fatal(r, err)
	}
	for _, tt := range []struct {
		p      Policy
		reason string
	}{{Policy{Allowlist: []string{"13900000000"}}, "allowlisted"}, {Policy{Kinds: map[Kind]KindPolicy{"cn_mobile": {Enabled: Bool(false)}}}, "kind_disabled"}} {
		e, _ := New(Options{Policy: tt.p})
		r, err := e.RedactRequest(ProtocolOpenAIChat, body)
		if err != nil || r.Decision != Allow || len(r.Findings) != 1 || r.Findings[0].Suppression != tt.reason {
			t.Fatal(r, err)
		}
	}
}
func TestRegistryOrderTogglesAndSort(t *testing.T) {
	var calls []string
	detector := func(id string, start int) Registration {
		return Registration{id, DetectorFunc(func(context.Context, []Segment) ([]Finding, error) {
			calls = append(calls, id)
			return []Finding{{Segment: 0, Start: start, End: start + 1, Kind: "project", Confidence: 1}}, nil
		})}
	}
	e, err := New(Options{Policy: Policy{Detectors: map[string]bool{"b": false}}, Detectors: []Registration{detector("a", 3), detector("b", 2), detector("c", 1)}})
	if err != nil {
		t.Fatal(err)
	}
	f, err := e.Scan("abcdef")
	if err != nil || !reflect.DeepEqual(calls, []string{"a", "c"}) || len(f) != 2 || f[0].Detector != "c" || f[1].Detector != "a" {
		t.Fatal(calls, f, err)
	}
	if _, err := New(Options{Detectors: []Registration{detector("builtin", 0)}}); err == nil {
		t.Fatal("duplicate id")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := e.ScanContext(ctx, "abcdef"); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
func TestNoRestoreMetadataAndCredentials(t *testing.T) {
	e, _ := New(Options{})
	body := []byte(`{"messages":[{"role":"user","name":"13900000000","content":"13900000000 api_key=` + generatedSecret + `"}]}`)
	r, err := e.RedactRequest(ProtocolOpenAIChat, body)
	if err != nil || len(r.Session.Entries) != 3 {
		t.Fatal(r, err)
	}
	var restored []string
	var blocked []string
	for _, entry := range r.Session.Entries {
		if entry.Restore {
			restored = append(restored, entry.Token)
		} else {
			blocked = append(blocked, entry.Token)
			if entry.Value != "" {
				t.Fatal("retained non-restorable plaintext")
			}
		}
	}
	if len(restored) != 1 || len(blocked) != 2 {
		t.Fatal(r.Session)
	}
	if s := r.Session.RestoreText(strings.Join(append(restored, blocked...), " ")); strings.Count(s, "13900000000") != 1 || strings.Contains(s, generatedSecret) {
		t.Fatal(s)
	}
	raw, _ := MarshalSession(r.Session)
	copy, err := ParseSession(raw)
	if err != nil || copy.RestoreText(restored[0]) != "13900000000" {
		t.Fatal(err)
	}
	e, _ = New(Options{Policy: Policy{NoRestorePaths: []string{"/messages/*/content"}}})
	r, err = e.RedactRequest(ProtocolOpenAIChat, body)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range r.Session.Entries {
		if entry.Restore {
			t.Fatal(entry)
		}
	}
}
func TestOverlapsProtectUnionAndNoRestore(t *testing.T) {
	d := DetectorFunc(func(context.Context, []Segment) ([]Finding, error) {
		return []Finding{{Segment: 0, Start: 0, End: 4, Kind: "project", Confidence: 1}, {Segment: 0, Start: 2, End: 6, Kind: "common_secret", Confidence: 1}}, nil
	})
	e, _ := New(Options{Detectors: []Registration{{"overlap", d}}})
	r, err := e.DryRunText(t.Context(), "abcdef!")
	if err != nil || len(r.Session.Entries) != 1 || r.Session.Entries[0].Restore || strings.Contains(string(r.Body), "cdef") {
		t.Fatal(r, err)
	}
}
func TestThresholdAndUnionpayCovered(t *testing.T) {
	bad := identity("99000020000229001")
	if bad[17] == '0' {
		bad = bad[:17] + "1"
	} else {
		bad = bad[:17] + "0"
	}
	e, _ := New(Options{Policy: Policy{Kinds: map[Kind]KindPolicy{"cn_id_card": {MinConfidence: Confidence(.99)}}}})
	fs, err := e.Scan(bad)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range fs {
		if f.Kind == "cn_id_card" {
			found = true
			if f.Suppression != "low_confidence" {
				t.Fatal(f)
			}
		}
	}
	if !found {
		t.Fatal(fs)
	}
}
func TestToolJSONNumericSuppressionAndStructure(t *testing.T) {
	inner := `{"count":13900000000,"Si_ze":13900000000,"bytes":13900000000,"id":13900000000,"total":13900000000,"phone":13900000000,"mobile":13900000000,"tel":13900000000,"手机":13900000000,"id_array":[13900000000],"escaped\"key":{"count":13900000000},"string":"13900000000"}`
	e, _ := New(Options{})
	for _, native := range []bool{false, true} {
		var payload any = inner
		if native {
			if err := json.Unmarshal([]byte(inner), &payload); err != nil {
				t.Fatal(err)
			}
		}
		body, _ := json.Marshal(map[string]any{"messages": []any{map[string]any{"role": "tool", "content": payload}}})
		r, err := e.RedactRequest(ProtocolOpenAIChat, body)
		if err != nil {
			t.Fatal(err)
		}
		suppressed, accepted := 0, 0
		for _, f := range r.Findings {
			if f.Kind == "cn_mobile" {
				if f.Suppression == "json_numeric_key" {
					suppressed++
				} else if f.Action == Redact {
					accepted++
				}
			}
		}
		if suppressed != 6 || accepted != 6 {
			t.Fatalf("native=%t suppressed=%d accepted=%d %+v", native, suppressed, accepted, r.Findings)
		}
		var outer map[string]any
		if err := json.Unmarshal(r.Body, &outer); err != nil {
			t.Fatal(err)
		}
		if !native {
			content := outer["messages"].([]any)[0].(map[string]any)["content"].(string)
			if !json.Valid([]byte(content)) {
				t.Fatal(content)
			}
		}
	}
}
func TestConcurrentEngineAndSessionIsolation(t *testing.T) {
	e, _ := New(Options{})
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, err := e.DryRunText(context.Background(), "13900000000")
			if err != nil || r.Session.RestoreText(string(r.Body)) != "13900000000" {
				t.Error(r, err)
			}
		}()
	}
	wg.Wait()
}
