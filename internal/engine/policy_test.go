package engine

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestLayerMergeTriStateAndKeys(t *testing.T) {
	c := Config{Version: 1, Global: Policy{Enabled: Bool(true), Action: Redact, Kinds: map[Kind]KindPolicy{"cn_mobile": {Restore: Bool(false), MinConfidence: Confidence(.9)}}, Detectors: map[string]bool{"builtin": true, "words": true}}, Groups: map[string]Policy{"g": {Enabled: Bool(false), Kinds: map[Kind]KindPolicy{"cn_mobile": {Action: Warn}}, Detectors: map[string]bool{"words": false}}}, Individuals: map[string]Policy{"u": {Enabled: Bool(true), Kinds: map[Kind]KindPolicy{"cn_mobile": {MinConfidence: Confidence(.85)}}}}}
	p := c.Resolve("g", "u")
	k := p.Kinds["cn_mobile"]
	if !*p.Enabled || k.Action != Warn || *k.Restore || *k.MinConfidence != .85 || p.Detectors["words"] || !p.Detectors["builtin"] {
		t.Fatalf("%+v %+v", p, k)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	p.Detectors["builtin"] = false
	if !c.Global.Detectors["builtin"] {
		t.Fatal("merge aliased source")
	}
}
func TestPolicyStrictImportAndHeaderRoundTrip(t *testing.T) {
	c := Config{Version: 1, External: []ExternalConfig{{ID: "ner", URL: "https://ner.example.com/detect", Kinds: []Kind{"private_person"}, Headers: map[string]string{"Authorization": "Bearer " + generatedSecret}}}}
	exported, err := ExportConfig(c)
	if err != nil || strings.Contains(string(exported), generatedSecret) || !strings.Contains(string(exported), "***") {
		t.Fatal(string(exported), err)
	}
	got, err := ImportConfig(exported, &c)
	if err != nil || got.External[0].Headers["Authorization"] != "Bearer "+generatedSecret {
		t.Fatal(got, err)
	}
	if !strings.Contains(c.External[0].Headers["Authorization"], generatedSecret) {
		t.Fatal("export mutated config")
	}
	if _, err := ImportConfig(exported, nil); err == nil {
		t.Fatal("mask without prior")
	}
	changed := strings.ReplaceAll(string(exported), "ner.example.com", "other.example.com")
	if _, err := ImportConfig([]byte(changed), &c); err == nil {
		t.Fatal("credential reused at changed endpoint")
	}
	for _, raw := range []string{`{"version":2,"global":{}}`, `{"version":1,"global":{"action":"erase"}}`, `{"version":1,"global":{"unknown":true}}`, `{"version":1,"global":{"enabled":"inherit"}}`, `{"version":1,"global":{"min_confidence":1.1}}`, `{"version":1,"global":{"kinds":{"x":{"unknown":true}}}}`, `{"version":1,"version":1,"global":{}}`, `{"version":1,"global":{}} {}`, `{"version":1,"global":{},"external":[{"id":"ner","url":"https://example.com","kinds":["private_person"],"timeout_ms":60001}]}`} {
		if _, err := ImportConfig([]byte(raw), nil); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
	for _, ms := range []int{1, 60000} {
		cfg := c
		cfg.External = append([]ExternalConfig(nil), c.External...)
		cfg.External[0].TimeoutMS = ms
		if err := cfg.Validate(); err != nil {
			t.Fatal(err)
		}
	}
}
func TestRegexValidationAndValueGroups(t *testing.T) {
	for _, p := range []string{"(", "a*", "^$", strings.Repeat("x", 8193)} {
		if _, err := NewRegex([]RegexRule{{ID: "r", Kind: "project", Pattern: p}}); err == nil {
			t.Fatal(p)
		}
	}
	rules := make([]RegexRule, 129)
	for i := range rules {
		rules[i] = RegexRule{ID: "r", Kind: "project", Pattern: "x"}
	}
	if _, err := NewRegex(rules); err == nil {
		t.Fatal("count")
	}
	for _, p := range []string{`token=(?P<value>\w+)|key=(?P<value>\w+)`, `token=(?<value>\w+)`, `token=(?P<value>x*)`} {
		d, err := NewRegex([]RegexRule{{ID: "r", Kind: "project", Pattern: p}})
		if err != nil {
			t.Fatal(err)
		}
		f, err := d.Detect(t.Context(), []Segment{{Value: "token=abc key=def"}})
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range f {
			if v.Start == 0 || v.Start == 10 {
				t.Fatal("key was included", v)
			}
		}
	}
	data, _ := json.Marshal(catalogFixture())
	if !json.Valid(data) {
		t.Fatal("catalog")
	}
}
func catalogFixture() []KindInfo { return Kinds() }
