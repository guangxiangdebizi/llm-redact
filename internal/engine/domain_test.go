package engine

import "testing"

func TestInternalDomainsAndConfiguredSuffixes(t *testing.T) {
	for _, suffix := range []string{"internal", "corp", "lan", "local", "intranet"} {
		d := NewDomains([]string{suffix})
		for _, text := range []string{"svc." + suffix, "https://svc." + suffix + "/path", "svc." + suffix + ".", "svc." + suffix + "。"} {
			fs, err := d.Detect(t.Context(), []Segment{{Value: text}})
			if err != nil || len(fs) != 1 {
				t.Fatalf("%q %+v %v", text, fs, err)
			}
		}
		for _, text := range []string{"svc." + suffix + ".example", "svc." + suffix + "-x", "svc." + suffix + ".label", "svc." + suffix + "_x"} {
			fs, _ := d.Detect(t.Context(), []Segment{{Value: text}})
			if len(fs) != 0 {
				t.Fatalf("boundary %q %+v", text, fs)
			}
		}
	}
	d := NewDomains([]string{"", "bad suffix", "-invalid", "invalid..suffix", ".project.example"})
	fs, _ := d.Detect(t.Context(), []Segment{{Value: "node.project.example"}})
	if len(fs) != 1 {
		t.Fatal(fs)
	}
	d = NewDomains(nil)
	fs, _ = d.Detect(t.Context(), []Segment{{Value: "node.project.example"}})
	if len(fs) != 0 {
		t.Fatal(fs)
	}
	e, _ := New(Options{Policy: Policy{Kinds: map[Kind]KindPolicy{"internal_domain": {Enabled: Bool(true)}}}})
	fs, _ = e.Scan("svc.internal")
	if len(fs) != 1 || fs[0].Detector != "internal_domain" {
		t.Fatal(fs)
	}
}
