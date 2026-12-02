package engine

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"regexp"
	"strings"
)

var idPattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)

func validID(s string) bool    { return idPattern.MatchString(s) }
func validStyle(s string) bool { return s == "" || s == "token" || s == "natural" }
func validatePolicy(p Policy) error {
	if !validStyle(p.Style) {
		return fmt.Errorf("invalid placeholder style")
	}
	if p.Action != "" && !p.Action.Valid() {
		return fmt.Errorf("invalid policy action")
	}
	validConfidence := func(f *float64) bool { return f == nil || !math.IsNaN(*f) && !math.IsInf(*f, 0) && *f >= 0 && *f <= 1 }
	if !validConfidence(p.MinConfidence) {
		return fmt.Errorf("invalid confidence")
	}
	for k, v := range p.Kinds {
		if !validID(string(k)) || !validStyle(v.Style) || v.Action != "" && !v.Action.Valid() || !validConfidence(v.MinConfidence) {
			return fmt.Errorf("invalid kind policy %q", k)
		}
	}
	for k := range p.Detectors {
		if !validID(k) {
			return fmt.Errorf("invalid detector id")
		}
	}
	for _, path := range p.NoRestorePaths {
		if !strings.HasPrefix(path, "/") {
			return fmt.Errorf("path prefix must start with /")
		}
	}
	return nil
}

// MergePolicies applies scalar inheritance and merges kind/detector map keys.
// Non-nil lists replace an inherited list, including explicit empty lists.
func MergePolicies(layers ...Policy) Policy {
	var out Policy
	out.Kinds = map[Kind]KindPolicy{}
	out.Detectors = map[string]bool{}
	for _, p := range layers {
		if p.Style != "" {
			out.Style = p.Style
		}
		if p.Enabled != nil {
			out.Enabled = Bool(*p.Enabled)
		}
		if p.Observe != nil {
			out.Observe = Bool(*p.Observe)
		}
		if p.Restore != nil {
			out.Restore = Bool(*p.Restore)
		}
		if p.MinConfidence != nil {
			out.MinConfidence = Confidence(*p.MinConfidence)
		}
		if p.Action != "" {
			out.Action = p.Action
		}
		if p.Allowlist != nil {
			out.Allowlist = append([]string{}, p.Allowlist...)
		}
		if p.NoRestorePaths != nil {
			out.NoRestorePaths = append([]string{}, p.NoRestorePaths...)
		}
		for k, v := range p.Detectors {
			out.Detectors[k] = v
		}
		for k, v := range p.Kinds {
			old := out.Kinds[k]
			if v.Style != "" {
				old.Style = v.Style
			}
			if v.Enabled != nil {
				old.Enabled = Bool(*v.Enabled)
			}
			if v.Restore != nil {
				old.Restore = Bool(*v.Restore)
			}
			if v.Action != "" {
				old.Action = v.Action
			}
			if v.MinConfidence != nil {
				old.MinConfidence = Confidence(*v.MinConfidence)
			}
			out.Kinds[k] = old
		}
	}
	return out
}

type Config struct {
	Version     int               `json:"version"`
	Global      Policy            `json:"global"`
	Groups      map[string]Policy `json:"groups,omitempty"`
	Individuals map[string]Policy `json:"individuals,omitempty"`
	External    []ExternalConfig  `json:"external,omitempty"`
}

func (c Config) Resolve(group, individual string) Policy {
	return MergePolicies(c.Global, c.Groups[group], c.Individuals[individual])
}
func (c Config) Validate() error {
	if c.Version != 1 {
		return fmt.Errorf("unsupported policy version")
	}
	if err := validatePolicy(c.Global); err != nil {
		return err
	}
	for _, m := range []map[string]Policy{c.Groups, c.Individuals} {
		for id, p := range m {
			if strings.TrimSpace(id) == "" {
				return fmt.Errorf("empty scope id")
			}
			if err := validatePolicy(p); err != nil {
				return err
			}
		}
	}
	seen := map[string]bool{}
	for _, e := range c.External {
		if seen[e.ID] {
			return fmt.Errorf("duplicate external id")
		}
		seen[e.ID] = true
		if _, err := NewExternal(e); err != nil {
			return err
		}
	}
	return nil
}
func strictDecode(data []byte, out any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(out); err != nil {
		return err
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return fmt.Errorf("trailing JSON")
	}
	return nil
}
func ImportConfig(data []byte, previous *Config) (Config, error) {
	// The parser also catches escaped duplicate names before map decoding.
	if _, dup, err := parsePrivacyJSON(data, false); err != nil || dup {
		return Config{}, ErrUnsafeInput
	}
	var c Config
	if err := strictDecode(data, &c); err != nil {
		return c, err
	}
	for i := range c.External {
		for k, v := range c.External[i].Headers {
			if v != "***" {
				continue
			}
			found := false
			if previous != nil {
				for _, p := range previous.External {
					if p.ID == c.External[i].ID && p.URL == c.External[i].URL {
						if old, ok := p.Headers[k]; ok {
							c.External[i].Headers[k] = old
							found = true
						}
					}
				}
			}
			if !found {
				return c, fmt.Errorf("masked header has no previous value")
			}
		}
	}
	return c, c.Validate()
}
func ExportConfig(c Config) ([]byte, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	var safe Config
	_ = json.Unmarshal(raw, &safe)
	for i := range safe.External {
		for k := range safe.External[i].Headers {
			safe.External[i].Headers[k] = "***"
		}
	}
	return json.MarshalIndent(safe, "", "  ")
}
