package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strings"
	"unicode/utf8"
)

type Engine struct {
	policy     Policy
	detectors  []Registration
	kinds      map[Kind]KindInfo
	inspection InspectionOptions
}

func New(opt Options) (*Engine, error) {
	if err := validatePolicy(opt.Policy); err != nil {
		return nil, err
	}
	e := &Engine{policy: MergePolicies(opt.Policy), kinds: map[Kind]KindInfo{}, inspection: InspectionOptions{InspectToolDeclarations: opt.InspectToolDeclarations}}
	for _, k := range Kinds() {
		e.kinds[k.ID] = k
	}
	for _, k := range opt.CustomKinds {
		if !validID(string(k.ID)) || e.kinds[k.ID].ID != "" || !k.Action.Valid() || !validGroup(k.Group) {
			return nil, fmt.Errorf("invalid custom kind")
		}
		k.Custom = true
		e.kinds[k.ID] = k
	}
	registerKind := func(k Kind, ruleBased bool) {
		if e.kinds[k].ID == "" {
			e.kinds[k] = KindInfo{ID: k, Name: string(k), English: string(k), Group: "business", RuleBased: ruleBased, Enabled: true, Action: Redact, Custom: true}
		}
	}
	for _, r := range opt.Regex {
		registerKind(r.Kind, true)
	}
	for _, d := range opt.Dictionaries {
		registerKind(d.Kind, true)
	}
	for _, d := range opt.External {
		for _, k := range d.Kinds {
			registerKind(k, false)
		}
	}
	e.detectors = append(e.detectors, Registration{"builtin", builtins()}, Registration{"internal_domain", NewDomains([]string{"internal", "corp", "lan", "local", "intranet"})})
	if len(opt.InternalSuffixes) > 0 {
		e.detectors = append(e.detectors, Registration{"internal_suffixes", NewDomains(opt.InternalSuffixes)})
	}
	for _, r := range opt.Regex {
		d, err := NewRegex([]RegexRule{r})
		if err != nil {
			return nil, err
		}
		e.detectors = append(e.detectors, Registration{r.ID, d})
	}
	if len(opt.Regex) > 128 {
		return nil, fmt.Errorf("at most 128 regex rules")
	}
	for _, cfg := range opt.Dictionaries {
		d, err := NewDictionary(cfg)
		if err != nil {
			return nil, err
		}
		e.detectors = append(e.detectors, Registration{cfg.ID, d})
	}
	for _, cfg := range opt.External {
		d, err := NewExternal(cfg)
		if err != nil {
			return nil, err
		}
		e.detectors = append(e.detectors, Registration{cfg.ID, d})
	}
	e.detectors = append(e.detectors, opt.Detectors...)
	seen := map[string]bool{}
	for _, r := range e.detectors {
		if !validID(r.ID) || r.Detector == nil || seen[r.ID] {
			return nil, fmt.Errorf("duplicate or invalid detector id %q", r.ID)
		}
		seen[r.ID] = true
	}
	return e, nil
}
func validGroup(s string) bool {
	return s == "contact" || s == "identity_finance" || s == "credential" || s == "network" || s == "personal" || s == "business"
}
func (e *Engine) KindRegistry() []KindInfo {
	out := make([]KindInfo, 0, len(e.kinds))
	for _, k := range e.kinds {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}
func (e *Engine) DetectorIDs() []string {
	out := make([]string, len(e.detectors))
	for i, d := range e.detectors {
		out[i] = d.ID
	}
	return out
}
func validFinding(f Finding, s []Segment) bool {
	return f.Segment >= 0 && f.Segment < len(s) && f.Start >= 0 && f.End > f.Start && f.End <= len(s[f.Segment].Value) && runeBoundary(s[f.Segment].Value, f.Start) && runeBoundary(s[f.Segment].Value, f.End) && !math.IsNaN(f.Confidence) && !math.IsInf(f.Confidence, 0) && f.Confidence >= 0 && f.Confidence <= 1 && validID(string(f.Kind)) && (f.Action == "" || f.Action.Valid())
}
func rank(a Action) int {
	switch a {
	case Block:
		return 3
	case Redact:
		return 2
	case Warn:
		return 1
	}
	return 0
}
func (e *Engine) kindPolicy(k Kind) (bool, Action, bool, float64) {
	info, known := e.kinds[k]
	enabled := true
	if known {
		enabled = info.Enabled
	}
	action := e.policy.Action
	if action == "" {
		action = Redact
		if known && info.Action != "" {
			action = info.Action
		}
	}
	restore := k != "common_secret" && k != "ip_address" && info.Group != "credential"
	if e.policy.Restore != nil {
		restore = *e.policy.Restore
	}
	threshold := .8
	if e.policy.MinConfidence != nil {
		threshold = *e.policy.MinConfidence
	}
	p := e.policy.Kinds[k]
	if p.Enabled != nil {
		enabled = *p.Enabled
	}
	if p.Action != "" {
		action = p.Action
	}
	if p.Restore != nil {
		restore = *p.Restore
	}
	if p.MinConfidence != nil {
		threshold = *p.MinConfidence
	}
	return enabled, action, restore, threshold
}
func numberLeafAt(seg Segment, a, b int) (jsonLeaf, bool) {
	if !seg.Structured {
		return jsonLeaf{}, false
	}
	d := seg.structuredDoc
	if d == nil {
		parsed, err := readDocument([]byte(seg.Value))
		if err != nil {
			return jsonLeaf{}, false
		}
		d = &parsed
	}
	for _, l := range d.leaves {
		if _, ok := l.value.(json.Number); ok && l.start == a && l.end == b {
			return l, true
		}
	}
	return jsonLeaf{}, false
}
func numericSuppressed(seg Segment, a, b int) bool {
	if seg.Numeric && a == 0 && b == len(seg.Value) {
		key := seg.Path[strings.LastIndex(seg.Path, "/")+1:]
		switch normalizeJSONKey(key) {
		case "count", "size", "bytes", "id", "total":
			return true
		}
		return false
	}
	l, ok := numberLeafAt(seg, a, b)
	if !ok {
		return false
	}
	switch normalizeJSONKey(l.key) {
	case "count", "size", "bytes", "id", "total":
		return true
	}
	return false
}
func (e *Engine) detect(ctx context.Context, segs []Segment) ([]Finding, Action, error) {
	if e.policy.Enabled != nil && !*e.policy.Enabled {
		return []Finding{}, Allow, nil
	}
	out := []Finding{}
	for _, r := range e.detectors {
		if err := ctx.Err(); err != nil {
			return nil, "", err
		}
		if enabled, ok := e.policy.Detectors[r.ID]; ok && !enabled {
			continue
		}
		fs, err := r.Detector.Detect(ctx, segs)
		if err != nil {
			return nil, "", err
		}
		valid := make([]Finding, 0, len(fs))
		for _, f := range fs {
			if validFinding(f, segs) {
				valid = append(valid, f)
			}
		}
		extracted := make([]extractedSegment, len(segs))
		for i, s := range segs {
			extracted[i] = extractedSegment{Segment: s, validateStructuredJSON: s.Structured}
		}
		fs = alignStructuredFindings(extracted, valid)
		for _, f := range fs {
			if !validFinding(f, segs) {
				continue
			}
			f.Detector = r.ID
			f.Path = segs[f.Segment].Path
			f.Suppression = ""
			f.WouldAction = ""
			enabled, action, restore, threshold := e.kindPolicy(f.Kind)
			f.noRestore, f.secret = !restore, e.credentialKind(f.Kind)
			if f.Action != "" {
				action = f.Action
			}
			f.WouldAction = action
			value := segs[f.Segment].Value[f.Start:f.End]
			switch {
			case !enabled:
				f.Suppression = "kind_disabled"
			case f.Confidence < threshold:
				f.Suppression = "low_confidence"
			case numericSuppressed(segs[f.Segment], f.Start, f.End):
				f.Confidence = min(f.Confidence, .5)
				f.Suppression = "json_numeric_key"
			default:
				for _, v := range e.policy.Allowlist {
					if strings.EqualFold(v, value) {
						f.Suppression = "allowlisted"
						break
					}
				}
			}
			f.Action = action
			if f.Suppression != "" {
				f.Action = Allow
			}
			out = append(out, f)
		}
	}
	suppressOverlaps(out)
	decision := Allow
	for _, f := range out {
		if rank(f.Action) > rank(decision) {
			decision = f.Action
		}
	}
	if e.policy.Observe != nil && *e.policy.Observe {
		for i := range out {
			if out[i].Suppression == "" {
				out[i].Suppression = "observe"
			}
			out[i].Action = Allow
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Segment != b.Segment {
			return a.Segment < b.Segment
		}
		return a.Start < b.Start
	})
	return out, decision, nil
}
func (e *Engine) Scan(text string) ([]Finding, error) {
	return e.ScanContext(context.Background(), text)
}
func (e *Engine) ScanContext(ctx context.Context, text string) ([]Finding, error) {
	if !utf8.ValidString(text) {
		return nil, ErrUnsafeInput
	}
	f, _, err := e.detect(ctx, []Segment{{ID: 0, Text: text, Value: text}})
	return f, err
}
func metadataPath(path string, prefixes []string) bool {
	all := append([]string{
		"/messages/*/name", "/user", "/metadata", "/safety_identifier", "/prompt_cache_key",
	}, prefixes...)
	parts := strings.Split(path, "/")
	for _, p := range all {
		want := strings.Split(strings.TrimSuffix(p, "/"), "/")
		if len(want) > len(parts) {
			continue
		}
		ok := true
		for i, v := range want {
			if v != "*" && v != parts[i] {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}
func (e *Engine) RedactRequest(protocol ProtocolID, body []byte) (Result, error) {
	return e.RedactRequestContext(context.Background(), protocol, body)
}
func (e *Engine) RedactRequestContext(ctx context.Context, protocol ProtocolID, body []byte) (Result, error) {
	d, ex, err := extractDocument(protocol, body, e.inspection)
	if err != nil {
		return Result{}, err
	}
	segs := make([]Segment, len(ex))
	for i, s := range ex {
		segs[i] = s.Segment
	}
	return e.run(ctx, segs, body, func(values map[string]string) ([]byte, error) { return d.replace(values) })
}
func (e *Engine) DryRunText(ctx context.Context, text string) (Result, error) {
	if !utf8.ValidString(text) {
		return Result{}, ErrUnsafeInput
	}
	return e.run(ctx, []Segment{{ID: 0, Value: text, Text: text, Path: "/text"}}, []byte(text), func(values map[string]string) ([]byte, error) {
		if s, ok := values["/text"]; ok {
			return []byte(s), nil
		}
		return []byte(text), nil
	})
}
func (e *Engine) run(ctx context.Context, segs []Segment, body []byte, rewrite func(map[string]string) ([]byte, error)) (Result, error) {
	fs, would, err := e.detect(ctx, segs)
	if err != nil {
		return Result{}, err
	}
	result := Result{Body: append([]byte(nil), body...), Findings: fs, Decision: would, WouldDecision: would}
	if e.policy.Observe != nil && *e.policy.Observe {
		result.Decision = Allow
		return result, nil
	}
	if would == Block {
		result.Body = nil
		return result, ErrBlocked
	}
	if would != Redact {
		return result, nil
	}
	session, err := newSession()
	if err != nil {
		return Result{}, err
	}
	// Check both wire bytes and decoded protocol/structured strings.
	var inputs strings.Builder
	inputs.Write(body)
	for _, seg := range segs {
		inputs.WriteByte('\n')
		inputs.WriteString(collisionText(seg.Value, 0))
	}
	input := inputs.String()
	// Union of overlapping redactions protects every byte. Any no-restore
	// classification makes the combined span non-restorable.
	type span struct {
		a, b    int
		restore bool
		kind    Kind
		secret  bool
	}
	type replacement struct {
		segment int
		span
		value  string
		number bool
	}
	var replacements []replacement
	type valuePolicy struct {
		kind            Kind
		restore, secret bool
	}
	policies := map[string]valuePolicy{}
	for si, seg := range segs {
		var spans []span
		for _, f := range fs {
			if f.Segment == si && f.Action == Redact {
				_, _, restore, _ := e.kindPolicy(f.Kind)
				restore = restore && !f.noRestore && !metadataPath(seg.Path, e.policy.NoRestorePaths)
				spans = append(spans, span{f.Start, f.End, restore, f.Kind, f.secret})
			}
		}
		sort.SliceStable(spans, func(i, j int) bool { return spans[i].a < spans[j].a })
		var merged []span
		for _, s := range spans {
			n := len(merged)
			if n > 0 && s.a < merged[n-1].b {
				merged[n-1].b = max(merged[n-1].b, s.b)
				merged[n-1].restore = merged[n-1].restore && s.restore
				if s.secret {
					merged[n-1].kind = s.kind
				}
				merged[n-1].secret = merged[n-1].secret || s.secret
			} else {
				merged = append(merged, s)
			}
		}
		if len(merged) == 0 {
			continue
		}
		for _, s := range merged {
			value := seg.Value[s.a:s.b]
			_, number := numberLeafAt(seg, s.a, s.b)
			if seg.Structured && !number {
				var decoded string
				if err := json.Unmarshal([]byte(`"`+value+`"`), &decoded); err == nil {
					value = decoded
				}
			}
			replacements = append(replacements, replacement{si, s, value, number})
			p, exists := policies[value]
			if !exists {
				p = valuePolicy{s.kind, true, false}
			}
			if s.secret {
				p.kind = s.kind
			}
			p.restore = p.restore && s.restore
			p.secret = p.secret || s.secret
			policies[value] = p
		}
	}
	values := map[string]string{}
	for si, seg := range segs {
		var edits []rawEdit
		for _, r := range replacements {
			if r.segment != si {
				continue
			}
			p := policies[r.value]
			token := session.addStyled(r.value, p.kind, p.restore, input, e.placeholderStyle(p.kind), p.secret)
			raw := []byte(token)
			if r.number {
				raw, _ = json.Marshal(token)
			}
			edits = append(edits, rawEdit{r.a, r.b, raw})
		}
		if len(edits) == 0 {
			continue
		}
		changed, err := applyEdits([]byte(seg.Value), edits)
		if err != nil {
			return Result{}, err
		}
		if seg.Structured {
			if _, err := readDocument(changed); err != nil {
				return Result{}, err
			}
		}
		values[seg.Path] = string(changed)
	}
	result.Body, err = rewrite(values)
	if err != nil {
		return Result{}, err
	}
	result.Session = session
	// Drop generation-only state, including non-restorable source values.
	session.key = [32]byte{}
	session.byValue = nil
	return result, nil
}

func (e *Engine) credentialKind(k Kind) bool {
	return k == "common_secret" || e.kinds[k].Group == "credential"
}

func (e *Engine) placeholderStyle(k Kind) string {
	style := e.policy.Style
	if v := e.policy.Kinds[k].Style; v != "" {
		style = v
	}
	if style == "" && (k == "email" || k == "url" || k == "ip_address") {
		return "natural"
	}
	return style
}

func collisionText(text string, depth int) string {
	if depth >= 8 || !validStructuredJSON(text) {
		return text
	}
	out := text
	for _, literal := range scanStructuredJSONLiterals(text).literals {
		if literal.number {
			continue
		}
		var value string
		if json.Unmarshal([]byte(text[literal.start-1:literal.end+1]), &value) == nil {
			out += "\n" + collisionText(value, depth+1)
		}
	}
	return out
}
