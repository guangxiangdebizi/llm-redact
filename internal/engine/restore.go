package engine

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

type Entry struct {
	Token   string `json:"token"`
	Value   string `json:"value,omitempty"`
	Kind    Kind   `json:"kind"`
	Restore bool   `json:"restore"`
}

// Session is immutable after RedactRequest returns. Treat exported mappings
// as sensitive data; a session is scoped to one request and its response.
type Session struct {
	Version   int     `json:"version"`
	Entries   []Entry `json:"entries"`
	namespace string
}

func newSession() (*Session, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, err
	}
	return &Session{Version: 1, namespace: hex.EncodeToString(b[:])}, nil
}
func (s *Session) add(value string, k Kind, restore bool, input []byte) string {
	for n := len(s.Entries); ; n++ {
		token := fmt.Sprintf("RDX_%s_%d_END", s.namespace, n)
		if strings.Contains(string(input), token) {
			continue
		}
		entry := Entry{Token: token, Kind: k, Restore: restore}
		if restore {
			entry.Value = value
		}
		s.Entries = append(s.Entries, entry)
		return token
	}
}

var tokenPattern = regexp.MustCompile(`^RDX_[0-9a-f]{32}_[0-9]+_END$`)

func ParseSession(data []byte) (*Session, error) {
	if _, dup, err := parsePrivacyJSON(data, false); err != nil || dup {
		return nil, ErrUnsafeInput
	}
	var s Session
	if err := strictDecode(data, &s); err != nil {
		return nil, err
	}
	if s.Version != 1 {
		return nil, fmt.Errorf("unsupported mapping version")
	}
	seen := map[string]bool{}
	for _, e := range s.Entries {
		if !tokenPattern.MatchString(e.Token) || seen[e.Token] || !utf8.ValidString(e.Value) || !validID(string(e.Kind)) {
			return nil, fmt.Errorf("invalid mapping")
		}
		seen[e.Token] = true
	}
	return &s, nil
}
func (s *Session) pairs() []string {
	if s == nil {
		return nil
	}
	entries := append([]Entry(nil), s.Entries...)
	sort.Slice(entries, func(i, j int) bool { return entries[i].Token < entries[j].Token })
	var pairs []string
	for _, e := range entries {
		if e.Restore {
			pairs = append(pairs, e.Token, e.Value)
		}
	}
	return pairs
}
func (s *Session) RestoreText(text string) string {
	p := s.pairs()
	if len(p) == 0 {
		return text
	}
	return strings.NewReplacer(p...).Replace(text)
}

// restoreContent respects a nested JSON string's own escaping layer.
func (s *Session) restoreContent(text string, depth int) string {
	if depth < 8 && validStructuredJSON(text) {
		d, err := readDocument([]byte(text))
		if err == nil {
			values := map[string]string{}
			for _, leaf := range d.leaves {
				if v, ok := leaf.value.(string); ok {
					r := s.restoreContent(v, depth+1)
					if r != v {
						values[leaf.path] = r
					}
				}
			}
			if raw, err := d.replace(values); err == nil {
				return string(raw)
			}
		}
	}
	return s.RestoreText(text)
}

type TextRestorer struct {
	pairs   []string
	pending string
	closed  bool
}

func (s *Session) NewTextRestorer() *TextRestorer { return &TextRestorer{pairs: s.pairs()} }
func (r *TextRestorer) Push(chunk string) string {
	if r.closed {
		return chunk
	}
	r.pending += chunk
	cut := len(r.pending)
	for i := 0; i < len(r.pending); i++ {
		for p := 0; p < len(r.pairs); p += 2 {
			t := r.pairs[p]
			if len(r.pending)-i < len(t) && strings.HasPrefix(t, r.pending[i:]) {
				cut = min(cut, i)
			}
		}
	}
	// A suffix inside a complete token must not postpone its last bytes.
	for p := 0; p < len(r.pairs); p += 2 {
		t := r.pairs[p]
		if i := strings.LastIndex(r.pending[:cut], t); i >= 0 && i+len(t) > cut {
			cut = i
		}
	}
	out := r.pending[:cut]
	r.pending = r.pending[cut:]
	if len(r.pairs) > 0 {
		out = strings.NewReplacer(r.pairs...).Replace(out)
	}
	return out
}
func (r *TextRestorer) Flush() string {
	if r.closed {
		return ""
	}
	r.closed = true
	out := r.pending
	r.pending = ""
	if len(r.pairs) > 0 {
		out = strings.NewReplacer(r.pairs...).Replace(out)
	}
	return out
}

func responseRoots(protocol ProtocolID) ([]requestRoot, bool) {
	switch protocol {
	case ProtocolOpenAIChat:
		return []requestRoot{{"choices", listOf(object(func(_ map[string]any, key string) position {
			if key == "message" || key == "delta" {
				return object(chatMessageField)
			}
			return position{}
		}))}}, true
	case ProtocolOpenAIResponses, ProtocolOpenAIResponsesCompact:
		return []requestRoot{{"output", responsesInput(InspectionOptions{})}, {"part", named("text", "refusal")}, {"item", object(responsesItemField(InspectionOptions{}))}, {"delta", textPosition}, {"text", textPosition}, {"arguments", textPosition}, {"response", object(func(_ map[string]any, key string) position {
			if key == "output" {
				return responsesInput(InspectionOptions{})
			}
			return position{}
		})}}, true
	case ProtocolAnthropicMessages:
		return []requestRoot{{"content", anthropicContent("assistant")}, {"delta", named("text", "thinking", "partial_json")}, {"content_block", object(anthropicBlockField("assistant"))}}, true
	case ProtocolGoogleGenerateContent:
		return []requestRoot{{"candidates", listOf(field("content", object(geminiContentField)))}}, true
	}
	return nil, false
}
func (s *Session) RestoreResponse(protocol ProtocolID, body []byte) ([]byte, error) {
	d, err := readDocument(body)
	if err != nil {
		return nil, err
	}
	root, ok := d.tree.(map[string]any)
	if !ok {
		return nil, ErrUnsafeInput
	}
	roots, ok := responseRoots(protocol)
	if !ok {
		return nil, ErrUnsafeInput
	}
	var e extraction
	for _, r := range roots {
		e.walk(root[r.key], "/"+escapeJSONPointer(r.key), 1, r.at, scope{})
	}
	values := map[string]string{}
	for _, seg := range e.segments {
		v := s.restoreContent(seg.Value, 0)
		if v != seg.Value {
			values[seg.Path] = v
		}
	}
	return d.replace(values)
}
func MarshalSession(s *Session) ([]byte, error) { return json.MarshalIndent(s, "", "  ") }
