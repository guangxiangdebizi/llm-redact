package engine

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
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
	Version int     `json:"version"`
	Entries []Entry `json:"entries"`
	key     [32]byte
	byValue map[string]int
}

func newSession() (*Session, error) {
	s := &Session{Version: 2, Entries: []Entry{}, byValue: map[string]int{}}
	if _, err := rand.Read(s.key[:]); err != nil {
		return nil, err
	}
	return s, nil
}
func (s *Session) add(value string, k Kind, restore bool, input []byte) string {
	return s.addStyled(value, k, restore, string(input), "token", k == "common_secret")
}

func (s *Session) digest(value string, counter uint64) []byte {
	m := hmac.New(sha256.New, s.key[:])
	_, _ = m.Write([]byte("llm-redact/v2\x00"))
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], counter)
	_, _ = m.Write(n[:])
	_, _ = m.Write([]byte(value))
	return m.Sum(nil)
}

func placeholder(k Kind, value string, digest []byte, style string, secret bool) string {
	h := hex.EncodeToString(digest[:8])
	if secret {
		return "<SECRET_" + h + ">"
	}
	if style == "natural" {
		switch k {
		case "email":
			return "redacted-" + hex.EncodeToString(digest[:6]) + "@private.invalid"
		case "url":
			return "https://private.invalid/r/" + h
		case "ip_address":
			if address, err := netip.ParseAddr(value); err == nil && address.Is6() {
				var b [16]byte
				copy(b[:4], []byte{0x20, 0x01, 0x0d, 0xb8})
				copy(b[4:], digest[:12])
				return netip.AddrFrom16(b).String()
			}
			prefix := []string{"192.0.2.", "198.51.100.", "203.0.113."}[int(digest[0])%3]
			return fmt.Sprintf("%s%d", prefix, 1+int(digest[1])%254)
		}
	}
	return "<PRIVATE_" + strings.ToUpper(string(k)) + "_" + h + ">"
}

func (s *Session) addStyled(value string, k Kind, restore bool, input, style string, secret bool) string {
	if i, ok := s.byValue[value]; ok {
		if !restore {
			s.Entries[i].Restore = false
			s.Entries[i].Value = ""
		}
		return s.Entries[i].Token
	}
	for n := uint64(0); ; n++ {
		// IPv4 has only 762 usable documentation addresses. Keep progress
		// bounded when a request exhausts that space or uses those literals.
		candidateStyle := style
		if n >= 1024 && k == "ip_address" {
			candidateStyle = "token"
		}
		token := placeholder(k, value, s.digest(value, n), candidateStyle, secret)
		conflict := strings.Contains(input, token)
		for _, entry := range s.Entries {
			// Prefix-free tokens make text and streaming matching unambiguous.
			if strings.HasPrefix(entry.Token, token) || strings.HasPrefix(token, entry.Token) {
				conflict = true
				break
			}
		}
		if conflict {
			continue
		}
		entry := Entry{Token: token, Kind: k, Restore: restore}
		if restore {
			entry.Value = value
		}
		s.byValue[value] = len(s.Entries)
		s.Entries = append(s.Entries, entry)
		return token
	}
}

var tokenPattern = regexp.MustCompile(`^RDX_[0-9a-f]{32}_[0-9]+_END$`)
var semanticTokenPattern = regexp.MustCompile(`^<(?:PRIVATE_[A-Z][A-Z0-9_-]{0,63}|SECRET)_[0-9a-f]{16}>$`)
var naturalTokenPattern = regexp.MustCompile(`^(?:redacted-[0-9a-f]{12}@private\.invalid|https://private\.invalid/r/[0-9a-f]{16})$`)

func validToken(token string, version int) bool {
	if version == 1 {
		return tokenPattern.MatchString(token)
	}
	if semanticTokenPattern.MatchString(token) || naturalTokenPattern.MatchString(token) {
		return true
	}
	address, err := netip.ParseAddr(token)
	if err != nil {
		return false
	}
	for _, prefix := range []string{"192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32"} {
		if netip.MustParsePrefix(prefix).Contains(address) {
			return true
		}
	}
	return false
}

func ParseSession(data []byte) (*Session, error) {
	if _, dup, err := parsePrivacyJSON(data, false); err != nil || dup {
		return nil, ErrUnsafeInput
	}
	var s Session
	if err := strictDecode(data, &s); err != nil {
		return nil, err
	}
	if s.Version != 1 && s.Version != 2 {
		return nil, fmt.Errorf("unsupported mapping version")
	}
	seen := map[string]bool{}
	for _, e := range s.Entries {
		if !validToken(e.Token, s.Version) || seen[e.Token] || !utf8.ValidString(e.Value) || !validID(string(e.Kind)) || !e.Restore && e.Value != "" {
			return nil, fmt.Errorf("invalid mapping")
		}
		seen[e.Token] = true
	}
	// Untrusted imported mappings must preserve the matcher's prefix-free invariant.
	tokens := make([]string, 0, len(seen))
	for token := range seen {
		tokens = append(tokens, token)
	}
	sort.Strings(tokens)
	for i := 1; i < len(tokens); i++ {
		if strings.HasPrefix(tokens[i], tokens[i-1]) {
			return nil, fmt.Errorf("ambiguous mapping tokens")
		}
	}
	if s.Entries == nil {
		s.Entries = []Entry{}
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
			var edits []rawEdit
			for _, leaf := range d.leaves {
				if v, ok := leaf.value.(string); ok {
					r := s.restoreContent(v, depth+1)
					if r != v {
						raw, _ := json.Marshal(r)
						edits = append(edits, rawEdit{leaf.start, leaf.end, raw})
					}
				}
			}
			for _, literal := range scanStructuredJSONLiterals(text).literals {
				if !literal.key {
					continue
				}
				var key string
				if err := json.Unmarshal([]byte(text[literal.start-1:literal.end+1]), &key); err != nil {
					continue
				}
				if restored := s.RestoreText(key); restored != key {
					raw, _ := json.Marshal(restored)
					edits = append(edits, rawEdit{literal.start - 1, literal.end + 1, raw})
				}
			}
			if raw, err := applyEdits([]byte(text), edits); err == nil {
				if _, err := readDocument(raw); err == nil {
					return string(raw)
				}
				return text
			}
		}
	}
	return s.RestoreText(text)
}

type TextRestorer struct {
	matcher *tokenMatcher
	pending string
	closed  bool
}

func (s *Session) NewTextRestorer() *TextRestorer {
	return &TextRestorer{matcher: newMatcher(s.pairs())}
}
func (r *TextRestorer) Push(chunk string) string {
	if r.closed {
		return chunk
	}
	r.pending += chunk
	out, pending := r.matcher.consume(r.pending, false)
	r.pending = pending
	return out
}
func (r *TextRestorer) Flush() string {
	if r.closed {
		return ""
	}
	r.closed = true
	out, _ := r.matcher.consume(r.pending, true)
	r.pending = ""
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
func MarshalSession(s *Session) ([]byte, error) {
	if s == nil {
		return json.MarshalIndent(Session{Version: 2, Entries: []Entry{}}, "", "  ")
	}
	copy := *s
	if copy.Entries == nil {
		copy.Entries = []Entry{}
	}
	return json.MarshalIndent(copy, "", "  ")
}
