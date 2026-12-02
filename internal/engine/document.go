package engine

import (
	"bytes"
	"encoding/json"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

const maxJSONDepth = 128

type InspectionOptions struct{ InspectToolDeclarations, SkipAdditionalTools bool }
type extractedSegment struct {
	Segment
	validateStructuredJSON bool
}
type jsonDocument struct {
	body   []byte
	tree   any
	leaves []jsonLeaf
}
type jsonLeaf struct {
	start, end int
	path, key  string
	value      any
}

func jsonIndex(i int) string { return strconv.Itoa(i) }
func escapeJSONPointer(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "~", "~0"), "/", "~1")
}
func isJSONNumberByte(c byte) bool { return strings.ContainsRune("0123456789eE+.-", rune(c)) }
func isJSONWhitespace(c byte) bool { return c == ' ' || c == '\t' || c == '\r' || c == '\n' }
func validStructuredJSON(s string) bool {
	t := strings.TrimSpace(s)
	return (strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[")) && json.Valid([]byte(t))
}

// readDocument retains literal spans so unrelated JSON bytes never change.
func readDocument(body []byte) (jsonDocument, error) {
	if !utf8.Valid(body) {
		return jsonDocument{}, ErrUnsafeInput
	}
	tree, dup, err := parsePrivacyJSON(body, true)
	if err != nil || dup {
		return jsonDocument{}, ErrUnsafeInput
	}
	d := jsonDocument{body: body, tree: tree}
	p := privacyJSONParser{body: body, materialize: true}
	var walk func(string, string)
	walk = func(path, key string) {
		p.whitespace()
		start := p.position
		switch body[p.position] {
		case '{':
			p.position++
			p.whitespace()
			for body[p.position] != '}' {
				k := p.string(true)
				p.whitespace()
				p.position++
				walk(path+"/"+escapeJSONPointer(k), k)
				p.whitespace()
				if body[p.position] == ',' {
					p.position++
					p.whitespace()
				}
			}
			p.position++
		case '[':
			p.position++
			p.whitespace()
			i := 0
			for body[p.position] != ']' {
				walk(path+"/"+strconv.Itoa(i), "")
				i++
				p.whitespace()
				if body[p.position] == ',' {
					p.position++
					p.whitespace()
				}
			}
			p.position++
		default:
			v, _ := p.value(0)
			d.leaves = append(d.leaves, jsonLeaf{start, p.position, path, key, v})
		}
	}
	walk("", "")
	return d, nil
}
func extractDocument(protocol ProtocolID, body []byte, opt InspectionOptions) (jsonDocument, []extractedSegment, error) {
	roots, ok := requestRoots(protocol, opt)
	if !ok {
		return jsonDocument{}, nil, ErrUnsafeInput
	}
	d, err := readDocument(body)
	if err != nil {
		return d, nil, err
	}
	root, ok := d.tree.(map[string]any)
	if !ok {
		return d, nil, ErrUnsafeInput
	}
	var e extraction
	for _, r := range roots {
		if v, ok := root[r.key]; ok {
			e.walk(v, "/"+escapeJSONPointer(r.key), 1, r.at, scope{})
		}
	}
	// Participant names are request metadata, independent of content segments.
	if protocol == ProtocolOpenAIChat {
		e.walk(root["messages"], "/messages", 1, listOf(named("name")), scope{})
	}
	for i := range e.segments {
		e.segments[i].ID = i
		e.segments[i].Text = e.segments[i].Value
		e.segments[i].Structured = e.segments[i].validateStructuredJSON
		if e.segments[i].Structured {
			nested, err := readDocument([]byte(e.segments[i].Value))
			if err != nil {
				return d, nil, err
			}
			e.segments[i].structuredDoc = &nested
		}
	}
	return d, e.segments, nil
}

type rawEdit struct {
	start, end int
	raw        []byte
}

func applyEdits(body []byte, edits []rawEdit) ([]byte, error) {
	sort.Slice(edits, func(i, j int) bool { return edits[i].start < edits[j].start })
	var b bytes.Buffer
	pos := 0
	for _, e := range edits {
		if e.start < pos || e.end > len(body) || e.start > e.end {
			return nil, ErrUnsafeInput
		}
		b.Write(body[pos:e.start])
		b.Write(e.raw)
		pos = e.end
	}
	b.Write(body[pos:])
	return b.Bytes(), nil
}
func (d jsonDocument) replace(values map[string]string) ([]byte, error) {
	edits := make([]rawEdit, 0, len(values))
	for _, l := range d.leaves {
		if v, ok := values[l.path]; ok {
			raw, err := json.Marshal(v)
			if err != nil {
				return nil, err
			}
			edits = append(edits, rawEdit{l.start, l.end, raw})
		}
	}
	if len(edits) != len(values) {
		return nil, ErrUnsafeInput
	}
	return applyEdits(d.body, edits)
}
func isNonTextMediaChild(parent map[string]any, key string, child any, typ string) bool {
	mime := parent["mimeType"] != nil || parent["mime_type"] != nil
	media := typ == "image" || typ == "audio" || typ == "base64" || typ == "inputimage" || typ == "imageurl" || typ == "inputaudio" || typ == "blob" || typ == "binary"
	switch key {
	case "inlinedata", "filedata", "inputaudio", "imageurl":
		return true
	case "data", "bytes", "blob", "b64json", "fileuri", "url":
		return mime || media
	case "source":
		m, ok := child.(map[string]any)
		return media || ok && (m["type"] == "base64" || m["type"] == "url")
	}
	return false
}
