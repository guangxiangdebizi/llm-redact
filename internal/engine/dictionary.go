package engine

import (
	"context"
	"fmt"
	"unicode"
	"unicode/utf8"
)

type DictionaryConfig struct {
	ID            string   `json:"id"`
	Kind          Kind     `json:"kind"`
	Words         []string `json:"words"`
	CaseSensitive bool     `json:"case_sensitive"`
	WholeWord     bool     `json:"whole_word"`
}
type acNode struct {
	edges  map[byte]int
	fail   int
	output []int
	table  int
}

// Persistent byte transitions inherit the failure state's complete table.
// Eight binary steps replace failure-link traversal without 256 entries/state.
type byteTransition struct {
	child [2]int
	value int
}
type dictionary struct {
	cfg    DictionaryConfig
	nodes  []acNode
	tables []byteTransition
}

func foldASCII(s string) string {
	changed := false
	for i := 0; i < len(s); i++ {
		if s[i] >= 'A' && s[i] <= 'Z' {
			changed = true
			break
		}
	}
	if !changed {
		return s
	}
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}
func (d *dictionary) lookup(root int, c byte) int {
	for bit := 7; bit >= 0; bit-- {
		root = d.tables[root].child[(c>>bit)&1]
	}
	return d.tables[root].value
}
func (d *dictionary) set(root int, c byte, bit int, value int) int {
	n := d.tables[root]
	idx := len(d.tables)
	d.tables = append(d.tables, n)
	if bit < 0 {
		d.tables[idx].value = value
		return idx
	}
	k := (c >> bit) & 1
	child := d.set(n.child[k], c, bit-1, value)
	d.tables[idx].child[k] = child
	return idx
}
func NewDictionary(cfg DictionaryConfig) (Detector, error) {
	if !validID(cfg.ID) || !validID(string(cfg.Kind)) {
		return nil, fmt.Errorf("invalid dictionary identity")
	}
	d := &dictionary{cfg: cfg, nodes: []acNode{{edges: map[byte]int{}}}, tables: []byteTransition{{}}}
	seen := map[string]bool{}
	for _, s := range cfg.Words {
		if s == "" {
			continue
		}
		if !utf8.ValidString(s) {
			return nil, fmt.Errorf("dictionary contains invalid UTF-8")
		}
		if !cfg.CaseSensitive {
			s = foldASCII(s)
		}
		if seen[s] {
			continue
		}
		seen[s] = true
		state := 0
		for i := 0; i < len(s); i++ {
			c := s[i]
			next, ok := d.nodes[state].edges[c]
			if !ok {
				next = len(d.nodes)
				d.nodes = append(d.nodes, acNode{edges: map[byte]int{}})
				d.nodes[state].edges[c] = next
			}
			state = next
		}
		d.nodes[state].output = append(d.nodes[state].output, len(s))
	}
	for c, n := range d.nodes[0].edges {
		d.nodes[0].table = d.set(d.nodes[0].table, c, 7, n)
	}
	queue := make([]int, 0, len(d.nodes))
	for _, n := range d.nodes[0].edges {
		queue = append(queue, n)
	}
	for at := 0; at < len(queue); at++ {
		n := queue[at]
		f := d.nodes[n].fail
		table := d.nodes[f].table
		d.nodes[n].output = append(d.nodes[n].output, d.nodes[f].output...)
		for c, child := range d.nodes[n].edges {
			table = d.set(table, c, 7, child)
		}
		d.nodes[n].table = table
		for c, child := range d.nodes[n].edges {
			d.nodes[child].fail = d.lookup(d.nodes[f].table, c)
			queue = append(queue, child)
		}
	}
	return d, nil
}
func wordRune(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' }
func wholeWord(s string, a, b int) bool {
	if a > 0 {
		r, _ := utf8.DecodeLastRuneInString(s[:a])
		if wordRune(r) {
			return false
		}
	}
	if b < len(s) {
		r, _ := utf8.DecodeRuneInString(s[b:])
		if wordRune(r) {
			return false
		}
	}
	return true
}
func (d *dictionary) Detect(ctx context.Context, segs []Segment) ([]Finding, error) {
	segs = normalizeSegments(segs)
	var out []Finding
	for si, seg := range segs {
		s := seg.Value
		if !d.cfg.CaseSensitive {
			s = foldASCII(s)
		}
		state := 0
		for i := 0; i < len(s); i++ {
			if i%4096 == 0 {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
			}
			state = d.lookup(d.nodes[state].table, s[i])
			end := i + 1
			for _, size := range d.nodes[state].output {
				start := end - size
				if !runeBoundary(s, start) || !runeBoundary(s, end) || d.cfg.WholeWord && !wholeWord(s, start, end) {
					continue
				}
				out = append(out, Finding{Segment: si, Start: start, End: end, Kind: d.cfg.Kind, Confidence: 1, Rule: "dictionary"})
			}
		}
	}
	return out, nil
}
