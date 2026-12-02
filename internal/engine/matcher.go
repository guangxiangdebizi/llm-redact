package engine

type restoreNode struct {
	edges    map[byte]int
	value    string
	terminal bool
}
type tokenMatcher struct{ nodes []restoreNode }

func newMatcher(pairs []string) *tokenMatcher {
	m := &tokenMatcher{nodes: []restoreNode{{edges: map[byte]int{}}}}
	for i := 0; i < len(pairs); i += 2 {
		state := 0
		for j := 0; j < len(pairs[i]); j++ {
			c := pairs[i][j]
			next, ok := m.nodes[state].edges[c]
			if !ok {
				next = len(m.nodes)
				m.nodes = append(m.nodes, restoreNode{edges: map[byte]int{}})
				m.nodes[state].edges[c] = next
			}
			state = next
		}
		m.nodes[state].value = pairs[i+1]
		m.nodes[state].terminal = true
	}
	return m
}
func (m *tokenMatcher) match(s string, final bool) (string, int, bool) {
	state := 0
	for i := 0; i < len(s); i++ {
		next, ok := m.nodes[state].edges[s[i]]
		if !ok {
			return "", 0, false
		}
		state = next
		if m.nodes[state].terminal {
			return m.nodes[state].value, i + 1, false
		}
	}
	return "", 0, !final && state != 0
}
func (m *tokenMatcher) consume(s string, final bool) (string, string) {
	out := make([]byte, 0, len(s))
	i := 0
	for i < len(s) {
		v, n, partial := m.match(s[i:], final)
		if partial {
			break
		}
		if n > 0 {
			out = append(out, v...)
			i += n
		} else {
			out = append(out, s[i])
			i++
		}
	}
	return string(out), s[i:]
}
