package engine

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
)

type streamEvent struct {
	lines   []string
	data    []byte
	changes map[string]string
	pieces  []*streamPiece
}
type streamPiece struct {
	event           *streamEvent
	path, remaining string
	output          []byte
}
type streamLane struct {
	pieces                               []*streamPiece
	jsonMode, started, inString, escaped bool
}

func (l *streamLane) advance(c byte) {
	if !l.started && c != ' ' && c != '\n' && c != '\r' && c != '\t' {
		l.started = true
		l.jsonMode = c == '{' || c == '['
	}
	if !l.jsonMode {
		return
	}
	if l.inString {
		if l.escaped {
			l.escaped = false
		} else if c == '\\' {
			l.escaped = true
		} else if c == '"' {
			l.inString = false
		}
	} else if c == '"' {
		l.inString = true
	}
}

// drain writes replacements into the piece where the token started. Later
// pieces lose only the consumed token bytes; event ordering stays unchanged.
func (l *streamLane) drain(pairs []string, final bool) {
	var b strings.Builder
	for _, p := range l.pieces {
		b.WriteString(p.remaining)
	}
	s := b.String()
	consumed := 0
	owner := 0
	offset := 0
	for consumed < len(s) {
		for owner < len(l.pieces) && offset >= len(l.pieces[owner].remaining) {
			offset -= len(l.pieces[owner].remaining)
			owner++
		}
		if owner == len(l.pieces) {
			break
		}
		p := l.pieces[owner]
		rest := s[consumed:]
		matched := false
		partial := false
		for i := 0; i < len(pairs); i += 2 {
			if strings.HasPrefix(rest, pairs[i]) {
				value := pairs[i+1]
				if l.jsonMode && l.inString {
					raw, _ := json.Marshal(value)
					value = string(raw[1 : len(raw)-1])
				}
				p.output = append(p.output, value...)
				consumed += len(pairs[i])
				offset += len(pairs[i])
				matched = true
				break
			}
			if !final && strings.HasPrefix(pairs[i], rest) {
				partial = true
			}
		}
		if matched {
			continue
		}
		if partial {
			break
		}
		p.output = append(p.output, s[consumed])
		l.advance(s[consumed])
		consumed++
		offset++
	}
	left := consumed
	for _, p := range l.pieces {
		take := min(left, len(p.remaining))
		p.remaining = p.remaining[take:]
		left -= take
		p.event.changes[p.path] = string(p.output)
	}
	n := 0
	for _, p := range l.pieces {
		if p.remaining != "" {
			l.pieces[n] = p
			n++
		}
	}
	l.pieces = l.pieces[:n]
}
func objectMap(v any) map[string]any { m, _ := v.(map[string]any); return m }
func array(v any) []any              { a, _ := v.([]any); return a }
func indexString(v any, fallback int) string {
	if n, ok := v.(json.Number); ok {
		return string(n)
	}
	return strconv.Itoa(fallback)
}

type deltaField struct{ path, channel, text string }

func deltaFields(protocol ProtocolID, root map[string]any) ([]deltaField, []string, bool) {
	var out []deltaField
	var flush []string
	add := func(m map[string]any, key, path, lane string) {
		if s, ok := m[key].(string); ok {
			out = append(out, deltaField{path + "/" + key, lane, s})
		}
	}
	switch protocol {
	case ProtocolOpenAIChat:
		for i, v := range array(root["choices"]) {
			c := objectMap(v)
			prefix := "c:" + indexString(c["index"], i) + ":"
			path := "/choices/" + strconv.Itoa(i)
			d := objectMap(c["delta"])
			for _, k := range []string{"content", "refusal", "reasoning_content", "reasoning"} {
				add(d, k, path+"/delta", prefix+k)
			}
			for j, v := range array(d["tool_calls"]) {
				t := objectMap(v)
				add(objectMap(t["function"]), "arguments", path+"/delta/tool_calls/"+strconv.Itoa(j)+"/function", prefix+"tool:"+indexString(t["index"], j))
			}
			add(objectMap(d["function_call"]), "arguments", path+"/delta/function_call", prefix+"legacy_tool")
			if c["finish_reason"] != nil {
				flush = append(flush, prefix)
			}
		}
	case ProtocolAnthropicMessages:
		typ, _ := root["type"].(string)
		prefix := "a:" + indexString(root["index"], 0) + ":"
		if typ == "content_block_delta" {
			d := objectMap(root["delta"])
			for _, k := range []string{"text", "thinking", "partial_json"} {
				add(d, k, "/delta", prefix+k)
			}
		}
		if typ == "content_block_stop" {
			flush = append(flush, prefix)
		}
		return out, flush, typ == "message_stop"
	case ProtocolOpenAIResponses, ProtocolOpenAIResponsesCompact:
		typ, _ := root["type"].(string)
		prefix := "r:" + indexString(root["output_index"], 0) + ":" + indexString(root["content_index"], 0) + ":"
		switch typ {
		case "response.output_text.delta", "response.refusal.delta", "response.function_call_arguments.delta", "response.reasoning_summary_text.delta":
			add(root, "delta", "", prefix+strings.TrimSuffix(typ, ".delta"))
		case "response.output_text.done", "response.refusal.done", "response.function_call_arguments.done", "response.reasoning_summary_text.done":
			flush = append(flush, prefix)
		}
		return out, flush, typ == "response.completed" || typ == "response.failed" || typ == "response.incomplete"
	case ProtocolGoogleGenerateContent:
		for i, v := range array(root["candidates"]) {
			c := objectMap(v)
			prefix := "g:" + indexString(c["index"], i) + ":"
			content := objectMap(c["content"])
			for j, v := range array(content["parts"]) {
				p := objectMap(v)
				add(p, "text", "/candidates/"+strconv.Itoa(i)+"/content/parts/"+strconv.Itoa(j), prefix+strconv.Itoa(j))
			}
			if c["finishReason"] != nil || c["finish_reason"] != nil {
				flush = append(flush, prefix)
			}
		}
	}
	return out, flush, false
}
func eventReady(e *streamEvent) bool {
	for _, p := range e.pieces {
		if p.remaining != "" {
			return false
		}
	}
	return true
}
func writeEvent(w io.Writer, e *streamEvent) error {
	data := e.data
	if len(e.changes) > 0 {
		d, err := readDocument(data)
		if err != nil {
			return err
		}
		data, err = d.replace(e.changes)
		if err != nil {
			return err
		}
	}
	inserted := false
	for _, line := range e.lines {
		if strings.HasPrefix(line, "data:") {
			if !inserted {
				if _, err := fmt.Fprintf(w, "data: %s\n", data); err != nil {
					return err
				}
				inserted = true
			}
			continue
		}
		if _, err := io.WriteString(w, line+"\n"); err != nil {
			return err
		}
	}
	if _, err := io.WriteString(w, "\n"); err != nil {
		return err
	}
	if f, ok := w.(interface{ Flush() }); ok {
		f.Flush()
	}
	return nil
}

// RestoreSSE parses complete events, but buffers only unresolved token prefixes
// per semantic channel. It never joins text from different choices or tools.
func (s *Session) RestoreSSE(ctx context.Context, protocol ProtocolID, r io.Reader, w io.Writer) error {
	if _, ok := responseRoots(protocol); !ok {
		return ErrUnsafeInput
	}
	pairs := s.pairs()
	lanes := map[string]*streamLane{}
	var queue []*streamEvent
	buffered := 0
	flush := func(prefix string) {
		for id, l := range lanes {
			if strings.HasPrefix(id, prefix) {
				l.drain(pairs, true)
				delete(lanes, id)
			}
		}
	}
	emit := func() error {
		for len(queue) > 0 && eventReady(queue[0]) {
			e := queue[0]
			if err := writeEvent(w, e); err != nil {
				return err
			}
			buffered -= len(e.data)
			queue = queue[1:]
		}
		return nil
	}
	process := func(lines []string) error {
		e := &streamEvent{lines: append([]string(nil), lines...), changes: map[string]string{}}
		var data []string
		for _, line := range lines {
			if strings.HasPrefix(line, "data:") {
				v := strings.TrimPrefix(line, "data:")
				v = strings.TrimPrefix(v, " ")
				data = append(data, v)
			}
		}
		e.data = []byte(strings.Join(data, "\n"))
		if len(data) > 0 && string(e.data) != "[DONE]" {
			d, err := readDocument(e.data)
			if err != nil {
				return err
			}
			root, ok := d.tree.(map[string]any)
			if !ok {
				return ErrUnsafeInput
			}
			fields, prefixes, final := deltaFields(protocol, root)
			for _, f := range fields {
				p := &streamPiece{event: e, path: f.path, remaining: f.text}
				e.pieces = append(e.pieces, p)
				l := lanes[f.channel]
				if l == nil {
					l = &streamLane{}
					lanes[f.channel] = l
				}
				l.pieces = append(l.pieces, p)
				l.drain(pairs, false)
			}
			for _, p := range prefixes {
				flush(p)
			}
			if final {
				flush("")
			}
			// Snapshot fields restore independently; incremental fields are
			// overwritten by their channel pieces when this event is emitted.
			restored, err := s.RestoreResponse(protocol, e.data)
			if err != nil {
				return err
			}
			e.data = restored
		} else if string(e.data) == "[DONE]" {
			flush("")
		}
		queue = append(queue, e)
		buffered += len(e.data)
		if buffered > 8<<20 || len(queue) > 1024 {
			return fmt.Errorf("SSE pending event limit")
		}
		return emit()
	}
	reader := bufio.NewReaderSize(r, 4096)
	var lines []string
	var line strings.Builder
	eventBytes := 0
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		fragment, err := reader.ReadSlice('\n')
		line.Write(fragment)
		eventBytes += len(fragment)
		if eventBytes > 1<<20 {
			return fmt.Errorf("SSE event limit")
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if line.Len() > 0 {
			v := strings.TrimSuffix(strings.TrimSuffix(line.String(), "\n"), "\r")
			line.Reset()
			if v == "" {
				if len(lines) > 0 {
					if err := process(lines); err != nil {
						return err
					}
					lines = nil
				}
				eventBytes = 0
			} else {
				lines = append(lines, v)
			}
		}
		if err != nil {
			if err != io.EOF {
				return err
			}
			if len(lines) > 0 {
				if err := process(lines); err != nil {
					return err
				}
			}
			flush("")
			return emit()
		}
	}
}
