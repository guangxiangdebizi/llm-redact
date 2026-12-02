package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLICompleteRoundTripAndDryRun(t *testing.T) {
	mapping := filepath.Join(t.TempDir(), "session.json")
	body := `{"messages":[{"role":"user","content":"13900000000"}]}`
	var out bytes.Buffer
	if err := run([]string{"scan"}, strings.NewReader("13900000000"), &out); err != nil || !strings.Contains(out.String(), "cn_mobile") {
		t.Fatal(out.String(), err)
	}
	out.Reset()
	if err := run([]string{"redact", "--protocol", "openai-chat", "--map", mapping}, strings.NewReader(body), &out); err != nil || strings.Contains(out.String(), "13900000000") {
		t.Fatal(out.String(), err)
	}
	var request struct {
		Messages []struct {
			Content string `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(out.Bytes(), &request); err != nil {
		t.Fatal(err)
	}
	token := request.Messages[0].Content
	response := `{"choices":[{"message":{"content":"` + token + `"}}]}`
	out.Reset()
	if err := run([]string{"restore", "--protocol", "openai-chat", "--map", mapping}, strings.NewReader(response), &out); err != nil || !strings.Contains(out.String(), "13900000000") {
		t.Fatal(out.String(), err)
	}
	out.Reset()
	if err := run([]string{"dry-run"}, strings.NewReader("13900000000"), &out); err != nil || !strings.Contains(out.String(), `"decision":"redact"`) {
		t.Fatal(out.String(), err)
	}
	if err := run([]string{"redact", "--protocol", "openai-chat", "--map", mapping}, strings.NewReader(body), &out); err == nil {
		t.Fatal("overwrote mapping")
	}
	if _, err := os.Stat(mapping); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	input := `data: {"choices":[{"index":0,"delta":{"content":"` + token[:8] + `"}}]}` + "\n\n" + `data: {"choices":[{"index":0,"delta":{"content":"` + token[8:] + `"}}]}` + "\n\ndata: [DONE]\n\n"
	if err := run([]string{"restore", "--sse", "--protocol", "openai-chat", "--map", mapping}, strings.NewReader(input), &out); err != nil || !strings.Contains(out.String(), "13900000000") {
		t.Fatal(out.String(), err)
	}
}
func TestCLIInvalidCommandsAndArguments(t *testing.T) {
	for _, args := range [][]string{nil, {"unknown"}, {"redact"}, {"restore"}, {"scan", "extra"}, {"scan", "--unknown"}, {"scan", "--config", "does-not-exist.json"}} {
		if err := run(args, strings.NewReader("{}"), &bytes.Buffer{}); err == nil {
			t.Fatal(args)
		}
	}
}

func TestCLIFix1ExamplesAndEmptyArrays(t *testing.T) {
	for _, tt := range []struct{ command, input, want string }{
		{"scan", "a@b.cn", `"action":"redact"`},
		{"scan", "redis://:Pa55w0rd@cache.lan:6379", `"rule":"url_password"`},
		{"scan", "11010119900307451X", `"suppression":"overlapped_by:cn_id_card"`},
		{"scan", "ordinary text", "[]\n"},
		{"dry-run", "ordinary text", `"findings":[]`},
		{"dry-run", "a@b.cn", "@private.invalid"},
	} {
		var out bytes.Buffer
		if err := run([]string{tt.command}, strings.NewReader(tt.input), &out); err != nil || !strings.Contains(out.String(), tt.want) {
			t.Fatal(tt, out.String(), err)
		}
		if tt.input == "ordinary text" && strings.Contains(out.String(), "null") {
			t.Fatal(out.String())
		}
		if strings.HasPrefix(tt.input, "redis://") && strings.Contains(out.String(), `"kind":"email"`) {
			t.Fatal("URL userinfo reported as email", out.String())
		}
	}
	var out bytes.Buffer
	mapping := filepath.Join(t.TempDir(), "empty.json")
	if err := run([]string{"redact", "--protocol", "openai-chat", "--map", mapping}, strings.NewReader(`{"messages":[]}`), &out); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(mapping)
	if err != nil || !bytes.Contains(raw, []byte(`"entries": []`)) || !bytes.Contains(raw, []byte(`"version": 2`)) {
		t.Fatal(string(raw), err)
	}
}
