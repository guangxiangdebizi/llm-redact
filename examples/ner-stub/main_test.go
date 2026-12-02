package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	redact "github.com/guangxiangdebizi/llm-redact"
)

func TestStubWithActualExternalDetector(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(detect))
	defer s.Close()
	engine, err := redact.New(redact.Options{Policy: redact.Policy{Kinds: map[redact.Kind]redact.KindPolicy{"private_person": {Enabled: redact.Bool(true)}}}, External: []redact.ExternalConfig{{ID: "ner", URL: s.URL, Kinds: []redact.Kind{"private_person"}}}})
	if err != nil {
		t.Fatal(err)
	}
	result, err := engine.RedactRequest(redact.OpenAIResponses, []byte(`{"input":"前示例人物甲后"}`))
	if err != nil || len(result.Findings) != 1 || result.Findings[0].Start != len("前") {
		t.Fatal(result, err)
	}
	var out struct {
		Input string `json:"input"`
	}
	if err = json.Unmarshal(result.Body, &out); err != nil || result.Session.RestoreText(out.Input) != "前示例人物甲后" {
		t.Fatal(out, err)
	}
}
