package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	redact "github.com/guangxiangdebizi/llm-redact"
)

func TestProxyActualHTTPJSONAndSSE(t *testing.T) {
	for _, stream := range []bool{false, true} {
		t.Run(fmt.Sprint(stream), func(t *testing.T) {
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				raw, err := io.ReadAll(r.Body)
				if err != nil {
					t.Error(err)
				}
				if strings.Contains(string(raw), "13900000000") || strings.Contains(string(raw), "Q7mR2vZ9pL4nX8cK1dF6") || strings.Contains(string(raw), "li@corp-example.cn") {
					t.Error("upstream received original")
				}
				if r.Header.Get("Accept-Encoding") != "identity" {
					t.Error("compression")
				}
				var request struct {
					User     string            `json:"user"`
					Metadata map[string]string `json:"metadata"`
					Messages []struct {
						Content string `json:"content"`
						Name    string `json:"name"`
					} `json:"messages"`
				}
				if err := json.Unmarshal(raw, &request); err != nil {
					t.Error(err)
				}
				text := request.Messages[0].Content
				if request.User == "" || request.User != request.Metadata["contact"] || request.User != request.Messages[0].Name || !strings.Contains(text, request.User) {
					t.Error("metadata and content did not share a placeholder", string(raw))
				}
				if stream {
					w.Header().Set("Content-Type", "text/event-stream")
					for _, piece := range []string{text[:16], text[16:]} {
						chunk, _ := json.Marshal(map[string]any{"choices": []any{map[string]any{"index": 0, "delta": map[string]any{"content": piece}}}})
						fmt.Fprintf(w, "data: %s\n\n", chunk)
						w.(http.Flusher).Flush()
					}
					fmt.Fprint(w, "data: [DONE]\n\n")
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]string{"content": text}}}})
			}))
			defer upstream.Close()
			target, _ := url.Parse(upstream.URL)
			engine, _ := redact.New(redact.Options{})
			p := httptest.NewServer(&proxy{engine: engine, target: target, client: upstream.Client()})
			defer p.Close()
			response, err := http.Post(p.URL+"/v1/chat/completions", "application/json", strings.NewReader(`{"user":"li@corp-example.cn","metadata":{"contact":"li@corp-example.cn"},"messages":[{"role":"user","name":"li@corp-example.cn","content":"13900000000 api_key=Q7mR2vZ9pL4nX8cK1dF6 li@corp-example.cn"}]}`))
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			raw, err := io.ReadAll(response.Body)
			if err != nil || response.StatusCode != 200 || !strings.Contains(string(raw), "13900000000") || strings.Contains(string(raw), "Q7mR2vZ9pL4nX8cK1dF6") || strings.Contains(string(raw), "li@corp-example.cn") || !strings.Contains(string(raw), "@private.invalid") {
				t.Fatal(response.StatusCode, string(raw), err)
			}
		})
	}
}
func TestProxyRejectsBlockedRequestBeforeForward(t *testing.T) {
	called := false
	upstream := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	defer upstream.Close()
	target, _ := url.Parse(upstream.URL)
	engine, _ := redact.New(redact.Options{Policy: redact.Policy{Action: redact.Block}})
	p := &proxy{engine: engine, target: target, client: upstream.Client()}
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/v1/chat/completions", strings.NewReader(`{"messages":[{"content":"13900000000"}]}`))
	p.ServeHTTP(w, r)
	if w.Code != 403 || called {
		t.Fatal(w.Code, called)
	}
}
