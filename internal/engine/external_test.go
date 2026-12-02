package engine

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestExternalProtocolFilteringAndHeaders(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.Header.Get("X-Detector-Key") != generatedSecret {
			t.Error("wrong request")
		}
		var req struct {
			Segments []Segment `json:"segments"`
			Kinds    []Kind    `json:"kinds"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
		}
		if len(req.Segments) != 1 || req.Segments[0].ID != 0 || req.Segments[0].Text != "前甲后" || len(req.Kinds) != 1 {
			t.Error(req)
		}
		fmt.Fprint(w, `{"findings":[{"segment":0,"start":3,"end":6,"kind":"private_person","confidence":0.93},{"segment":0,"start":1,"end":6,"kind":"private_person","confidence":0.93},{"segment":0,"start":3,"end":99,"kind":"private_person","confidence":0.93},{"segment":9,"start":3,"end":6,"kind":"private_person","confidence":0.93},{"segment":0,"start":3,"end":6,"kind":"other","confidence":0.93},{"segment":0,"start":3,"end":6,"kind":"private_person","confidence":1.1}]}`)
	}))
	defer server.Close()
	d, err := NewExternal(ExternalConfig{ID: "ner", URL: server.URL, Kinds: []Kind{"private_person"}, Headers: map[string]string{"X-Detector-Key": generatedSecret}})
	if err != nil {
		t.Fatal(err)
	}
	fs, err := d.Detect(t.Context(), []Segment{{ID: 0, Text: "前甲后", Value: "前甲后"}})
	if err != nil || len(fs) != 1 || fs[0].Start != 3 {
		t.Fatal(fs, err)
	}
}
func TestExternalErrorsTimeoutAndRedirect(t *testing.T) {
	for _, mode := range []string{"status", "invalid", "timeout", "redirect"} {
		t.Run(mode, func(t *testing.T) {
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch mode {
				case "status":
					w.WriteHeader(503)
				case "invalid":
					fmt.Fprint(w, "{")
				case "timeout":
					time.Sleep(25 * time.Millisecond)
					fmt.Fprint(w, `{"findings":[]}`)
				case "redirect":
					http.Redirect(w, r, "/other", 302)
				}
			}))
			defer s.Close()
			for _, onError := range []string{"", "block", "skip"} {
				cfg := ExternalConfig{ID: "ner", URL: s.URL, Kinds: []Kind{"private_person"}, OnError: onError, TimeoutMS: 5}
				d, err := NewExternal(cfg)
				if err != nil {
					t.Fatal(err)
				}
				fs, err := d.Detect(t.Context(), nil)
				if (err == nil) != (onError == "skip") || len(fs) != 0 {
					t.Fatal(onError, fs, err)
				}
			}
		})
	}
	for _, cfg := range []ExternalConfig{{ID: "ner", URL: "file:///detect", Kinds: []Kind{"private_person"}}, {ID: "ner", URL: "https://example.com", Kinds: []Kind{"private_person"}, TimeoutMS: 60001}, {ID: "ner", URL: "https://example.com", Kinds: []Kind{"private_person"}, TimeoutMS: -1}, {ID: "ner", URL: "https://example.com", Kinds: []Kind{"private_person"}, OnError: "open"}} {
		if _, err := NewExternal(cfg); err == nil {
			t.Fatal(cfg)
		}
	}
}
