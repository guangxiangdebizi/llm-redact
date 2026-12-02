// Command ner-stub demonstrates byte-indexed external findings, not a NER model.
package main

import (
	"encoding/json"
	"net/http"
	"strings"

	redact "github.com/guangxiangdebizi/llm-redact"
)

func detect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", 405)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var request struct {
		Segments []redact.Segment `json:"segments"`
		Kinds    []redact.Kind    `json:"kinds"`
	}
	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		http.Error(w, "invalid JSON", 400)
		return
	}
	findings := []redact.Finding{}
	for _, kind := range request.Kinds {
		if kind != "private_person" {
			continue
		}
		for _, segment := range request.Segments {
			for offset := 0; offset < len(segment.Text); {
				i := strings.Index(segment.Text[offset:], "示例人物甲")
				if i < 0 {
					break
				}
				start := offset + i
				end := start + len("示例人物甲")
				findings = append(findings, redact.Finding{Segment: segment.ID, Start: start, End: end, Kind: kind, Confidence: .93})
				offset = end
			}
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		Findings []redact.Finding `json:"findings"`
	}{findings})
}
func main() {
	http.HandleFunc("/detect", detect)
	if err := http.ListenAndServe("localhost:8091", nil); err != nil {
		panic(err)
	}
}
