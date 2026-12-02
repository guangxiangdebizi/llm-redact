package redact_test

import (
	"fmt"
	"strings"
	"testing"

	redact "github.com/guangxiangdebizi/llm-redact"
)

func ExampleNew() {
	engine, _ := redact.New(redact.Options{})
	result, _ := engine.RedactRequest(redact.OpenAIChat, []byte(`{"messages":[{"role":"user","content":"13900000000"}]}`))
	fmt.Println(result.Decision, strings.Contains(string(result.Body), "13900000000"))
	// Output: redact false
}
func TestPublicAPIRegistry(t *testing.T) {
	engine, err := redact.New(redact.Options{})
	if err != nil || len(engine.KindRegistry()) < 15 || len(engine.DetectorIDs()) == 0 || len(redact.Kinds()) < 15 {
		t.Fatal(engine, err)
	}
}
