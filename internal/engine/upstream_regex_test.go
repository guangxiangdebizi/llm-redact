// SPDX-License-Identifier: Apache-2.0
// Derived from AstrLink; see docs/PROVENANCE.md. Modified for this library.
package engine

import (
	"context"
	"slices"
	"strings"
	"testing"
)

func TestRegexDetectorFindsHighConfidenceKinds(t *testing.T) {
	tests := []struct {
		name  string
		value string
		kind  Kind
	}{
		{name: "email", value: "contact user@example.com now", kind: "email"},
		{name: "international phone", value: "call +99 0000 0000 today", kind: "phone"},
		{name: "formatted phone", value: "call (999) 000-0000", kind: "phone"},
		{name: "account context", value: "account number: 12345678901", kind: "account"},
		{name: "iban", value: "wire to GB82WEST12345698765432", kind: "account"},
		{name: "payment card", value: "card 4242 4242 4242 4242", kind: "payment_card"},
		{name: "ipv4", value: "host 192.0.2.4", kind: "ip_address"},
		{name: "ipv6", value: "host 2001:db8::1", kind: "ip_address"},
		{name: "compressed ipv6", value: "host 2001:db8::", kind: "ip_address"},
		{name: "url", value: "open https://private.example/path?q=1", kind: "url"},
		{name: "provider secret", value: "key sk-proj-abcdefghijklmnopqrstuvwxyz123456", kind: "common_secret"},
		{name: "assigned secret", value: "api_key=abcdefghijklmnop123456", kind: "common_secret"},
	}

	detector := builtins()
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			findings, err := detector.Detect(context.Background(), []Segment{{Path: "/input", Value: test.value}})
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, finding := range findings {
				if finding.Kind == test.kind {
					found = true
					if finding.Start < 0 || finding.End > len(test.value) || finding.Start >= finding.End {
						t.Fatalf("invalid finding = %#v", finding)
					}
				}
			}
			if !found {
				t.Fatalf("findings = %#v, want kind %q", findings, test.kind)
			}
		})
	}
}

func TestRegexDetectorRejectsLowConfidenceNumericFalsePositives(t *testing.T) {
	value := "ids 1234567890, card 4242 4242 4242 4241, ip 999.999.1.1; code std::vector foo::bar abc::def x2001:db8::1y"
	findings, err := builtins().Detect(context.Background(), []Segment{{Path: "/prompt", Value: value}})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Fatalf("low-confidence findings = %#v", findings)
	}
}

func TestRegexDetectorPreservesPackageVersionsAndSVGCoordinates(t *testing.T) {
	for _, value := range []string{
		`npx -y package-one@1.3.6 --acp`,
		`npx -y @scope/package-two@0.33.0 --acp`,
		`npx -y @scope/package-three@0.20.1 --acp`,
		`bun add package-four@3.0.46`,
		`npm install package@1.2.3-beta.1 other@v2.0.0`,
		`package@1.2.rc.1 package@1.2.beta-1`,
		`<path d="M0 0 c 175 105 101 38 184 51 328"/>`,
		`<path d="M0 0 c-18 1248 3 1319 4 1322 21 2"/>`,
		`<path d="M0 0 c 33 532 175 650 70 59 97 75"/>`,
		`duration=0.4242424242424242`,
		`id=4242424242424242.123`,
		`id=4242 4242 4242 4242 99`,
	} {
		t.Run(value, func(t *testing.T) {
			findings, err := builtins().Detect(t.Context(), []Segment{{Value: value}})
			if err != nil {
				t.Fatal(err)
			}
			if len(findings) != 0 {
				t.Fatalf("code produced privacy findings: %#v", findings)
			}
		})
	}
}

func TestRegexDetectorKeepsRealEmailAndCardCoverage(t *testing.T) {
	for _, test := range []struct {
		value string
		kind  Kind
	}{
		{"user+tag@team.example.com", "email"},
		{"user@EXAMPLE.COM", "email"},
		{"user@xn--bcher-kva.example", "email"},
		{"user@domain.xn--example", "email"},
		{"4242424242424242", "payment_card"},
		{"4242 4242 4242 4242", "payment_card"},
		{"4242-4242-4242-4242", "payment_card"},
		{"3782 822463 10005", "payment_card"},
		{"3056 930902 5904", "payment_card"},
		{"4222 2222 2222 2", "payment_card"},
		{"4000 0000 0000 0000 006", "payment_card"},
	} {
		t.Run(test.value, func(t *testing.T) {
			value := "Value: " + test.value + "."
			findings, err := builtins().Detect(t.Context(), []Segment{{Value: value}})
			if err != nil {
				t.Fatal(err)
			}
			if len(findings) != 1 || findings[0].Kind != test.kind ||
				value[findings[0].Start:findings[0].End] != test.value {
				t.Fatalf("findings = %#v, want complete %s span", findings, test.kind)
			}
		})
	}
}
func TestRegexDetectorHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := builtins().Detect(ctx, []Segment{{Value: "user@example.com"}}); err != context.Canceled {
		t.Fatalf("Detect error = %v", err)
	}
}

func TestRegexDetectorReportsEveryMatch(t *testing.T) {
	const count = 20_000
	findings, err := builtins().Detect(context.Background(), []Segment{{Value: strings.Repeat("a@b.example ", count)}})
	if err != nil || len(findings) != count {
		t.Fatalf("Detect found %d, err = %v", len(findings), err)
	}
}

func TestGenericSecretRulesSkipReferencesTemplatesAndPlaceholders(t *testing.T) {
	for _, text := range []string{
		"api_key = process.env.OPENAI_API_KEY",
		"apiKey: import.meta.env.VITE_OPENAI_KEY",
		"token = os.environ.get(\"GITHUB_TOKEN\")",
		"secret = settings.SECRET_KEY_2024",
		"auth_token: this.props.authToken2",
		"password = config.database.password1",
		"password = get_password_from_vault()",
		"token=load_token_v2(path)",
		"api_key=api_secrets_v2[\"openai\"]",
		"api_key=${OPENAI_API_KEY}",
		`token: "{{ secrets.GITHUB_TOKEN }}"`,
		"password: ${{ secrets.DB_PASSWORD }}",
		"token=prefix_1234567890${SUFFIX}",
		"token=abc123def456%SUFFIX%",
		"api_key=<your-api-key-0001>",
		"Authorization: Bearer ${TOKEN}",
		"api_key=your_api_key_here",
		"API_KEY=YOUR_API_KEY_1234",
		"token: xxxxxxxxxxxxxxxxxxxx",
		"token: xxxx-xxxx-xxxx-1234",
		"password=changeme123456",
		"api_key=test-key-12345678",
		"token: example-token-0123456789",
		"api_key: sample_key_000111222",
		"secret=REDACTED_VALUE_000",
		"api_key=dummy_secret_value_42",
		"token=fake_token_for_ci_42",
		"Authorization: Bearer YOUR_ACCESS_TOKEN",
		"Authorization: Bearer your-token-goes-here-123",
		"Authorization: Bearer xxxxxxxxxxxxxxxxxxxxxxxx",
		"token: aaaaaaaaaaaa1111",
		"password=abababababab1212",
		"api_key=someLongVariableName",
		"Authorization: Bearer authentication_scheme_name",
	} {
		t.Run(text, func(t *testing.T) {
			if got := regexFindingTexts(t, builtins(), text); len(got) != 0 {
				t.Fatalf("findings = %q", got)
			}
		})
	}
}

func TestGenericSecretRulesKeepGeneratedCredentials(t *testing.T) {
	const jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
	const slackToken = "xox" + "b-283749105628-3948571029384-Qw8Rt2Yp5Lm9Nx3Vb7Kc1Zd4"
	tests := []struct {
		text string
		want string
	}{
		{"api_key=9f3a1c7e5b2d4f6a8c0e1b3d5f7a9c2e", "9f3a1c7e5b2d4f6a8c0e1b3d5f7a9c2e"},
		{"X-API-Key: 4f9e2b7c1a8d3e6f0b5c2a9d7e4f1b3c", "4f9e2b7c1a8d3e6f0b5c2a9d7e4f1b3c"},
		{`{"secret": "7d793037a0760186574b0282f2f435e7"}`, "7d793037a0760186574b0282f2f435e7"},
		{"token: ya29.a0AfH6SMBx3k9qz8Q7rT2LmNcV0pWdYe1uI4oS", "ya29.a0AfH6SMBx3k9qz8Q7rT2LmNcV0pWdYe1uI4oS"},
		{"refresh_token=1//0gK7xQ9vL2mN8pR4tW6yZ1aB3cD5eF7gH9iJ", "1//0gK7xQ9vL2mN8pR4tW6yZ1aB3cD5eF7gH9iJ"},
		{"token: " + slackToken, slackToken},
		{"password=Tr0ub4dor3xyz", "Tr0ub4dor3xyz"},
		{"api_key=AbcD3fGhIjK1mNoP", "AbcD3fGhIjK1mNoP"},
		{"Authorization: Bearer 9f3a1c7e5b2d4f6a8c0e", "9f3a1c7e5b2d4f6a8c0e"},
		{"Authorization: Bearer " + jwt, jwt},
		{"token = 'k8Jd2nQ7xR4mT9pL3vZ6' # rotate monthly", "k8Jd2nQ7xR4mT9pL3vZ6"},
	}
	detector := builtins()
	for _, test := range tests {
		t.Run(test.text, func(t *testing.T) {
			got := regexFindingTexts(t, detector, test.text)
			if want := []string{"common_secret:" + test.want}; !slices.Equal(got, want) {
				t.Fatalf("findings = %q, want %q", got, want)
			}
		})
	}
}

func regexFindingTexts(t *testing.T, d *regexDetector, text string) []string {
	t.Helper()
	fs, err := d.Detect(t.Context(), []Segment{{Value: text}})
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	seen := map[string]bool{}
	for _, f := range fs {
		value := string(f.Kind) + ":" + text[f.Start:f.End]
		if !seen[value] {
			out = append(out, value)
			seen[value] = true
		}
	}
	return out
}
