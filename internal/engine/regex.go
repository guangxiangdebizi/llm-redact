// SPDX-License-Identifier: Apache-2.0
// Built-in base patterns derive from AstrLink; see docs/PROVENANCE.md.
package engine

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

type RegexRule struct {
	ID      string `json:"id"`
	Kind    Kind   `json:"kind"`
	Pattern string `json:"pattern"`
	Action  Action `json:"action,omitempty"`
}
type rule struct {
	RegexRule
	re       *regexp.Regexp
	numeric  bool
	validate func(string) bool
	boundary func(string, int, int) bool
}
type regexDetector struct{ rules []rule }

func NewRegex(rules []RegexRule) (Detector, error) {
	if len(rules) > 128 {
		return nil, fmt.Errorf("at most 128 regex rules")
	}
	d := &regexDetector{}
	seen := map[string]bool{}
	for _, r := range rules {
		if !validID(r.ID) || !validID(string(r.Kind)) || len(r.Pattern) == 0 || len(r.Pattern) > 8192 || seen[r.ID] || r.Action != "" && !r.Action.Valid() {
			return nil, fmt.Errorf("invalid regex rule %q", r.ID)
		}
		re, err := regexp.Compile(r.Pattern)
		if err != nil {
			return nil, err
		}
		if re.MatchString("") {
			return nil, fmt.Errorf("regex %s matches empty text", r.ID)
		}
		seen[r.ID] = true
		d.rules = append(d.rules, rule{RegexRule: r, re: re})
	}
	return d, nil
}
func builtins() *regexDetector {
	d := &regexDetector{}
	add := func(id string, k Kind, p string, numeric bool, v func(string) bool, b func(string, int, int) bool) {
		d.rules = append(d.rules, rule{RegexRule: RegexRule{ID: id, Kind: k, Pattern: p}, re: regexp.MustCompile(p), numeric: numeric, validate: v, boundary: b})
	}
	add("vendor_token", "common_secret", `(?:sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})`, false, secretShape, validBase64URLRunBoundary)
	add("aliyun_access_key", "common_secret", `LTAI[A-Za-z0-9]{12,32}`, false, secretShape, validBase64URLRunBoundary)
	add("tencent_access_key", "common_secret", `AKID[A-Za-z0-9]{12,40}`, false, secretShape, validBase64URLRunBoundary)
	add("gitlab_token", "common_secret", `glpat-[A-Za-z0-9_-]{20,}`, false, secretShape, validBase64URLRunBoundary)
	add("bearer", "common_secret", `(?i)\bbearer[ \t]+(?P<value>[A-Za-z0-9._~+/-]{16,}=*)`, false, plausibleGenericSecret, genericSecretBoundary)
	add("key_assignment", "common_secret", `(?i)\b(?:api[_-]?key|(?:(?:access|auth|refresh)[_-]?)?token|secret|password)["']?\s*[:=]\s*["']?(?P<value>[A-Za-z0-9_./+=-]{12,})`, false, plausibleGenericSecret, genericSecretBoundary)
	add("huawei_ak", "common_secret", `(?i)\b(?:huawei_ak|hw_access_key|access_key_id)["']?\s*[:=]\s*["']?(?P<value>[A-Z0-9]{20})`, false, func(v string) bool {
		return regexp.MustCompile(`^[A-Z0-9]{20}$`).MatchString(v) && plausibleGenericSecret(v)
	}, validBase64URLRunBoundary)
	add("app_secret", "common_secret", `(?i)\b(?:appsecret|app_secret|client_secret)["']?\s*[:=]\s*["']?(?P<value>[A-Za-z0-9_./+=-]{12,})`, false, plausibleGenericSecret, genericSecretBoundary)
	add("app_secret_prose", "common_secret", `(?:飞书|钉钉)(?:应用)?密钥(?:是|为)?[ ：:=]*(?P<value>[A-Za-z0-9_./+=-]{12,})`, false, plausibleGenericSecret, genericSecretBoundary)
	add("jwt", "common_secret", `eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+`, false, secretShape, func(s string, a, b int) bool {
		return validBase64URLRunBoundary(s, a, b) && (a == 0 || s[a-1] != '.') && (b+1 >= len(s) || s[b] != '.' || !isBase64URLByte(s[b+1]))
	})
	add("pem_private_key", "common_secret", `(?s)-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----\r?\n[A-Za-z0-9+/=\r\n]+-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----`, false, validPEM, nil)
	add("env_secret", "common_secret", `(?im)(?:^|[; \t])(?:export[ \t]+)?["']?[A-Z_][A-Z0-9_]*_(?:PASSWORD|SECRET|TOKEN|KEY)["']?[ \t]*=[ \t]*["']?(?P<value>[A-Za-z0-9_./+=!@#$%^&*?-]{12,})`, false, plausibleGenericSecret, genericSecretBoundary)
	add("cookie_session", "common_secret", `(?i)\b(?:sessionid|jsessionid|session|access_token|token|auth|sid)\s*=\s*["']?(?P<value>[A-Za-z0-9_./+=-]{12,})`, false, plausibleGenericSecret, genericSecretBoundary)
	add("url_password", "common_secret", `(?i)\b[a-z][a-z0-9+.-]*://[^\s/:@?#]*:(?P<value>[^\s/?#]+)@[^\s/@?#]+`, false, urlPassword, nil)
	add("email", "email", `(?i)\b[A-Z0-9.!#$%&'*+/=?^_`+"`"+`{|}~-]+@(?:[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?\.)+(?:XN--[A-Z0-9-]+|[A-Z]{2,63})\b`, false, nil, validEmailBoundary)
	add("iban", "account", `\b[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}\b`, false, validIBAN, nil)
	add("context_account", "account", `(?i)\b(?:account|acct)\s*(?:number|no\.?|#)?\s*[:=-]\s*(?P<value>[0-9][0-9 -]{6,22}[0-9])\b`, false, validContextAccount, nil)
	add("international_phone", "phone", `\+[1-9][0-9 ()-]{8,20}[0-9]`, false, validPhone, nil)
	add("formatted_phone", "phone", `(?:\([0-9]{2,4}\)[- .]?|\b[0-9]{2,4}[-.])[0-9]{3,4}[-.][0-9]{3,4}\b`, false, validPhone, numericBoundary)
	add("http_url", "url", `https?://[^\s<>"']+`, false, validHTTPURL, nil)
	add("ipv4", "ip_address", `\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b`, false, validIPAddress, nil)
	add("ipv6", "ip_address", `(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}`, false, validIPv6Address, validIPv6Boundary)
	const D = `[0-9]\x00{0,2}`
	const digit = `(?:` + D + `)`
	add("cn_mobile", "cn_mobile", `(?:(?:\+?8\x00{0,2}6\x00{0,2}|0\x00{0,2}0\x00{0,2}8\x00{0,2}6\x00{0,2})[ -]?)?1\x00{0,2}[3-9]\x00{0,2}`+digit+`[ -]?`+digit+`{4}[ -]?`+digit+`{4}`, true, nil, numericBoundary)
	area := `0\x00{0,2}(?:[12]\x00{0,2}` + digit + `|[03-9]\x00{0,2}` + digit + `{2})`
	add("landline", "landline", `(?:`+area+`[- ]|\(`+area+`\)[ -]?)`+digit+`{3,4}[ -]?`+digit+`{4}(?:[ \t]*(?:转|(?i:ext)\.?|[xX])[ \t]*`+digit+`{1,6})?`, true, nil, numericBoundary)
	add("cn_id_card", "cn_id_card", digit+`{17}(?:`+digit+`|[xX])`, true, validIDDate, numericBoundary)
	add("cn_uscc", "cn_uscc", `(?:[0-9A-HJ-NPQRTUW-Y]\x00{0,2}){18}`, true, nil, func(s string, a, b int) bool { return numericBoundary(s, a, b) && validBase64URLRunBoundary(s, a, b) })
	add("luhn", "payment_card", digit+`(?:[ -]?`+digit+`){12,18}`, true, validPaymentCard, numericBoundary)
	add("unionpay_fallback", "payment_card", `6\x00{0,2}2\x00{0,2}`+digit+`{14,17}`, true, func(v string) bool { return !validPaymentCard(v) }, numericBoundary)
	return d
}

var urlPasswordTemplate = regexp.MustCompile(`^(?:\$\{[^{}]+\}|\{\{[^{}]+\}\}|<[^<>]+>|%[^%]+%|\*+|[xX]+)$`)

// Userinfo and template expressions are not literal email addresses. Keep
// these ranges separate so path/query addresses and adjacent prose still scan.
var emailNonAddressContext = regexp.MustCompile(
	`(?i)(\b[a-z][a-z0-9+.-]*://[^\s/?#<>"']*?@)` +
		`(?:\[[0-9a-f:.%]+\]|[a-z0-9_-]+(?:\.[a-z0-9_-]+)*\.?)(?::[0-9]+)?` +
		`(?:$|[\s/?#<>"',;!)}\]，；。！？])|\$\{[^{}]*\}|\{\{[^{}]*\}\}`)

func urlPassword(value string) bool {
	// Decode valid percent escapes, but malformed escapes are not an exemption.
	if decoded, err := url.PathUnescape(value); err == nil {
		value = decoded
	}
	return !urlPasswordTemplate.MatchString(value)
}
func FoldDigits(s string) string {
	b := []byte(s)
	for i, r := range s {
		if r >= '０' && r <= '９' {
			b[i] = byte(r - '０' + '0')
			b[i+1] = 0
			b[i+2] = 0
		}
	}
	return string(b)
}
func asciiDigits(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= '０' && r <= '９' {
			b.WriteByte(byte(r - '０' + '0'))
		} else if r != 0 {
			b.WriteRune(r)
		}
	}
	return b.String()
}
func numericBoundary(s string, a, b int) bool {
	prev := func(i int) int {
		for i >= 0 && s[i] == 0 {
			i--
		}
		return i
	}
	next := func(i int) int {
		for i < len(s) && s[i] == 0 {
			i++
		}
		return i
	}
	p := prev(a - 1)
	n := next(b)
	if p >= 0 && isDecimalByte(s[p]) || n < len(s) && isDecimalByte(s[n]) {
		return false
	}
	sep := func(c byte) bool { return c == ' ' || c == '-' || c == '.' || c == '\t' }
	if p >= 0 && sep(s[p]) {
		q := prev(p - 1)
		if q >= 0 && isDecimalByte(s[q]) {
			return false
		}
	}
	if n < len(s) && sep(s[n]) {
		q := next(n + 1)
		if q < len(s) && isDecimalByte(s[q]) {
			return false
		}
	}
	return true
}
func validIDDate(s string) bool {
	s = asciiDigits(s)
	if len(s) != 18 {
		return false
	}
	d, e := time.Parse("20060102", s[6:14])
	return e == nil && d.Year() >= 1
}
func idChecksum(s string) bool {
	s = asciiDigits(s)
	w := []int{7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2}
	sum := 0
	for i, v := range w {
		sum += int(s[i]-'0') * v
	}
	return strings.ToUpper(s[17:]) == string("10X98765432"[sum%11])
}

const usccAlphabet = "0123456789ABCDEFGHJKLMNPQRTUWXY"

func usccChecksum(s string) bool {
	s = asciiDigits(s)
	if len(s) != 18 {
		return false
	}
	w := []int{1, 3, 9, 27, 19, 26, 16, 17, 20, 29, 25, 13, 8, 24, 10, 30, 28}
	sum := 0
	for i, v := range w {
		n := strings.IndexByte(usccAlphabet, s[i])
		if n < 0 {
			return false
		}
		sum += n * v
	}
	return s[17] == usccAlphabet[(31-sum%31)%31]
}
func nearby(s string, a, b, n int, words ...string) bool {
	lo := max(0, a-n)
	hi := min(len(s), b+n)
	if i := strings.LastIndexByte(s[lo:a], '\n'); i >= 0 {
		lo += i + 1
	}
	if i := strings.IndexByte(s[b:hi], '\n'); i >= 0 {
		hi = b + i
	}
	t := strings.ToLower(s[lo:hi])
	for _, w := range words {
		if strings.Contains(t, w) {
			return true
		}
	}
	return false
}
func orderContext(s string, a, b int) bool {
	return nearby(s, a, b, 24, "订单", "运单", "流水", "order", "tracking", "serial")
}
func secretShape(v string) bool {
	l := strings.ToLower(v)
	for _, w := range genericSecretStopwords {
		if strings.Contains(l, w) {
			return false
		}
	}
	return !identifierPath(v) && shannonEntropy(v) >= 3
}
func validPEM(v string) bool {
	lines := strings.Split(strings.TrimSpace(v), "\n")
	if len(lines) < 3 {
		return false
	}
	begin := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(lines[0]), "-----BEGIN "), "-----")
	end := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(lines[len(lines)-1]), "-----END "), "-----")
	return begin == end && secretShape(strings.Join(lines[1:len(lines)-1], ""))
}

func (d *regexDetector) Detect(ctx context.Context, segs []Segment) ([]Finding, error) {
	segs = normalizeSegments(segs)
	var out []Finding
	for si, seg := range segs {
		view := FoldDigits(seg.Value)
		for _, r := range d.rules {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			s := seg.Value
			if r.numeric {
				s = view
			}
			var excluded [][]int
			if r.ID == "email" && r.boundary != nil {
				excluded = emailNonAddressContext.FindAllStringSubmatchIndex(s, -1)
				for _, span := range excluded {
					if span[2] >= 0 {
						// The host and terminator disambiguate adjacent prose,
						// but only the userinfo prefix excludes email candidates.
						span[1] = span[3]
					}
				}
			}
			exclusion := 0
			for _, m := range r.re.FindAllStringSubmatchIndex(s, -1) {
				a, b := m[0], m[1]
				for i, n := range r.re.SubexpNames() {
					if n == "value" && m[i*2] >= 0 {
						a, b = m[i*2], m[i*2+1]
						break
					}
				}
				if a == b {
					continue
				}
				for exclusion < len(excluded) && excluded[exclusion][1] <= a {
					exclusion++
				}
				if exclusion < len(excluded) && excluded[exclusion][0] < b {
					continue
				}
				if r.numeric {
					for b < len(s) && s[b] == 0 {
						b++
					}
				}
				if a < 0 || !runeBoundary(seg.Value, a) || !runeBoundary(seg.Value, b) {
					continue
				}
				if r.boundary != nil && !r.boundary(s, a, b) {
					continue
				}
				value := seg.Value[a:b]
				if r.numeric {
					value = asciiDigits(value)
				}
				if r.validate != nil && !r.validate(value) {
					continue
				}
				f := Finding{Segment: si, Start: a, End: b, Kind: r.Kind, Rule: r.ID, Confidence: 1, Action: r.Action}
				switch r.ID {
				case "cn_id_card":
					if !idChecksum(value) {
						f.Confidence = .85
					}
				case "cn_uscc":
					if !usccChecksum(value) {
						f.Confidence = .85
					}
					if len(decimalDigits(value)) == 18 && !nearby(seg.Value, a, b, 32, "信用代码", "社会信用", "uscc", "税号") {
						f.Confidence = .5
					}
				case "luhn":
					if len(decimalDigits(value)) >= 16 && orderContext(seg.Value, a, b) {
						f.Confidence = .5
					}
				case "unionpay_fallback":
					if orderContext(seg.Value, a, b) {
						continue
					}
					f.Confidence = .85
				}
				if !r.numeric && r.Kind == "url" {
					for b > a && strings.ContainsRune(".,;:!?)]}", rune(s[b-1])) {
						b--
					}
					f.End = b
				}
				out = append(out, f)
			}
		}
	}
	return out, nil
}
func runeBoundary(s string, i int) bool {
	return i >= 0 && i <= len(s) && (i == len(s) || utf8.RuneStart(s[i]))
}
