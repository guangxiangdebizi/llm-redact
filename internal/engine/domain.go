package engine

import (
	"context"
	"regexp"
	"strings"
)

var hostPattern = regexp.MustCompile(`(?i)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}`)

type domainDetector struct{ suffixes []string }

func NewDomains(suffixes []string) Detector {
	d := &domainDetector{}
	for _, s := range suffixes {
		s = strings.ToLower(strings.TrimSpace(s))
		s = strings.TrimPrefix(s, ".")
		if validSuffix(s) {
			d.suffixes = append(d.suffixes, s)
		}
	}
	return d
}
func validSuffix(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for _, part := range strings.Split(s, ".") {
		if len(part) == 0 || len(part) > 63 || part[0] == '-' || part[len(part)-1] == '-' {
			return false
		}
		for _, c := range part {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}
func (d *domainDetector) Detect(ctx context.Context, segs []Segment) ([]Finding, error) {
	segs = normalizeSegments(segs)
	var out []Finding
	for si, seg := range segs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		for _, m := range hostPattern.FindAllStringIndex(seg.Value, -1) {
			a, b := m[0], m[1]
			s := seg.Value
			if a > 0 && (isBase64URLByte(s[a-1]) || s[a-1] == '.') {
				continue
			}
			if b < len(s) && (isBase64URLByte(s[b]) || s[b] == '.' && b+1 < len(s) && isBase64URLByte(s[b+1])) {
				continue
			}
			host := strings.ToLower(s[a:b])
			for _, suffix := range d.suffixes {
				if strings.HasSuffix(host, "."+suffix) || host == suffix {
					out = append(out, Finding{Segment: si, Start: a, End: b, Kind: "internal_domain", Confidence: 1, Rule: "suffix"})
					break
				}
			}
		}
	}
	return out, nil
}
