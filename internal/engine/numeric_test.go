package engine

import (
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"
)

func candidates(t *testing.T, text string, k Kind) []Finding {
	t.Helper()
	fs, err := builtins().Detect(t.Context(), []Segment{{Value: text}})
	if err != nil {
		t.Fatal(err)
	}
	out := []Finding{}
	for _, f := range fs {
		if f.Kind == k {
			out = append(out, f)
		}
	}
	return out
}
func fullwidth(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= '0' && r <= '9' {
			b.WriteRune(r - '0' + '０')
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}
func identity(prefix string) string {
	for _, c := range "0123456789X" {
		s := prefix + string(c)
		if idChecksum(s) {
			return s
		}
	}
	panic("bad fixture")
}
func uscc(prefix string) string {
	for _, c := range usccAlphabet {
		s := prefix + string(c)
		if usccChecksum(s) {
			return s
		}
	}
	panic("bad fixture")
}
func card(prefix string) string {
	for n := 0; n < 10; n++ {
		s := prefix + fmt.Sprint(n)
		if validPaymentCard(s) {
			return s
		}
	}
	panic("bad fixture")
}

func TestChineseMobileFormsAndBoundaries(t *testing.T) {
	for _, s := range []string{"13900000000", "+8613900000000", "8613900000000", "008613900000000", "+86 139 0000 0000", "86-139-0000-0000", "0086 139-0000-0000", "139 0000 0000", "139-0000-0000", fullwidth("+86 139-0000-0000")} {
		text := "联系：" + s + "。"
		fs := candidates(t, text, "cn_mobile")
		if len(fs) != 1 || text[fs[0].Start:fs[0].End] != s {
			t.Errorf("%q: %+v", s, fs)
		}
	}
	for _, s := range []string{"12900000000", "23900000000", "013900000000", "139000000001", "9-13900000000", "13900000000-9", "9 13900000000", "13900000000 9", "9.13900000000", "13900000000.9", "9" + fullwidth("13900000000"), fullwidth("13900000000") + "-9"} {
		if fs := candidates(t, s, "cn_mobile"); len(fs) != 0 {
			t.Errorf("boundary %q: %+v", s, fs)
		}
	}
}
func TestLandlineFormsAndBoundaries(t *testing.T) {
	for _, s := range []string{"010-00001234", "021-0001234", "0571-0000-1234", "0000-00001234", "(010)00001234", "(0571)0001234 转 123", "010-00001234 ext. 42", "010-00001234x9", fullwidth("(0571)00001234 转 123")} {
		fs := candidates(t, s, "landline")
		if len(fs) != 1 || fs[0].End != len(s) {
			t.Errorf("%q: %+v", s, fs)
		}
	}
	for _, s := range []string{"571-00001234", "0100-00001234", "057-0001234", "9-010-00001234", "010-00001234-9", "010-000012345", "010-00001234 9"} {
		if fs := candidates(t, s, "landline"); len(fs) != 0 {
			t.Errorf("%q: %+v", s, fs)
		}
	}
}
func TestIdentityDateChecksumAndFullwidth(t *testing.T) {
	good := identity("99000020000229001")
	for _, s := range []string{good, fullwidth(good)} {
		fs := candidates(t, s, "cn_id_card")
		if len(fs) != 1 || fs[0].Confidence != 1 {
			t.Fatalf("valid %q: %+v", s, fs)
		}
	}
	bad := good[:17] + "0"
	if bad == good {
		bad = good[:17] + "1"
	}
	fs := candidates(t, bad, "cn_id_card")
	if len(fs) != 1 || fs[0].Confidence <= .8 || fs[0].Confidence >= 1 {
		t.Fatal(fs)
	}
	for _, s := range []string{"990000200102290011", "990000200013010011", "990000200004310011", "9" + good, good + "-9"} {
		if fs := candidates(t, s, "cn_id_card"); len(fs) != 0 {
			t.Errorf("invalid %q: %+v", s, fs)
		}
	}
}
func TestUSCCAlphabetChecksumAndContext(t *testing.T) {
	good := uscc("91990000A12345678")
	fs := candidates(t, good, "cn_uscc")
	if len(fs) != 1 || fs[0].Confidence != 1 {
		t.Fatal(fs)
	}
	bad := good[:17] + "0"
	if bad == good {
		bad = good[:17] + "1"
	}
	fs = candidates(t, bad, "cn_uscc")
	if len(fs) != 1 || fs[0].Confidence <= .8 || fs[0].Confidence >= 1 {
		t.Fatal(fs)
	}
	for _, c := range "IOZSV" {
		s := good[:8] + string(c) + good[9:]
		if fs := candidates(t, s, "cn_uscc"); len(fs) != 0 {
			t.Fatalf("alphabet %q: %+v", s, fs)
		}
	}
	numeric := uscc("91990000123456789")
	// Choose an all-numeric check character algorithmically.
	for i := 0; strings.ContainsAny(numeric, "ABCDEFGHIJKLMNOPQRSTUVWXYZ"); i++ {
		numeric = uscc(fmt.Sprintf("91990000123456%03d", i))
	}
	for _, prefix := range []string{"信用代码：", "社会信用：", "uscc=", "税号 "} {
		fs = candidates(t, prefix+numeric, "cn_uscc")
		if len(fs) != 1 || fs[0].Confidence != 1 {
			t.Errorf("context %q: %+v", prefix, fs)
		}
	}
	for _, text := range []string{numeric, "税号\n" + numeric, "税号" + strings.Repeat(" ", 33) + numeric} {
		fs = candidates(t, text, "cn_uscc")
		if len(fs) != 1 || fs[0].Confidence >= .8 {
			t.Errorf("no context %q: %+v", text, fs)
		}
	}
}
func TestPaymentOrderDowngradeAndUnionpay(t *testing.T) {
	good := card("629900001234567")
	bad := good[:15] + fmt.Sprint((int(good[15]-'0')+1)%10)
	for _, key := range []string{"订单", "运单", "流水", "order_no", "tracking_id", "serial"} {
		text := key + ": " + good
		fs := candidates(t, text, "payment_card")
		if len(fs) != 1 || fs[0].Confidence != .5 {
			t.Errorf("%q: %+v", text, fs)
		}
		if fs := candidates(t, key+": "+bad, "payment_card"); len(fs) != 0 {
			t.Errorf("fallback order %q: %+v", key, fs)
		}
	}
	for _, s := range []string{bad, fullwidth(bad)} {
		fs := candidates(t, s, "payment_card")
		if len(fs) != 1 || fs[0].Rule != "unionpay_fallback" || fs[0].Confidence <= .8 {
			t.Fatal(fs)
		}
	}
	fs := candidates(t, "订单\n"+good, "payment_card")
	if len(fs) != 1 || fs[0].Confidence != 1 {
		t.Fatal(fs)
	}
	for _, s := range []string{"1234567890123456", "9" + good, good + ".9", "6299-0000-1234-5670", "1111111111111111"} {
		for _, f := range candidates(t, s, "payment_card") {
			if f.Rule == "unionpay_fallback" {
				t.Errorf("fallback %q: %+v", s, f)
			}
		}
	}
}
func TestFullwidthOffsetAlignmentAndRewrite(t *testing.T) {
	s := "前文" + fullwidth("13900000000") + "后文"
	view := FoldDigits(s)
	if len(view) != len(s) {
		t.Fatal("changed offsets")
	}
	fs := candidates(t, s, "cn_mobile")
	if len(fs) != 1 || fs[0].Start != len("前文") || fs[0].End != len(s)-len("后文") {
		t.Fatal(fs)
	}
	e, _ := New(Options{})
	r, err := e.DryRunText(t.Context(), s)
	if err != nil || !utf8.Valid(r.Body) || strings.Contains(string(r.Body), "０") {
		t.Fatalf("%s %v", r.Body, err)
	}
	if restored := r.Session.RestoreText(string(r.Body)); restored != s {
		t.Fatal(restored)
	}
	if fs := candidates(t, "𝟙𝟛𝟡𝟘𝟘𝟘𝟘𝟘𝟘𝟘𝟘", "cn_mobile"); len(fs) != 0 {
		t.Fatal("outside fold scope")
	}
}
