package engine

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestDictionarySuffixOutputsAndEmpty(t *testing.T) {
	for _, cfg := range []DictionaryConfig{{ID: "names", Kind: "customer", Words: []string{"he", "she", "hers", "his", "", "he"}, CaseSensitive: true}, {ID: "names", Kind: "customer", Words: []string{"HE", "she", "hers", "his", "", "he"}}} {
		d, err := NewDictionary(cfg)
		if err != nil {
			t.Fatal(err)
		}
		fs, err := d.Detect(t.Context(), []Segment{{Value: "ushers"}})
		if err != nil {
			t.Fatal(err)
		}
		got := []string{}
		for _, f := range fs {
			got = append(got, "ushers"[f.Start:f.End])
		}
		if !reflect.DeepEqual(got, []string{"she", "he", "hers"}) {
			t.Fatal(got)
		}
	}
	for _, words := range [][]string{nil, {"", ""}} {
		d, err := NewDictionary(DictionaryConfig{ID: "empty", Kind: "customer", Words: words})
		if err != nil {
			t.Fatal(err)
		}
		f, err := d.Detect(t.Context(), []Segment{{Value: "abc"}})
		if err != nil || len(f) != 0 {
			t.Fatal(f, err)
		}
	}
}
func TestDictionaryUnicodeWholeWordAndASCIIOnly(t *testing.T) {
	d, _ := NewDictionary(DictionaryConfig{ID: "words", Kind: "project", Words: []string{"Alpha", "项目甲", "Ä"}, WholeWord: true})
	text := "ALPHA Alpha_ Alpha9 xAlpha 项目甲 大项目甲 ä Ä"
	fs, _ := d.Detect(t.Context(), []Segment{{Value: text}})
	got := []string{}
	for _, f := range fs {
		got = append(got, text[f.Start:f.End])
	}
	if !reflect.DeepEqual(got, []string{"ALPHA", "项目甲", "Ä"}) {
		t.Fatal(got)
	}
	sensitive, _ := NewDictionary(DictionaryConfig{ID: "words", Kind: "project", Words: []string{"Alpha"}, CaseSensitive: true})
	fs, _ = sensitive.Detect(t.Context(), []Segment{{Value: "ALPHA Alpha"}})
	if len(fs) != 1 || fs[0].Start != 6 {
		t.Fatal(fs)
	}
}
func TestDictionaryMatchesNaiveReference(t *testing.T) {
	words := []string{"a", "aa", "aaa", "bab", "ab", "bc", "bca", "c", "caa", "甲", "乙甲"}
	d, _ := NewDictionary(DictionaryConfig{ID: "ref", Kind: "project", Words: words, CaseSensitive: true})
	text := "abccabaaa乙甲bab甲"
	fs, _ := d.Detect(t.Context(), []Segment{{Value: text}})
	counts := map[string]int{}
	for _, f := range fs {
		counts[text[f.Start:f.End]]++
	}
	for _, w := range words {
		want := 0
		for from := 0; from+len(w) <= len(text); from++ {
			if text[from:from+len(w)] == w {
				want++
			}
		}
		if counts[w] != want {
			t.Fatalf("%q got %d want %d", w, counts[w], want)
		}
	}
}
func BenchmarkDictionary100K512KB(b *testing.B) {
	words := make([]string, 100000)
	for i := range words {
		words[i] = fmt.Sprintf("project_%06d", i)
	}
	d, err := NewDictionary(DictionaryConfig{ID: "bench", Kind: "project", Words: words})
	if err != nil {
		b.Fatal(err)
	}
	text := strings.Repeat("ordinary input without identifiers. ", 16384)
	text = text[:512<<10]
	segs := []Segment{{Value: text}}
	b.SetBytes(int64(len(text)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := d.Detect(b.Context(), segs); err != nil {
			b.Fatal(err)
		}
	}
}
