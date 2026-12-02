package engine

import (
	"context"
	"errors"
)

type Kind string
type Action string

const (
	Allow  Action = "allow"
	Warn   Action = "warn"
	Redact Action = "redact"
	Block  Action = "block"
)

func (a Action) Valid() bool { return a == Allow || a == Warn || a == Redact || a == Block }

type ProtocolID string

const (
	ProtocolOpenAIChat             ProtocolID = "openai-chat"
	ProtocolOpenAIResponses        ProtocolID = "openai-responses"
	ProtocolAnthropicMessages      ProtocolID = "anthropic"
	ProtocolGoogleGenerateContent  ProtocolID = "gemini"
	ProtocolOpenAIResponsesCompact ProtocolID = "openai-responses-compact"
	ProtocolOpenAICompletions      ProtocolID = "openai-completions"
	ProtocolOpenAIEmbeddings       ProtocolID = "openai-embeddings"
	ProtocolGoogleEmbeddings       ProtocolID = "google-embeddings"
	ProtocolRerank                 ProtocolID = "rerank"
	ProtocolOpenAIImages           ProtocolID = "openai-images"
	ProtocolOpenAISearch           ProtocolID = "openai-search"
)

type Segment struct {
	ID            int    `json:"id"`
	Text          string `json:"text"`
	Path          string `json:"-"`
	Value         string `json:"-"`
	ContextPrefix string `json:"-"`
	Structured    bool   `json:"-"`
	Numeric       bool   `json:"-"`
	structuredDoc *jsonDocument
}
type Finding struct {
	noRestore   bool
	secret      bool
	Segment     int     `json:"segment"`
	Start       int     `json:"start"`
	End         int     `json:"end"`
	Kind        Kind    `json:"kind"`
	Confidence  float64 `json:"confidence"`
	Detector    string  `json:"detector,omitempty"`
	Rule        string  `json:"rule,omitempty"`
	Action      Action  `json:"action,omitempty"`
	WouldAction Action  `json:"would_action,omitempty"`
	Suppression string  `json:"suppression,omitempty"`
	Path        string  `json:"path,omitempty"`
}
type Detector interface {
	Detect(context.Context, []Segment) ([]Finding, error)
}
type DetectorFunc func(context.Context, []Segment) ([]Finding, error)

func (f DetectorFunc) Detect(ctx context.Context, s []Segment) ([]Finding, error) { return f(ctx, s) }

type Registration struct {
	ID       string
	Detector Detector
}

func normalizeSegments(segments []Segment) []Segment {
	out := make([]Segment, len(segments))
	for i, s := range segments {
		if s.Value == "" {
			s.Value = s.Text
		}
		s.Text = s.Value
		s.ID = i
		out[i] = s
	}
	return out
}

type KindInfo struct {
	ID        Kind   `json:"id"`
	Name      string `json:"name"`
	English   string `json:"english"`
	Group     string `json:"group"`
	RuleBased bool   `json:"rule_based"`
	Enabled   bool   `json:"enabled"`
	Action    Action `json:"action"`
	Custom    bool   `json:"custom"`
}

func Kinds() []KindInfo {
	return []KindInfo{
		{"email", "电子邮件", "Email", "contact", true, true, Redact, false},
		{"phone", "国际电话", "Phone", "contact", true, true, Redact, false},
		{"cn_mobile", "中国手机号", "Chinese mobile", "contact", true, true, Redact, false},
		{"landline", "中国座机", "Landline", "contact", true, true, Redact, false},
		{"cn_id_card", "身份证", "Identity card", "identity_finance", true, true, Redact, false},
		{"cn_uscc", "统一社会信用代码", "USCC", "identity_finance", true, true, Redact, false},
		{"payment_card", "银行卡", "Payment card", "identity_finance", true, true, Redact, false},
		{"account", "银行账户", "Bank account", "identity_finance", true, true, Redact, false},
		{"common_secret", "密钥凭据", "Credential", "credential", true, true, Redact, false},
		{"ip_address", "IP 地址", "IP address", "network", true, true, Redact, false},
		{"url", "网址", "URL", "network", true, true, Redact, false},
		{"internal_domain", "内部域名", "Internal domain", "network", true, true, Redact, false},
		{"private_person", "人名", "Person", "personal", false, true, Redact, false},
		{"private_address", "地址", "Address", "personal", false, true, Redact, false},
		{"private_date", "日期", "Date", "personal", false, true, Redact, false},
	}
}

type KindPolicy struct {
	Style         string   `json:"style,omitempty"`
	Enabled       *bool    `json:"enabled,omitempty"`
	Action        Action   `json:"action,omitempty"`
	Restore       *bool    `json:"restore,omitempty"`
	MinConfidence *float64 `json:"min_confidence,omitempty"`
}

// Nil pointers inherit; explicit false and zero remain distinguishable.
type Policy struct {
	Style          string              `json:"style,omitempty"`
	Enabled        *bool               `json:"enabled,omitempty"`
	Observe        *bool               `json:"observe,omitempty"`
	Action         Action              `json:"action,omitempty"`
	Restore        *bool               `json:"restore,omitempty"`
	MinConfidence  *float64            `json:"min_confidence,omitempty"`
	Kinds          map[Kind]KindPolicy `json:"kinds,omitempty"`
	Detectors      map[string]bool     `json:"detectors,omitempty"`
	Allowlist      []string            `json:"allowlist,omitempty"`
	NoRestorePaths []string            `json:"no_restore_paths,omitempty"`
}

func Bool(v bool) *bool             { return &v }
func Confidence(v float64) *float64 { return &v }

type Options struct {
	Policy                  Policy
	Regex                   []RegexRule
	Dictionaries            []DictionaryConfig
	External                []ExternalConfig
	InternalSuffixes        []string
	Detectors               []Registration
	CustomKinds             []KindInfo
	InspectToolDeclarations bool
}
type Result struct {
	Body          []byte    `json:"body"`
	Findings      []Finding `json:"findings"`
	Decision      Action    `json:"decision"`
	WouldDecision Action    `json:"would_decision"`
	Session       *Session  `json:"-"`
}

var (
	ErrUnsafeInput = errors.New("input cannot be inspected safely")
	ErrBlocked     = errors.New("request blocked by privacy policy")
)
