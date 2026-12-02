// Package redact protects text in model requests and restores request-scoped
// placeholders in JSON and SSE responses. Offsets are UTF-8 byte offsets.
package redact

import "github.com/guangxiangdebizi/llm-redact/internal/engine"

type (
	Engine           = engine.Engine
	Options          = engine.Options
	Protocol         = engine.ProtocolID
	Kind             = engine.Kind
	Action           = engine.Action
	Finding          = engine.Finding
	Segment          = engine.Segment
	Result           = engine.Result
	Session          = engine.Session
	Entry            = engine.Entry
	TextRestorer     = engine.TextRestorer
	Detector         = engine.Detector
	DetectorFunc     = engine.DetectorFunc
	Registration     = engine.Registration
	RegexRule        = engine.RegexRule
	DictionaryConfig = engine.DictionaryConfig
	ExternalConfig   = engine.ExternalConfig
	KindInfo         = engine.KindInfo
	KindPolicy       = engine.KindPolicy
	Policy           = engine.Policy
	Config           = engine.Config
)

const (
	OpenAIChat      = engine.ProtocolOpenAIChat
	OpenAIResponses = engine.ProtocolOpenAIResponses
	Anthropic       = engine.ProtocolAnthropicMessages
	Gemini          = engine.ProtocolGoogleGenerateContent
	Allow           = engine.Allow
	Warn            = engine.Warn
	Redact          = engine.Redact
	Block           = engine.Block
)

var (
	ErrBlocked     = engine.ErrBlocked
	ErrUnsafeInput = engine.ErrUnsafeInput
)

func New(options Options) (*Engine, error)                    { return engine.New(options) }
func Bool(v bool) *bool                                       { return engine.Bool(v) }
func Confidence(v float64) *float64                           { return engine.Confidence(v) }
func Kinds() []KindInfo                                       { return engine.Kinds() }
func NewRegex(rules []RegexRule) (Detector, error)            { return engine.NewRegex(rules) }
func NewDictionary(config DictionaryConfig) (Detector, error) { return engine.NewDictionary(config) }
func NewExternal(config ExternalConfig) (Detector, error)     { return engine.NewExternal(config) }
func MergePolicies(layers ...Policy) Policy                   { return engine.MergePolicies(layers...) }
func ImportConfig(data []byte, previous *Config) (Config, error) {
	return engine.ImportConfig(data, previous)
}
func ExportConfig(config Config) ([]byte, error)      { return engine.ExportConfig(config) }
func ParseSession(data []byte) (*Session, error)      { return engine.ParseSession(data) }
func MarshalSession(session *Session) ([]byte, error) { return engine.MarshalSession(session) }
