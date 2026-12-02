package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type ExternalConfig struct {
	ID        string            `json:"id"`
	URL       string            `json:"url"`
	Kinds     []Kind            `json:"kinds"`
	TimeoutMS int               `json:"timeout_ms,omitempty"`
	Headers   map[string]string `json:"headers,omitempty"`
	OnError   string            `json:"on_error,omitempty"`
}
type externalDetector struct {
	cfg    ExternalConfig
	client *http.Client
}

func NewExternal(cfg ExternalConfig) (Detector, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || !validID(cfg.ID) || len(cfg.Kinds) == 0 {
		return nil, fmt.Errorf("invalid external detector")
	}
	if cfg.TimeoutMS == 0 {
		cfg.TimeoutMS = 800
	}
	if cfg.TimeoutMS < 1 || cfg.TimeoutMS > 60000 {
		return nil, fmt.Errorf("timeout must be 1..60000 ms")
	}
	if cfg.OnError == "" {
		cfg.OnError = "block"
	}
	if cfg.OnError != "skip" && cfg.OnError != "block" {
		return nil, fmt.Errorf("invalid error policy")
	}
	for _, k := range cfg.Kinds {
		if !validID(string(k)) {
			return nil, fmt.Errorf("invalid external kind")
		}
	}
	for k, v := range cfg.Headers {
		if k == "" || strings.ContainsAny(k+v, "\r\n") {
			return nil, fmt.Errorf("invalid external header")
		}
	}
	copyHeaders := map[string]string{}
	for k, v := range cfg.Headers {
		copyHeaders[k] = v
	}
	cfg.Headers = copyHeaders
	cfg.Kinds = append([]Kind(nil), cfg.Kinds...)
	return &externalDetector{cfg: cfg, client: &http.Client{Timeout: time.Duration(cfg.TimeoutMS) * time.Millisecond, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}
func (d *externalDetector) Detect(ctx context.Context, segs []Segment) ([]Finding, error) {
	segs = normalizeSegments(segs)
	out, err := d.detect(ctx, segs)
	if err != nil {
		if d.cfg.OnError == "skip" {
			return nil, nil
		}
		return nil, fmt.Errorf("external detector %s failed", d.cfg.ID)
	}
	return out, nil
}
func (d *externalDetector) detect(ctx context.Context, segs []Segment) ([]Finding, error) {
	request := struct {
		Segments []Segment `json:"segments"`
		Kinds    []Kind    `json:"kinds"`
	}{Segments: segs, Kinds: d.cfg.Kinds}
	body, err := json.Marshal(request)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.cfg.URL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	for k, v := range d.cfg.Headers {
		req.Header.Set(k, v)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := d.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("detector status")
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, (4<<20)+1))
	if err != nil || len(raw) > 4<<20 {
		return nil, fmt.Errorf("detector response limit")
	}
	var result struct {
		Findings []Finding `json:"findings"`
	}
	if err = json.Unmarshal(raw, &result); err != nil {
		return nil, err
	}
	allowed := map[Kind]bool{}
	for _, k := range d.cfg.Kinds {
		allowed[k] = true
	}
	var out []Finding
	for _, f := range result.Findings {
		if allowed[f.Kind] && validFinding(f, segs) {
			f.Action = ""
			f.Suppression = ""
			f.WouldAction = ""
			f.Path = ""
			f.Rule = "external"
			out = append(out, f)
		}
	}
	return out, nil
}
