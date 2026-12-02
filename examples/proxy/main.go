// Command proxy forwards Chat/Responses requests after applying privacy rules.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"time"

	redact "github.com/guangxiangdebizi/llm-redact"
)

type proxy struct {
	engine *redact.Engine
	target *url.URL
	client *http.Client
}

func protocolFor(path string) (redact.Protocol, bool) {
	switch path {
	case "/v1/chat/completions":
		return redact.OpenAIChat, true
	case "/v1/responses":
		return redact.OpenAIResponses, true
	default:
		return "", false
	}
}

func copyHeaders(dst, src http.Header) {
	blocked := map[string]bool{
		"Connection": true, "Proxy-Connection": true, "Keep-Alive": true,
		"Proxy-Authenticate": true, "Proxy-Authorization": true, "Te": true,
		"Trailer": true, "Transfer-Encoding": true, "Upgrade": true, "Content-Length": true,
	}
	for _, name := range strings.Split(src.Get("Connection"), ",") {
		blocked[http.CanonicalHeaderKey(strings.TrimSpace(name))] = true
	}
	for key, values := range src {
		if blocked[http.CanonicalHeaderKey(key)] {
			continue
		}
		dst[key] = append([]string(nil), values...)
	}
}

func (p *proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	protocol, ok := protocolFor(r.URL.Path)
	if !ok || r.Method != http.MethodPost {
		http.Error(w, "unsupported request", http.StatusBadRequest)
		return
	}
	if r.Header.Get("Content-Encoding") != "" {
		http.Error(w, "send uncompressed JSON", http.StatusUnsupportedMediaType)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<20)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "request too large or unreadable", http.StatusBadRequest)
		return
	}
	result, err := p.engine.RedactRequestContext(r.Context(), protocol, body)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, redact.ErrBlocked) {
			status = http.StatusForbidden
		}
		http.Error(w, "privacy inspection failed", status)
		return
	}
	upstream := *p.target
	upstream.Path = strings.TrimSuffix(upstream.Path, "/") + r.URL.Path
	upstream.RawQuery = r.URL.RawQuery
	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, upstream.String(), strings.NewReader(string(result.Body)))
	if err != nil {
		http.Error(w, "upstream request failed", http.StatusBadGateway)
		return
	}
	copyHeaders(req.Header, r.Header)
	req.Header.Set("Accept-Encoding", "identity")
	if key := os.Getenv("UPSTREAM_API_KEY"); key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	resp, err := p.client.Do(req)
	if err != nil {
		http.Error(w, "upstream unavailable", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	if resp.Header.Get("Content-Encoding") != "" && resp.Header.Get("Content-Encoding") != "identity" {
		http.Error(w, "unexpected upstream compression", http.StatusBadGateway)
		return
	}
	session := result.Session
	if session == nil {
		session = &redact.Session{Version: 1}
	}
	if strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream") {
		copyHeaders(w.Header(), resp.Header)
		w.Header().Del("ETag")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(resp.StatusCode)
		if err := session.RestoreSSE(r.Context(), protocol, resp.Body, w); err != nil {
			log.Print("stream restoration interrupted")
		}
		return
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, (16<<20)+1))
	if err != nil || len(raw) > 16<<20 {
		http.Error(w, "upstream response limit", http.StatusBadGateway)
		return
	}
	restored, err := session.RestoreResponse(protocol, raw)
	if err != nil {
		http.Error(w, "upstream response is not supported JSON", http.StatusBadGateway)
		return
	}
	copyHeaders(w.Header(), resp.Header)
	w.Header().Del("ETag")
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(restored)
}

func main() {
	target, err := url.Parse(os.Getenv("UPSTREAM_URL"))
	if err != nil || target.Host == "" || (target.Scheme != "http" && target.Scheme != "https") || target.User != nil {
		log.Fatal("set UPSTREAM_URL to the API origin, without /v1")
	}
	engine, err := redact.New(redact.Options{})
	if err != nil {
		log.Fatal(err)
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DisableCompression = true
	transport.ResponseHeaderTimeout = 30 * time.Second
	handler := &proxy{
		engine: engine, target: target,
		client: &http.Client{
			Transport:     transport,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
	address := os.Getenv("LISTEN_ADDR")
	if address == "" {
		address = "localhost:8080"
	}
	server := &http.Server{
		Addr: address, Handler: handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdown)
	}()
	fmt.Println("privacy proxy listening on", address)
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}
