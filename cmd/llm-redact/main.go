package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	redact "github.com/guangxiangdebizi/llm-redact"
)

func run(args []string, in io.Reader, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: llm-redact scan|redact|restore|dry-run [--protocol openai-chat|openai-responses|anthropic|gemini] [--map file]")
	}
	command := args[0]
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	protocol := flags.String("protocol", "", "request protocol; empty for text dry-run")
	mapPath := flags.String("map", "", "local restoration mapping")
	configPath := flags.String("config", "", "versioned policy JSON")
	group := flags.String("group", "", "group scope ID")
	individual := flags.String("individual", "", "individual scope ID")
	sse := flags.Bool("sse", false, "restore SSE input")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected positional argument")
	}
	var opt redact.Options
	if *configPath != "" {
		raw, err := os.ReadFile(*configPath)
		if err != nil {
			return err
		}
		cfg, err := redact.ImportConfig(raw, nil)
		if err != nil {
			return err
		}
		opt.Policy = cfg.Resolve(*group, *individual)
		opt.External = cfg.External
	}
	engine, err := redact.New(opt)
	if err != nil {
		return err
	}
	if command == "restore" {
		if *mapPath == "" {
			return errors.New("--map is required")
		}
		raw, err := os.ReadFile(*mapPath)
		if err != nil {
			return err
		}
		session, err := redact.ParseSession(raw)
		if err != nil {
			return err
		}
		if *sse {
			return session.RestoreSSE(context.Background(), redact.Protocol(*protocol), in, out)
		}
		body, err := readInput(in)
		if err != nil {
			return err
		}
		restored, err := session.RestoreResponse(redact.Protocol(*protocol), body)
		if err != nil {
			return err
		}
		_, err = out.Write(restored)
		return err
	}
	body, err := readInput(in)
	if err != nil {
		return err
	}
	switch command {
	case "scan":
		findings, err := engine.Scan(string(body))
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(findings)
	case "redact":
		if *mapPath == "" || *protocol == "" {
			return errors.New("redact requires --protocol and --map")
		}
		result, err := engine.RedactRequest(redact.Protocol(*protocol), body)
		if err != nil {
			return err
		}
		session := result.Session
		if session == nil {
			session = &redact.Session{Version: 2, Entries: []redact.Entry{}}
		}
		raw, err := redact.MarshalSession(session)
		if err != nil {
			return err
		}
		file, err := os.OpenFile(*mapPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		_, writeErr := file.Write(raw)
		closeErr := file.Close()
		if writeErr != nil {
			return writeErr
		}
		if closeErr != nil {
			return closeErr
		}
		_, err = out.Write(result.Body)
		return err
	case "dry-run":
		var result redact.Result
		if *protocol == "" {
			result, err = engine.DryRunText(context.Background(), string(body))
		} else {
			result, err = engine.RedactRequest(redact.Protocol(*protocol), body)
		}
		if err != nil && !errors.Is(err, redact.ErrBlocked) {
			return err
		}
		var rewritten any = string(result.Body)
		if *protocol != "" && json.Valid(result.Body) {
			rewritten = json.RawMessage(result.Body)
		}
		return json.NewEncoder(out).Encode(struct {
			Findings      []redact.Finding `json:"findings"`
			Decision      redact.Action    `json:"decision"`
			WouldDecision redact.Action    `json:"would_decision"`
			Body          any              `json:"body"`
		}{result.Findings, result.Decision, result.WouldDecision, rewritten})
	default:
		return fmt.Errorf("unknown command %q", command)
	}
}
func readInput(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, (16<<20)+1))
	if err != nil {
		return nil, err
	}
	if len(b) > 16<<20 {
		return nil, errors.New("input exceeds 16 MiB")
	}
	return b, nil
}
func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
