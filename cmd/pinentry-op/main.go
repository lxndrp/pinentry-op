package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"
)

const version = "dev"

type session struct {
	vault   string
	keyInfo string
	title   string
	desc    string
	prompt  string
	errText string
	opPath  string
	runner  opRunner
}

type opRunner interface {
	passphrase(context.Context, string, string) (string, error)
}

type commandRunner struct{ path string }

func (r commandRunner) passphrase(ctx context.Context, vault, item string) (string, error) {
	cmd := exec.CommandContext(ctx, r.path, "item", "get", item, "--vault", vault, "--format", "json")
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("op item get: %w", err)
	}
	var result struct {
		Fields []struct {
			Label string `json:"label"`
			Value string `json:"value"`
		} `json:"fields"`
	}
	if err := json.Unmarshal(out, &result); err != nil {
		return "", fmt.Errorf("decode op output: %w", err)
	}
	for _, field := range result.Fields {
		if field.Label == "passphrase" && field.Value != "" {
			return field.Value, nil
		}
	}
	return "", errors.New("1Password field passphrase is empty or missing")
}

func main() {
	vault := os.Getenv("PINENTRY_OP_VAULT")
	if vault == "" {
		vault = "Private"
	}
	opPath := os.Getenv("PINENTRY_OP_BINARY")
	if opPath == "" {
		opPath = "op"
	}
	s := &session{vault: vault, opPath: opPath, runner: commandRunner{path: opPath}}
	if err := serve(os.Stdin, os.Stdout, s); err != nil {
		fmt.Fprintln(os.Stderr, "pinentry-op:", err)
		os.Exit(1)
	}
}

func serve(in io.Reader, out io.Writer, s *session) error {
	w := bufio.NewWriter(out)
	defer w.Flush()
	fmt.Fprintln(w, "OK Pleased to meet you")
	scanner := bufio.NewScanner(in)
	// Descriptions can be long but must never make scanner silently fail.
	scanner.Buffer(make([]byte, 4096), 1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		cmd, arg := splitCommand(line)
		switch cmd {
		case "OPTION":
			fmt.Fprintln(w, "OK")
		case "SETKEYINFO":
			s.keyInfo = assuanUnescape(arg)
			fmt.Fprintln(w, "OK")
		case "SETTITLE":
			s.title = assuanUnescape(arg)
			fmt.Fprintln(w, "OK")
		case "SETDESC":
			s.desc = assuanUnescape(arg)
			fmt.Fprintln(w, "OK")
		case "SETPROMPT":
			s.prompt = assuanUnescape(arg)
			fmt.Fprintln(w, "OK")
		case "SETERROR":
			s.errText = assuanUnescape(arg)
			fmt.Fprintln(w, "OK")
		case "GETPIN":
			if err := s.getPIN(w); err != nil {
				fmt.Fprintln(w, "ERR 83886179 "+assuanEscape(err.Error()))
			}
		case "CONFIRM", "MESSAGE":
			fmt.Fprintln(w, "OK")
		case "GETINFO":
			if arg == "version" {
				fmt.Fprintln(w, "D "+version)
				fmt.Fprintln(w, "OK")
			} else {
				fmt.Fprintln(w, "ERR 83886254 unknown inquiry")
			}
		case "BYE":
			fmt.Fprintln(w, "OK closing connection")
			return nil
		case "RESET":
			key := s.keyInfo
			*s = session{vault: s.vault, opPath: s.opPath, runner: s.runner, keyInfo: key}
			fmt.Fprintln(w, "OK")
		default:
			fmt.Fprintln(w, "ERR 83886254 unsupported command")
		}
		w.Flush()
	}
	return scanner.Err()
}

func (s *session) getPIN(w io.Writer) error {
	item := strings.TrimSpace(s.keyInfo)
	if item == "" {
		return errors.New("gpg-agent did not supply SETKEYINFO; cannot select a 1Password item")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	passphrase, err := s.runner.passphrase(ctx, s.vault, item)
	if err != nil {
		return err
	}
	fmt.Fprintln(w, "D "+assuanEscape(passphrase))
	fmt.Fprintln(w, "OK")
	return nil
}

func splitCommand(line string) (string, string) {
	parts := strings.SplitN(line, " ", 2)
	if len(parts) == 1 {
		return parts[0], ""
	}
	return parts[0], parts[1]
}

func assuanEscape(s string) string {
	var b strings.Builder
	for _, r := range []byte(s) {
		if r == '+' || r == '%' || r < 0x20 || r == 0x7f {
			fmt.Fprintf(&b, "%%%02X", r)
		} else {
			b.WriteByte(r)
		}
	}
	return b.String()
}

func assuanUnescape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			var n byte
			if _, err := fmt.Sscanf(s[i+1:i+3], "%02X", &n); err == nil {
				b.WriteByte(n)
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
