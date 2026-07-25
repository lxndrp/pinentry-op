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

func (r commandRunner) passphrase(ctx context.Context, vault, keygrip string) (string, error) {
	// The CLI cannot filter items by an arbitrary custom-field value. Inspect
	// each item in the chosen vault; the title is intentionally never consulted.
	list := exec.CommandContext(ctx, r.path, "item", "list", "--vault", vault, "--format", "json")
	out, err := list.Output()
	if err != nil {
		return "", fmt.Errorf("op item list: %w", err)
	}
	var summaries []struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(out, &summaries); err != nil {
		return "", fmt.Errorf("decode op item list output: %w", err)
	}

	matches := make([]string, 0, 1)
	for _, summary := range summaries {
		item, err := r.item(ctx, vault, summary.ID)
		if err != nil {
			return "", err
		}
		if fieldValue(item.Fields, "Keygrip") == keygrip {
			matches = append(matches, fieldValue(item.Fields, "Passphrase"))
		}
	}
	switch len(matches) {
	case 0:
		return "", fmt.Errorf("no 1Password item has Keygrip %q", keygrip)
	case 1:
		if matches[0] == "" {
			return "", errors.New("1Password field Passphrase is empty or missing")
		}
		return matches[0], nil
	default:
		return "", fmt.Errorf("multiple 1Password items have Keygrip %q", keygrip)
	}
}

type opItem struct {
	Fields []struct {
		Label string `json:"label"`
		Value string `json:"value"`
	} `json:"fields"`
}

func (r commandRunner) item(ctx context.Context, vault, id string) (opItem, error) {
	cmd := exec.CommandContext(ctx, r.path, "item", "get", id, "--vault", vault, "--format", "json")
	out, err := cmd.Output()
	if err != nil {
		return opItem{}, fmt.Errorf("op item get: %w", err)
	}
	var item opItem
	if err := json.Unmarshal(out, &item); err != nil {
		return opItem{}, fmt.Errorf("decode op item output: %w", err)
	}
	return item, nil
}

func fieldValue(fields []struct {
	Label string `json:"label"`
	Value string `json:"value"`
}, label string) string {
	for _, field := range fields {
		if field.Label == label {
			return field.Value
		}
	}
	return ""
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
