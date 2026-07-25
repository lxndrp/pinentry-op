package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
)

type fakeRunner struct {
	value       string
	err         error
	vault, item string
}

func (f *fakeRunner) passphrase(_ context.Context, vault, item string) (string, error) {
	f.vault, f.item = vault, item
	return f.value, f.err
}

func TestGetPinUsesKeyInfoAndEscapesProtocolData(t *testing.T) {
	f := &fakeRunner{value: "p+%\n"}
	s := &session{vault: "GPG", runner: f}
	var out bytes.Buffer
	err := serve(strings.NewReader("OPTION ttyname=/dev/ttys001\nSETKEYINFO ABCDEF0123\nGETPIN\nBYE\n"), &out, s)
	if err != nil {
		t.Fatal(err)
	}
	if f.vault != "GPG" || f.item != "ABCDEF0123" {
		t.Fatalf("lookup = %q/%q", f.vault, f.item)
	}
	if !strings.Contains(out.String(), "D p%2B%25%0A\nOK\n") {
		t.Fatalf("unexpected response: %q", out.String())
	}
}

func TestGetPinWithoutKeyInfoFails(t *testing.T) {
	s := &session{vault: "GPG", runner: &fakeRunner{value: "x"}}
	var out bytes.Buffer
	_ = serve(strings.NewReader("GETPIN\nBYE\n"), &out, s)
	if !strings.Contains(out.String(), "ERR 83886179") {
		t.Fatalf("expected error: %q", out.String())
	}
}

func TestRunnerErrorIsReported(t *testing.T) {
	s := &session{vault: "GPG", runner: &fakeRunner{err: errors.New("not signed in")}}
	var out bytes.Buffer
	_ = serve(strings.NewReader("SETKEYINFO key\nGETPIN\nBYE\n"), &out, s)
	if !strings.Contains(out.String(), "not signed in") {
		t.Fatalf("expected error: %q", out.String())
	}
}
