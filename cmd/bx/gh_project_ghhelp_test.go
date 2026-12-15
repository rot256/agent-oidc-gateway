package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestPrintGHProjectErrorUsesTypedFlagErrMsg(t *testing.T) {
	t.Parallel()

	pf := newGHProjectFlagSet("list")
	optsFor := func(buf *bytes.Buffer) cliOptions {
		return cliOptions{
			stderr: buf,
			getenv: func(string) string { return "" },
		}
	}

	var plainBuf bytes.Buffer
	printGHProjectError(optsFor(&plainBuf), ghColorScheme{}, "list", pf, errors.New("boom"))
	if got := plainBuf.String(); got != "boom\n" {
		t.Fatalf("non-flag error output = %q, want %q", got, "boom\n")
	}

	var noNLBuf bytes.Buffer
	printGHProjectError(optsFor(&noNLBuf), ghColorScheme{}, "list", pf, &ghProjectFlagErr{msg: "bad flag"})
	if got := noNLBuf.String(); !strings.HasPrefix(got, "bad flag\n\nUsage:  ") {
		t.Fatalf("flag error without trailing newline = %q, want blank line before Usage", got)
	}

	var withNLBuf bytes.Buffer
	printGHProjectError(optsFor(&withNLBuf), ghColorScheme{}, "list", pf, &ghProjectFlagErr{msg: "bad flag\n"})
	if got := withNLBuf.String(); !strings.HasPrefix(got, "bad flag\n\nUsage:  ") || strings.HasPrefix(got, "bad flag\n\n\n") {
		t.Fatalf("flag error with trailing newline = %q, want single blank line before Usage", got)
	}
}
