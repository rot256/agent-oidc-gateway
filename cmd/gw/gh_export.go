package main

import (
	"bytes"
	"fmt"
	"io"

	ghjq "github.com/cli/go-gh/v2/pkg/jq"
	ghtemplate "github.com/cli/go-gh/v2/pkg/template"
	"github.com/mgutz/ansi"
)

// ghExport is how a command prints its --json (or --format json) data:
// the --jq expression and the --template, at most one of which gh uses
// (--jq wins).
type ghExport struct {
	jq       string
	template string
}

// write is cli/cli v2.107.0 pkg/cmdutil/json_flags.go jsonExporter.Write
// from the encoded JSON on: data is the JSON document of the requested
// fields. --jq runs through go-gh v2.17.1 pkg/jq (gojq v0.12.20), indented
// on a terminal and colored when color is on; --template through go-gh
// pkg/template at the terminal width; otherwise the JSON is colored and
// indented when color is on (pkg/jsoncolor) and printed as is when not.
//
// gh writes to stdout as it goes and prints an error last: a jq or
// template error after some output leaves that output on stdout, then
// the error on stderr with exit status 1. Errors are gh's (the same
// libraries), printed as gh prints them, without a prefix. committed is
// the note for a write failure after a mutation (writeCheckedGHOutput).
func (e ghExport) write(opts cliOptions, ioState ghIO, prefix string, data []byte, committed string) int {
	if !ioState.cs.enabled {
		// cli/cli v2.107.0 internal/ghcmd Main: without color, gh turns
		// off mgutz/ansi, which the template color helpers use.
		ansi.DisableColors(true)
	}
	out := &ghStreamWriter{w: opts.stdout}
	var err error
	switch {
	case e.jq != "":
		indent := ""
		if ioState.stdoutTTY {
			indent = "  "
		}
		err = ghjq.EvaluateFormatted(bytes.NewReader(data), out, e.jq, indent, ioState.cs.enabled)
	case e.template != "":
		t := ghtemplate.New(out, ghTerminalWidth(ioState), ioState.cs.enabled)
		if err = t.Parse(e.template); err == nil {
			if err = t.Execute(bytes.NewReader(data)); err == nil {
				err = t.Flush()
			}
		}
	case ioState.cs.enabled:
		err = writeGHJSONColor(out, bytes.NewReader(data), "  ")
	default:
		_, err = out.Write(data)
	}
	if out.err != nil {
		// Report the failed write as writeCheckedGHOutput does.
		writeCheckedGHOutput(ghFailingWriter{out.err}, opts.stderr, prefix, nil, committed)
		return exitGHError
	}
	if err != nil {
		fmt.Fprintln(opts.stderr, err)
		return exitGHError
	}
	return exitOK
}

// ghStreamWriter writes through to stdout, as gh does, and keeps the
// first write error; later writes are dropped.
type ghStreamWriter struct {
	w   io.Writer
	err error
}

func (s *ghStreamWriter) Write(p []byte) (int, error) {
	if s.err != nil {
		return 0, s.err
	}
	n, err := s.w.Write(p)
	if err != nil {
		s.err = err
	}
	return n, err
}

// ghFailingWriter fails every write with err.
type ghFailingWriter struct{ err error }

func (f ghFailingWriter) Write([]byte) (int, error) { return 0, f.err }
