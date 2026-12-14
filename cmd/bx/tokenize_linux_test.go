//go:build linux

package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"golang.org/x/sys/unix"
)

type dumpableCheckReader struct {
	data     *strings.Reader
	checked  bool
	disabled bool
	checkErr error
}

func (r *dumpableCheckReader) Read(p []byte) (int, error) {
	if !r.checked {
		r.checked = true
		r.disabled, r.checkErr = gwclient.CoreDumpsDisabled()
	}
	return r.data.Read(p)
}

func TestTokenizeDisablesCoreDumpsBeforeReadingStdin(t *testing.T) {
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 1, 0, 0, 0); err != nil {
		t.Fatalf("reset PR_SET_DUMPABLE=1: %v", err)
	}
	reader := &dumpableCheckReader{data: strings.NewReader("")}
	var out, errOut bytes.Buffer
	code := runWithOptions(t.Context(), []string{"tokenize"}, cliOptions{
		getenv: func(string) string { return "" },
		stdin:  reader,
		stdout: &out,
		stderr: &errOut,
		nowFn:  time.Now,
	})
	if code != exitUsage {
		t.Fatalf("expected exitUsage for empty stdin, got %d (%q)", code, errOut.String())
	}
	if !reader.checked || reader.checkErr != nil || !reader.disabled {
		t.Fatalf("core dumps were not disabled before reading stdin: checked=%v disabled=%v err=%v", reader.checked, reader.disabled, reader.checkErr)
	}
}
