package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestCLILogs(t *testing.T) {
	cg := startCLIRealGateway(t, time.Now(), 30*24*time.Hour)
	reader, other := t.TempDir(), t.TempDir()
	for _, dir := range []string{reader, other} {
		if code, _, errOut := cg.execCLI(t, context.Background(), dir, true, "", "init"); code != exitOK {
			t.Fatalf("gw init: code=%d err=%q", code, errOut)
		}
		cg.Advance(time.Second)
	}
	// github:contents:read is standing access here; --lifetime asks for a grant,
	// which the approval-free rule grants at once.
	if code, _, errOut := cg.execCLI(t, context.Background(), other, false, "", "add", "github:contents:read=example/auto-repo", "--lifetime", "1h"); code != exitOK {
		t.Fatalf("other agent gw add: code=%d err=%q", code, errOut)
	}

	code, out, errOut := cg.execCLI(t, context.Background(), reader, false, "", "logs")
	if code != exitError || out != "" || !strings.Contains(errOut, "grant_missing") ||
		!strings.Contains(errOut, "run: gw add 'gateway:logs'") {
		t.Fatalf("gw logs without a grant: code=%d out=%q err=%q", code, out, errOut)
	}
	if code, _, errOut := cg.execCLI(t, context.Background(), reader, false, "", "logs", "--since", "1h"); code != exitUsage || errOut == "" {
		t.Fatalf("gw logs with a flag: code=%d err=%q", code, errOut)
	}
	if code, _, errOut := cg.execCLI(t, context.Background(), reader, false, "", "logs", "extra"); code != exitUsage || errOut == "" {
		t.Fatalf("gw logs with an argument: code=%d err=%q", code, errOut)
	}

	code, out, _ = cg.execCLI(t, context.Background(), reader, false, "", "add", "gateway:logs")
	if code != exitPending {
		t.Fatalf("gw add gateway:logs: code=%d out=%q, want pending approval", code, out)
	}
	if err := cg.approvePendingRequest(extractField(t, out, "request_id: ")); err != nil {
		t.Fatal(err)
	}

	code, out, errOut = cg.execCLI(t, context.Background(), reader, false, "", "logs")
	if code != exitOK || errOut != "" || !strings.HasSuffix(out, "\n") {
		t.Fatalf("gw logs: code=%d err=%q out=%q", code, errOut, out)
	}
	sawOtherAgent := false
	for line := range strings.SplitSeq(strings.TrimSuffix(out, "\n"), "\n") {
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("gw logs line %q is not JSON: %v", line, err)
		}
		if entry["msg"] == "grant_auto_approved" {
			sawOtherAgent = true
		}
	}
	if !sawOtherAgent {
		t.Fatalf("gw logs does not show the other agent's grant: %s", out)
	}
}

// gw logs escapes terminal controls and invisible format characters in the
// gateway's lines, keeps one JSON line per entry, and says on stderr, not in
// the output, when the gateway dropped the oldest entries.
func TestCLILogsEscapesAndNotesTruncation(t *testing.T) {
	cg := startCLIRealGateway(t, time.Now(), 30*24*time.Hour)
	dir := t.TempDir()
	if code, _, errOut := cg.execCLI(t, context.Background(), dir, true, "", "init"); code != exitOK {
		t.Fatalf("gw init: code=%d err=%q", code, errOut)
	}
	// Raw runes the gateway's JSON encoder leaves unescaped: a BiDi
	// override, a C1 control (CSI) and DEL.
	body := "{\"msg\":\"first\",\"ref\":\"a\u202eb\"}\n{\"msg\":\"second\",\"x\":\"\u009b31m\u007f\"}\n"
	const want = `{"msg":"first","ref":"a\u202eb"}` + "\n" + `{"msg":"second","x":"\u009b31m\u007f"}` + "\n"

	for _, truncated := range []bool{false, true} {
		cg.mu.Lock()
		cg.overrideLogs, cg.overrideLogsTruncated = []byte(body), truncated
		cg.mu.Unlock()
		code, out, errOut := cg.execCLI(t, context.Background(), dir, false, "", "logs")
		if code != exitOK || out != want {
			t.Fatalf("gw logs (truncated=%v): code=%d out=%q, want %q", truncated, code, out, want)
		}
		for i, line := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
			var entry map[string]any
			if err := json.Unmarshal([]byte(line), &entry); err != nil {
				t.Fatalf("escaped line %d %q is not JSON: %v", i, line, err)
			}
			if i == 0 && entry["ref"] != "a\u202eb" {
				t.Fatalf("escaped line decodes to %q, want the original value", entry["ref"])
			}
		}
		const note = "gw logs: the oldest entries of the last 24 hours were dropped by the gateway's size limit\n"
		if truncated && errOut != note || !truncated && errOut != "" {
			t.Fatalf("gw logs (truncated=%v) stderr = %q", truncated, errOut)
		}
	}
}
