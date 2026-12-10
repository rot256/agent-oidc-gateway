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
	if code, _, errOut := cg.execCLI(t, context.Background(), other, false, "", "add", "github:read=example/auto-repo"); code != exitOK {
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
