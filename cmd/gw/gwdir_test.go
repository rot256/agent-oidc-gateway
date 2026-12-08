package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
)

func TestEmptyGWDirRefused(t *testing.T) {
	lookup := func(set bool) func(string) (string, bool) {
		return func(key string) (string, bool) {
			if key == gwclient.EnvDir {
				return "", set
			}
			return "", false
		}
	}
	if err := checkGWDirSet(lookup(true)); !errors.Is(err, errEmptyGWDir) {
		t.Fatalf("empty GW_DIR: err = %v, want errEmptyGWDir", err)
	}
	if err := checkGWDirSet(lookup(false)); err != nil {
		t.Fatalf("unset GW_DIR: err = %v", err)
	}

	var stdout, stderr bytes.Buffer
	getenv := func(string) string { return "" }
	code := runMainWithLookup(context.Background(), []string{"gw", "status"}, t.TempDir(), getenv, lookup(true), &stdout, &stderr, time.Now)
	if code != exitUsage || stdout.Len() != 0 || !strings.Contains(stderr.String(), "GW_DIR is set but empty") {
		t.Fatalf("gw status with empty GW_DIR: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
}
