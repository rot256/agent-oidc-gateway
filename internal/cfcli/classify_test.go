package cfcli

import (
	"maps"
	"slices"
	"testing"
)

func TestNeedsGateway(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want bool
	}{
		// API commands.
		{[]string{"dns", "records", "list", "--zone", "z"}, true},
		{[]string{"zones", "list"}, true},
		{[]string{"--zone", "z", "dns", "records", "list"}, true},
		{[]string{"-z", "z", "dns", "records", "list"}, true},
		{[]string{"--zone=z", "dns", "records", "list"}, true},
		{[]string{"-qz", "z", "dns", "records", "list"}, true},
		{[]string{"--profile", "p", "zones", "list"}, true},
		{[]string{"-m", "production", "zones", "list"}, true},
		{[]string{"--persist-to", "dir", "zones", "list"}, true},
		{[]string{"zones", "list", "--dry-run=false"}, true},
		{[]string{"zones", "list", "--dry-run", "false"}, true},
		{[]string{"zones", "list", "--dry-run", "--no-dry-run"}, true},
		{[]string{"zones", "list", "--local=false"}, true},
		{[]string{"zones", "list", "--", "--dry-run"}, true},
		{[]string{"zones", "list", "--", "-h"}, true},
		{[]string{"ai", "run", "model"}, true},
		{[]string{"workers", "delete", "w"}, true},
		{[]string{"deploy"}, true},
		{[]string{"pages", "deploy", "dist"}, true},
		{[]string{"auth", "whoami"}, true},
		{[]string{"d1", "migrations", "apply", "db"}, true},
		{[]string{"deploy", "--helpful"}, true},
		// Help, version, dry runs and local simulations.
		{nil, false},
		{[]string{"-v"}, false},
		{[]string{"--version"}, false},
		{[]string{"--help"}, false},
		{[]string{"-h"}, false},
		{[]string{"dns", "records", "list", "--help"}, false},
		{[]string{"dns", "records", "list", "-h"}, false},
		{[]string{"dns", "records", "list", "-qh"}, false},
		{[]string{"zones", "list", "--dry-run"}, false},
		{[]string{"zones", "list", "--dryRun"}, false},
		{[]string{"zones", "list", "--dry_run"}, false},
		{[]string{"zones", "list", "--dry-run=true"}, false},
		{[]string{"zones", "list", "--dry-run", "true"}, false},
		{[]string{"--dry-run", "deploy"}, false},
		{[]string{"kv", "namespaces", "list", "--local"}, false},
		{[]string{"zones", "list", "--no-local", "--local"}, false},
		// cf's own local commands.
		{[]string{"build"}, false},
		{[]string{"dev"}, false},
		{[]string{"init", "my-app"}, false},
		{[]string{"migrate"}, false},
		{[]string{"self-update"}, false},
		{[]string{"schema", "dns", "records", "create"}, false},
		{[]string{"auth", "list"}, false},
		{[]string{"auth", "login"}, false},
		{[]string{"cli", "search", "list dns records"}, false},
		{[]string{"docs", "search", "dns"}, false},
		{[]string{"complete", "bash"}, false},
		{[]string{"d1", "migrations", "create", "init"}, false},
		{[]string{"workers", "types"}, false},
		{[]string{"access", "ssh", "--hostname", "h"}, false},
		// Groups and unknown commands: cf prints help or refuses them.
		{[]string{"dns"}, false},
		{[]string{"dns", "records"}, false},
		{[]string{"dns", "bogus", "list"}, false},
		{[]string{"whoami"}, false},
		{[]string{"--", "zones", "list"}, false},
		// A value-taking global option's value is not a command word.
		{[]string{"--zone", "deploy", "build"}, false},
		{[]string{"--zone", "build", "deploy"}, true},
	} {
		if got := NeedsGateway(tc.args); got != tc.want {
			t.Errorf("NeedsGateway(%q) = %t, want %t", tc.args, got, tc.want)
		}
	}
}

// TestOtherCommandsClassified fails when the generated table names one of
// cf's own commands without a decision in otherCommandUsesAPI, or the map
// names a command cf no longer has.
func TestOtherCommandsClassified(t *testing.T) {
	keys := slices.Sorted(maps.Keys(otherCommandUsesAPI))
	if !slices.Equal(keys, otherCommands) {
		t.Fatalf("otherCommandUsesAPI keys differ from the generated otherCommands:\n got %q\nwant %q", keys, otherCommands)
	}
	for alias, target := range commandAliases {
		if _, ok := commandTree()[target]; !ok {
			t.Errorf("alias %q names unknown command %q", alias, target)
		}
	}
}

func TestNormalizeOption(t *testing.T) {
	for in, want := range map[string]string{
		"dry-run": "dry-run", "dryRun": "dry-run", "dry_run": "dry-run", "dry_Run": "dry-run",
		"DRY-RUN": "dry-run", "persistTo": "persist-to", "a1B": "a1-b", "x..y": "x-y",
	} {
		if got := normalizeOption(in); got != want {
			t.Errorf("normalizeOption(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestGlobalValueOptions(t *testing.T) {
	got := GlobalValueOptions()
	slices.Sort(got)
	if want := []string{"event-code", "mode", "persist-to", "profile", "zone"}; !slices.Equal(got, want) {
		t.Fatalf("GlobalValueOptions = %q", got)
	}
}
