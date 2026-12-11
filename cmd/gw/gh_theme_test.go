package main

import (
	"errors"
	"strings"
	"testing"
)

func TestGHXTermColorTheme(t *testing.T) {
	cases := []struct {
		reply string
		ok    bool
		dark  bool
	}{
		{"\x1b]11;rgb:0000/0000/0000\x1b", true, true},
		{"\x1b]11;rgb:ffff/ffff/ffff\x1b", true, false},
		{"\x1b]11;rgb:fdfd/f6f6/e3e3\a", true, false},
		{"\x1b]11;rgb:2828/2c2c/3434\x1b", true, true},
		{"\x1b]11;rgb:ffff/ffff/ffff", false, true},
		{"\x1b]11;rgba:ffff/ffff/ffff\x1b", false, true},
	}
	for _, tc := range cases {
		r, g, b, ok := ghXTermColor(tc.reply)
		if ok != tc.ok {
			t.Fatalf("ghXTermColor(%q) ok = %v, want %v", tc.reply, ok, tc.ok)
		}
		if ok && (ghHSLLightness(r, g, b) < 0.5) != tc.dark {
			t.Fatalf("ghXTermColor(%q) dark = %v, want %v", tc.reply, !tc.dark, tc.dark)
		}
	}
}

func TestGHThemeProbeNilIsNone(t *testing.T) {
	var p *ghThemeProbe
	if got := p.resolve(); got != ghThemeNone {
		t.Fatalf("nil probe theme = %q, want %q", got, ghThemeNone)
	}
	cs := ghColorScheme{enabled: true}
	if got := cs.tableHeader("ID"); got != "\x1b[0;4;39mID\x1b[0m" {
		t.Fatalf("tableHeader without theme = %q", got)
	}
	dark := ghColorScheme{enabled: true, theme: &ghThemeProbe{done: true, theme: ghThemeDark}}
	if got := dark.tableHeader("ID"); got != "\x1b[0;2;4;37mID\x1b[0m" {
		t.Fatalf("dark tableHeader = %q", got)
	}
	light := ghColorScheme{enabled: true, theme: &ghThemeProbe{done: true, theme: ghThemeLight}}
	if got := light.tableHeader("ID"); got != "\x1b[0;4;90mID\x1b[0m" {
		t.Fatalf("light tableHeader = %q", got)
	}
}

func TestGHContentOutSanitize(t *testing.T) {
	got, err := ghContentOutSanitize([]byte("a\x1b[31mb\tc\r\n\x00\x1c\u0085\u009bz\n"))
	if err != nil {
		t.Fatal(err)
	}
	if want := "a^[[31mb\tc\r\n^@^\\\\^E^[z\n"; string(got) != want {
		t.Fatalf("ghContentOutSanitize = %q, want %q", got, want)
	}

	// An invalid UTF-8 byte stops the never-closed transform writer: the
	// remainder stays buffered and is not written.
	got, err = ghContentOutSanitize([]byte("ok\nbad\xffrest\n"))
	if err != nil || string(got) != "ok\nbad" {
		t.Fatalf("invalid UTF-8: got %q, %v", got, err)
	}
	long := append([]byte("x\xff"), []byte(strings.Repeat("y", ghTransformBufSize))...)
	if got, err = ghContentOutSanitize(long); !errors.Is(err, errGHTransformShortSrc) || string(got) != "x" {
		t.Fatalf("long invalid remainder: got %q, %v", got, err)
	}
}

func TestGHDiffChangedFileNamesKeepGitQuotes(t *testing.T) {
	diff := "diff --git \"a/caf\\303\\251.go\" \"b/caf\\303\\251.go\"\nindex 1..2\n" +
		"diff --git a/plain.go b/plain.go\n"
	if got := string(extractGHDiffChangedFileNames([]byte(diff))); got != "\"caf\\303\\251.go\"\nplain.go\n" {
		t.Fatalf("names = %q", got)
	}
}

func TestGHArgsMinusFirstXSkipsFlagValues(t *testing.T) {
	fs := newGHSubcommandFlagSet("pr", "list").fs
	got := ghArgsMinusFirstX([]string{"-R", "list", "list", "--draft"}, "list", fs)
	if strings.Join(got, " ") != "-R list --draft" {
		t.Fatalf("ghArgsMinusFirstX = %q", got)
	}
}
