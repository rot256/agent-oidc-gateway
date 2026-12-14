package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// TestGHAPIJSONStrings: gw gh's --json data has gh's view of GitHub's
// strings, control characters in caret notation as go-gh's API transport
// rewrites them; nothing else changes.
func TestGHAPIJSONStrings(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{`{"a":"x\u001by","b":["\u009b31m"],"c":1,"d":null}`, `{"a":"x^[y","b":["^[31m"],"c":1,"d":null}`},
		{`["\u001c","tab\tnew\nline","plain","quote \" and \\"]`, `["^\\","tab\tnew\nline","plain","quote \" and \\"]`},
		{`{"k\u0007":"\u0000"}`, `{"k^G":"^@"}`},
		{`[]`, `[]`},
	} {
		got, err := ghAPIJSONStrings([]byte(tc.in))
		if err != nil || string(got) != tc.want {
			t.Errorf("ghAPIJSONStrings(%s) = %s, %v; want %s", tc.in, got, err, tc.want)
		}
	}
	if _, err := ghAPIJSONStrings([]byte(`["open`)); !errors.Is(err, errGHJSONUnterminated) {
		t.Fatalf("unterminated string: err = %v", err)
	}
}

// TestGHExportWrite covers the exporter without a terminal: --jq wins over
// --template, output before an error stays on stdout, gh's error is on
// stderr, and the template color helpers print no color.
func TestGHExportWrite(t *testing.T) {
	data := []byte(`[{"n":1,"t":"one"},{"n":2,"t":"two"}]` + "\n")
	for _, tc := range []struct {
		name             string
		export           ghExport
		wantOut, wantErr string
		wantCode         int
	}{
		{name: "plain", wantOut: string(data)},
		{name: "jq", export: ghExport{jq: ".[].t"}, wantOut: "one\ntwo\n"},
		{name: "jq_wins", export: ghExport{jq: ".[0].n", template: "x"}, wantOut: "1\n"},
		{name: "jq_error_after_output", export: ghExport{jq: ".[] | if .n == 2 then error(\"bad\") else .t end"}, wantOut: "one\n", wantErr: "error: bad\n", wantCode: 1},
		{name: "jq_parse_error", export: ghExport{jq: ".["}, wantErr: "failed to parse jq expression (line 1, column 3)\n    .[\n      ^  unexpected EOF\n", wantCode: 1},
		{name: "template", export: ghExport{template: `{{range .}}{{tablerow .n .t}}{{end}}`}, wantOut: "1  one\n2  two\n"},
		{name: "template_color_off", export: ghExport{template: `{{color "red" "x"}} {{autocolor "red" "y"}}`}, wantOut: "x y"},
		{name: "template_error_after_output", export: ghExport{template: `a{{index . 5}}`}, wantOut: "a",
			wantErr: "template: :1:3: executing \"\" at <index . 5>: error calling index: index out of range: 5\n", wantCode: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			code := tc.export.write(cliOptions{stdout: &out, stderr: &errOut}, ghIO{width: 80}, "gw gh", data, "")
			if code != tc.wantCode || out.String() != tc.wantOut || errOut.String() != tc.wantErr {
				t.Fatalf("got (%d, %q, %q), want (%d, %q, %q)", code, out.String(), errOut.String(), tc.wantCode, tc.wantOut, tc.wantErr)
			}
		})
	}
}

type ghBrokenStdout struct{}

func (ghBrokenStdout) Write([]byte) (int, error) { return 0, errors.New("broken pipe") }

// TestGHExportWriteFailure: a failed stdout write is reported once, as
// for any gw gh output.
func TestGHExportWriteFailure(t *testing.T) {
	var errOut bytes.Buffer
	code := ghExport{jq: ".[]"}.write(cliOptions{stdout: ghBrokenStdout{}, stderr: &errOut}, ghIO{}, "gw gh pr list", []byte(`[1,2]`), "")
	if code != exitGHError || errOut.String() != "gw gh pr list: could not write output\n" {
		t.Fatalf("got (%d, %q)", code, errOut.String())
	}
	if strings.Count(errOut.String(), "\n") != 1 {
		t.Fatalf("reported more than once: %q", errOut.String())
	}
}
