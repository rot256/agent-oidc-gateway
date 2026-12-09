package gitgw

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

func testPktLine(s string) string {
	return fmt.Sprintf("%04x%s", len(s)+4, s)
}

func TestParsePushCommands(t *testing.T) {
	zero40 := strings.Repeat("0", 40)
	oidA := strings.Repeat("a", 40)
	oidB := strings.Repeat("b", 40)
	oidC := strings.Repeat("c", 40)
	zero64 := strings.Repeat("0", 64)
	oid64 := strings.Repeat("d", 64)

	t.Run("single_command_with_capabilities_and_pack_preserved", func(t *testing.T) {
		hdr := testPktLine(zero40+" "+oidA+" refs/heads/agent/alice-00000000/feat\x00 report-status side-band-64k atomic agent=git/2.47\n") + "0000"
		pack := []byte("PACK\x00\x00\x00\x02rest-of-pack")
		br := bufio.NewReader(iotest.OneByteReader(bytes.NewReader(append([]byte(hdr), pack...))))

		got, err := parsePushCommands(br, maxPreReceiveBytes)
		if err != nil {
			t.Fatalf("parsePushCommands: %v", err)
		}
		if len(got.Updates) != 1 {
			t.Fatalf("updates = %d, want 1", len(got.Updates))
		}
		if got.Updates[0] != (RefUpdate{OldOID: zero40, NewOID: oidA, Ref: "refs/heads/agent/alice-00000000/feat"}) {
			t.Fatalf("update = %+v", got.Updates[0])
		}
		if !got.Caps.ReportStatus || !got.Caps.SideBand64k || !got.Caps.Atomic || got.Caps.PushOptions {
			t.Fatalf("caps = %+v", got.Caps)
		}
		if string(got.RawBytes) != hdr {
			t.Fatalf("raw bytes mismatch: got %q, want %q", got.RawBytes, hdr)
		}
		rem, err := io.ReadAll(br)
		if err != nil {
			t.Fatalf("read remaining pack: %v", err)
		}
		if !bytes.Equal(rem, pack) {
			t.Fatalf("remaining pack = %q, want %q", rem, pack)
		}
	})

	t.Run("shallow_multiple_refs_and_push_options", func(t *testing.T) {
		hdr := testPktLine("shallow "+oidC+"\n") +
			testPktLine(zero40+" "+oidA+" refs/heads/agent/a/one\x00report-status-v2 push-options\n") +
			testPktLine(oidA+" "+oidB+" refs/heads/agent/a/two\n") +
			"0000" +
			testPktLine("ci.skip\n") +
			testPktLine("mr.create\n") +
			"0000"
		got, err := parsePushCommands(bytes.NewReader([]byte(hdr)), maxPreReceiveBytes)
		if err != nil {
			t.Fatalf("parsePushCommands: %v", err)
		}
		if len(got.Shallow) != 1 || got.Shallow[0] != oidC {
			t.Fatalf("shallow = %v, want [%s]", got.Shallow, oidC)
		}
		if len(got.Updates) != 2 {
			t.Fatalf("updates = %d, want 2", len(got.Updates))
		}
		if !got.Caps.ReportStatusV2 || !got.Caps.PushOptions {
			t.Fatalf("caps = %+v", got.Caps)
		}
		if len(got.PushOptions) != 2 || got.PushOptions[0] != "ci.skip" || got.PushOptions[1] != "mr.create" {
			t.Fatalf("push options = %v", got.PushOptions)
		}
		if string(got.RawBytes) != hdr {
			t.Fatalf("raw bytes mismatch")
		}
	})

	t.Run("push_options_value_form_and_known_capabilities", func(t *testing.T) {
		hdr := testPktLine(zero40+" "+oidA+" refs/heads/agent/a/one\x00  report-status=1 side-band-64k=yes push-options=1 atomic=1 quiet=1 object-format=sha1 session-id=sid-123 ofs-delta delete-refs no-thin no-progress agent=git/2.47  \n") +
			"0000" +
			testPktLine("ci.skip\n") +
			"0000"
		pack := []byte("PACK-bytes")
		br := bufio.NewReader(bytes.NewReader(append([]byte(hdr), pack...)))

		got, err := parsePushCommands(br, maxPreReceiveBytes)
		if err != nil {
			t.Fatalf("parsePushCommands: %v", err)
		}
		if !got.Caps.ReportStatus || !got.Caps.SideBand64k || !got.Caps.PushOptions || !got.Caps.Atomic || !got.Caps.Quiet {
			t.Fatalf("caps = %+v", got.Caps)
		}
		if len(got.PushOptions) != 1 || got.PushOptions[0] != "ci.skip" {
			t.Fatalf("push options = %v, want [ci.skip]", got.PushOptions)
		}
		rem, err := io.ReadAll(br)
		if err != nil {
			t.Fatalf("read remaining pack: %v", err)
		}
		if !bytes.Equal(rem, pack) {
			t.Fatalf("remaining pack = %q, want %q", rem, pack)
		}
	})

	t.Run("empty_flush_and_initial_eof", func(t *testing.T) {
		got, err := parsePushCommands(bytes.NewReader([]byte("0000")), maxPreReceiveBytes)
		if err != nil {
			t.Fatalf("empty flush: %v", err)
		}
		if len(got.Updates) != 0 || string(got.RawBytes) != "0000" {
			t.Fatalf("empty flush got updates=%v raw=%q", got.Updates, got.RawBytes)
		}

		gotEOF, err := parsePushCommands(bytes.NewReader(nil), maxPreReceiveBytes)
		if err != nil {
			t.Fatalf("initial EOF: %v", err)
		}
		if len(gotEOF.Updates) != 0 || len(gotEOF.RawBytes) != 0 {
			t.Fatalf("initial EOF got updates=%v raw=%q", gotEOF.Updates, gotEOF.RawBytes)
		}
	})

	t.Run("sha256_commands_and_absent_pack_delete", func(t *testing.T) {
		hdr := testPktLine(oid64+" "+zero64+" refs/heads/old\x00report-status\n") + "0000"
		got, err := parsePushCommands(bytes.NewReader([]byte(hdr)), maxPreReceiveBytes)
		if err != nil {
			t.Fatalf("sha256 delete: %v", err)
		}
		if len(got.Updates) != 1 || !IsZeroOID(got.Updates[0].NewOID) {
			t.Fatalf("updates = %+v", got.Updates)
		}
	})

	t.Run("longest_valid_pkt_line_bounds", func(t *testing.T) {
		// git accepts pkt-lines up to 65523 bytes total (payload < LARGE_PACKET_MAX=65520).
		prefix := zero40 + " " + oidA + " refs/heads/a\x00report-status agent="
		for _, total := range []int{65520, 65521, 65522, 65523} {
			padLen := total - 4 - len(prefix) - 1
			line := prefix + strings.Repeat("x", padLen) + "\n"
			raw := fmt.Sprintf("%04x%s0000", total, line)
			got, err := parsePushCommands(bytes.NewReader([]byte(raw)), maxPreReceiveBytes)
			if err != nil {
				t.Fatalf("total=%d: unexpected error: %v", total, err)
			}
			if len(got.Updates) != 1 || !got.Caps.ReportStatus {
				t.Fatalf("total=%d: updates=%+v caps=%+v", total, got.Updates, got.Caps)
			}
		}

		// 65524 bytes exceeds maxPktLineLen and must be rejected as malformed.
		overPayload := prefix + strings.Repeat("x", 65524-4-len(prefix)-1) + "\n"
		overRaw := fmt.Sprintf("%04x%s0000", 65524, overPayload)
		if _, err := parsePushCommands(bytes.NewReader([]byte(overRaw)), maxPreReceiveBytes); !errors.Is(err, ErrPushMalformedPktLine) {
			t.Fatalf("total=65524 err = %v, want ErrPushMalformedPktLine", err)
		}
	})

	errCases := []struct {
		name     string
		input    string
		maxBytes int
		wantErr  error
	}{
		{
			name:     "push_cert_rejected",
			input:    testPktLine("push-cert\x00report-status\n") + "0000",
			maxBytes: maxPreReceiveBytes,
			wantErr:  ErrPushUnsupportedSection,
		},
		{
			name:     "unknown_section_rejected",
			input:    testPktLine("mystery-section arg\n") + "0000",
			maxBytes: maxPreReceiveBytes,
			wantErr:  ErrPushUnsupportedSection,
		},
		{
			name:     "shallow_after_command_rejected",
			input:    testPktLine(zero40+" "+oidA+" refs/heads/a\x00report-status\n") + testPktLine("shallow "+oidB+"\n") + "0000",
			maxBytes: maxPreReceiveBytes,
			wantErr:  ErrPushUnsupportedSection,
		},
		{
			name:     "delim_packet_rejected",
			input:    "0001",
			maxBytes: maxPreReceiveBytes,
			wantErr:  ErrPushUnsupportedSection,
		},
		{
			name:     "response_end_packet_rejected",
			input:    "0002",
			maxBytes: maxPreReceiveBytes,
			wantErr:  ErrPushUnsupportedSection,
		},
		{
			name:     "length_0003_rejected",
			input:    "0003",
			maxBytes: maxPreReceiveBytes,
			wantErr:  ErrPushMalformedPktLine,
		},
		{
			name:     "non_hex_length_rejected",
			input:    "zzzz",
			maxBytes: maxPreReceiveBytes,
			wantErr:  ErrPushMalformedPktLine,
		},
		{
			name:     "truncated_before_flush",
			input:    testPktLine(zero40 + " " + oidA + " refs/heads/a\x00report-status\n"),
			maxBytes: maxPreReceiveBytes,
			wantErr:  ErrPushMalformedPktLine,
		},
		{
			name:     "truncated_push_options",
			input:    testPktLine(zero40+" "+oidA+" refs/heads/a\x00push-options\n") + "0000" + testPktLine("opt1\n"),
			maxBytes: maxPreReceiveBytes,
			wantErr:  ErrPushMalformedPktLine,
		},
		{
			name:     "empty_command_packet",
			input:    "00040000",
			maxBytes: maxPreReceiveBytes,
			wantErr:  ErrPushMalformedCommand,
		},
		{
			name:     "duplicate_ref",
			input:    testPktLine(zero40+" "+oidA+" refs/heads/a\x00report-status\n") + testPktLine(zero40+" "+oidB+" refs/heads/a\n") + "0000",
			maxBytes: maxPreReceiveBytes,
			wantErr:  ErrPushDuplicateRef,
		},
		{
			name:     "mixed_oid_lengths",
			input:    testPktLine(zero40+" "+oidA+" refs/heads/a\x00report-status\n") + testPktLine(zero64+" "+oid64+" refs/heads/b\n") + "0000",
			maxBytes: maxPreReceiveBytes,
			wantErr:  ErrPushMalformedCommand,
		},
		{
			name:     "nul_in_second_command",
			input:    testPktLine(zero40+" "+oidA+" refs/heads/a\x00report-status\n") + testPktLine(zero40+" "+oidB+" refs/heads/b\x00quiet\n") + "0000",
			maxBytes: maxPreReceiveBytes,
			wantErr:  ErrPushMalformedCommand,
		},
		{
			name:     "oversize_header",
			input:    testPktLine(zero40+" "+oidA+" refs/heads/a\x00report-status\n") + "0000",
			maxBytes: 64,
			wantErr:  ErrPushHeaderTooLarge,
		},
		{
			name:     "oversize_push_options",
			input:    testPktLine(zero40+" "+oidA+" refs/heads/a\x00push-options\n") + "0000" + testPktLine(strings.Repeat("k", 200)+"\n") + "0000",
			maxBytes: 200,
			wantErr:  ErrPushHeaderTooLarge,
		},
		{
			name:     "unknown_capability_fails_closed",
			input:    testPktLine(zero40+" "+oidA+" refs/heads/a\x00report-status future-section\n") + "0000",
			maxBytes: maxPreReceiveBytes,
			wantErr:  ErrPushUnsupportedSection,
		},
		{
			name:     "push_cert_capability_fails_closed",
			input:    testPktLine(zero40+" "+oidA+" refs/heads/a\x00report-status push-cert=nonce\n") + "0000",
			maxBytes: maxPreReceiveBytes,
			wantErr:  ErrPushUnsupportedSection,
		},
		{
			name:     "tab_in_capabilities_rejected",
			input:    testPktLine(zero40+" "+oidA+" refs/heads/a\x00report-status\tpush-options\n") + "0000",
			maxBytes: maxPreReceiveBytes,
			wantErr:  ErrPushMalformedCommand,
		},
		{
			name:     "cr_in_capabilities_rejected",
			input:    testPktLine(zero40+" "+oidA+" refs/heads/a\x00report-status\r\n") + "0000",
			maxBytes: maxPreReceiveBytes,
			wantErr:  ErrPushMalformedCommand,
		},
		{
			name:     "nbsp_not_treated_as_capability_separator",
			input:    testPktLine(zero40+" "+oidA+" refs/heads/a\x00\u00a0push-options\n") + "0000",
			maxBytes: maxPreReceiveBytes,
			wantErr:  ErrPushUnsupportedSection,
		},
		{
			name:     "empty_capability_name_rejected",
			input:    testPktLine(zero40+" "+oidA+" refs/heads/a\x00report-status =val\n") + "0000",
			maxBytes: maxPreReceiveBytes,
			wantErr:  ErrPushMalformedCommand,
		},
	}

	for _, tc := range errCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parsePushCommands(bytes.NewReader([]byte(tc.input)), tc.maxBytes); !errors.Is(err, tc.wantErr) {
				t.Fatalf("parsePushCommands(%s) err = %v, want %v", tc.name, err, tc.wantErr)
			}
		})
	}
}

func FuzzParsePushCommands(f *testing.F) {
	zero40 := strings.Repeat("0", 40)
	oidA := strings.Repeat("a", 40)
	f.Add([]byte("0000"))
	f.Add([]byte(testPktLine(zero40+" "+oidA+" refs/heads/main\x00report-status side-band-64k\n") + "0000PACK"))
	f.Add([]byte(testPktLine("shallow "+oidA+"\n") + testPktLine(zero40+" "+oidA+" refs/heads/a\x00push-options\n") + "0000" + testPktLine("opt=1\n") + "0000"))
	f.Add([]byte(testPktLine(zero40+" "+oidA+" refs/heads/a\x00push-options=1 report-status-v2\n") + "0000" + testPktLine("opt=1\n") + "0000"))
	f.Add([]byte(testPktLine(zero40+" "+oidA+" refs/heads/a\x00report-status\tpush-options\n") + "0000"))
	f.Add([]byte(testPktLine(zero40+" "+oidA+" refs/heads/a\x00unknown-cap\n") + "0000"))
	f.Add([]byte(testPktLine("push-cert\x00report-status\n") + "0000"))
	f.Add([]byte("0003"))
	f.Add([]byte("ffff"))

	f.Fuzz(func(t *testing.T, data []byte) {
		const limit = 16 << 10
		br := bufio.NewReader(bytes.NewReader(data))
		res, err := parsePushCommands(br, limit)
		if err != nil {
			return
		}
		if len(res.RawBytes) > limit {
			t.Fatalf("RawBytes len %d exceeded limit %d", len(res.RawBytes), limit)
		}
		rem, _ := io.ReadAll(br)
		if !bytes.Equal(append(append([]byte(nil), res.RawBytes...), rem...), data) {
			t.Fatalf("RawBytes + remaining != input")
		}
		seen := make(map[string]struct{}, len(res.Updates))
		oidLen := 0
		for _, s := range res.Shallow {
			if !isHexOID(s) {
				t.Fatalf("invalid shallow oid %q", s)
			}
			if oidLen == 0 {
				oidLen = len(s)
			} else if len(s) != oidLen {
				t.Fatalf("mixed shallow oid len")
			}
		}
		for _, u := range res.Updates {
			if !isHexOID(u.OldOID) || !isHexOID(u.NewOID) || len(u.OldOID) != len(u.NewOID) || u.Ref == "" {
				t.Fatalf("invalid update %+v", u)
			}
			if oidLen == 0 {
				oidLen = len(u.OldOID)
			} else if len(u.OldOID) != oidLen {
				t.Fatalf("mixed update oid len")
			}
			if _, dup := seen[u.Ref]; dup {
				t.Fatalf("duplicate ref %q", u.Ref)
			}
			seen[u.Ref] = struct{}{}
		}
	})
}

func TestEvaluatePushUpdates(t *testing.T) {
	prefix := enrolled.BranchPrefix(t, "alice-00000000")
	zero := strings.Repeat("0", 40)
	oldOID := strings.Repeat("1", 40)
	newOID := strings.Repeat("2", 40)

	cases := []struct {
		name       string
		rules      pushPolicyRules
		updates    []RefUpdate
		wantOK     bool
		wantReason string
		wantSubstr string
	}{
		{
			name:    "own_prefix_create_allowed",
			rules:   pushPolicyRules{BranchPrefix: prefix},
			updates: []RefUpdate{{OldOID: zero, NewOID: newOID, Ref: "refs/heads/agent/alice-00000000/feat"}},
			wantOK:  true,
		},
		{
			name:    "own_prefix_update_allowed",
			rules:   pushPolicyRules{BranchPrefix: prefix},
			updates: []RefUpdate{{OldOID: oldOID, NewOID: newOID, Ref: "refs/heads/agent/alice-00000000/feat"}},
			wantOK:  true,
		},
		{
			name:    "non_agent_branch_passes_stream_check_for_grant_check",
			rules:   pushPolicyRules{BranchPrefix: prefix},
			updates: []RefUpdate{{OldOID: oldOID, NewOID: newOID, Ref: "refs/heads/main"}},
			wantOK:  true,
		},
		{
			name:       "foreign_agent_prefix_refused",
			rules:      pushPolicyRules{BranchPrefix: prefix},
			updates:    []RefUpdate{{OldOID: zero, NewOID: newOID, Ref: "refs/heads/agent/bob-00000000/feat"}},
			wantOK:     false,
			wantReason: "disallowed_ref",
			wantSubstr: "outside allowed prefix",
		},
		{
			name:       "own_prefix_reserved_suffix_refused",
			rules:      pushPolicyRules{BranchPrefix: prefix},
			updates:    []RefUpdate{{OldOID: zero, NewOID: newOID, Ref: "refs/heads/agent/alice-00000000/HEAD"}},
			wantOK:     false,
			wantReason: "disallowed_ref",
			wantSubstr: "reserved branch name",
		},
		{
			name:       "branch_delete_refused_by_default",
			rules:      pushPolicyRules{BranchPrefix: prefix},
			updates:    []RefUpdate{{OldOID: oldOID, NewOID: zero, Ref: "refs/heads/agent/alice-00000000/feat"}},
			wantOK:     false,
			wantReason: "delete_denied",
			wantSubstr: "branch deletion is not allowed",
		},
		{
			name:    "branch_delete_allowed_with_rule_option",
			rules:   pushPolicyRules{BranchPrefix: prefix, AllowBranchDelete: true},
			updates: []RefUpdate{{OldOID: oldOID, NewOID: zero, Ref: "refs/heads/agent/alice-00000000/feat"}},
			wantOK:  true,
		},
		{
			name:       "tag_create_refused_without_tag_rule",
			rules:      pushPolicyRules{BranchPrefix: prefix},
			updates:    []RefUpdate{{OldOID: zero, NewOID: newOID, Ref: "refs/tags/v1.0.0"}},
			wantOK:     false,
			wantReason: "tag_denied",
			wantSubstr: "pushing tags is not allowed",
		},
		{
			name:    "tag_create_allowed_with_tag_rule",
			rules:   pushPolicyRules{BranchPrefix: prefix, AllowTagCreate: true},
			updates: []RefUpdate{{OldOID: zero, NewOID: newOID, Ref: "refs/tags/v1.0.0"}},
			wantOK:  true,
		},
		{
			name:       "tag_update_refused_without_update_option",
			rules:      pushPolicyRules{BranchPrefix: prefix, AllowTagCreate: true},
			updates:    []RefUpdate{{OldOID: oldOID, NewOID: newOID, Ref: "refs/tags/v1.0.0"}},
			wantOK:     false,
			wantReason: "tag_update_denied",
			wantSubstr: "updating existing tags is not allowed",
		},
		{
			name:    "tag_update_allowed_with_update_option",
			rules:   pushPolicyRules{BranchPrefix: prefix, AllowTagCreate: true, AllowTagUpdate: true},
			updates: []RefUpdate{{OldOID: oldOID, NewOID: newOID, Ref: "refs/tags/v1.0.0"}},
			wantOK:  true,
		},
		{
			name:       "tag_delete_refused_without_delete_option",
			rules:      pushPolicyRules{BranchPrefix: prefix, AllowTagCreate: true},
			updates:    []RefUpdate{{OldOID: oldOID, NewOID: zero, Ref: "refs/tags/v1.0.0"}},
			wantOK:     false,
			wantReason: "delete_denied",
			wantSubstr: "tag deletion is not allowed",
		},
		{
			name:    "tag_delete_allowed_with_delete_option",
			rules:   pushPolicyRules{BranchPrefix: prefix, AllowTagCreate: true, AllowTagDelete: true},
			updates: []RefUpdate{{OldOID: oldOID, NewOID: zero, Ref: "refs/tags/v1.0.0"}},
			wantOK:  true,
		},
		{
			name:       "notes_namespace_refused",
			rules:      pushPolicyRules{BranchPrefix: prefix},
			updates:    []RefUpdate{{OldOID: zero, NewOID: newOID, Ref: "refs/notes/commits"}},
			wantOK:     false,
			wantReason: "disallowed_ref",
			wantSubstr: "not under refs/heads/ or refs/tags/",
		},
		{
			name:       "bare_head_refused",
			rules:      pushPolicyRules{BranchPrefix: prefix},
			updates:    []RefUpdate{{OldOID: oldOID, NewOID: newOID, Ref: "HEAD"}},
			wantOK:     false,
			wantReason: "disallowed_ref",
			wantSubstr: "not under refs/heads/ or refs/tags/",
		},
		{
			name:  "multi_ref_fails_when_second_ref_denied",
			rules: pushPolicyRules{BranchPrefix: prefix},
			updates: []RefUpdate{
				{OldOID: zero, NewOID: newOID, Ref: "refs/heads/agent/alice-00000000/ok"},
				{OldOID: oldOID, NewOID: zero, Ref: "refs/heads/agent/alice-00000000/del"},
			},
			wantOK:     false,
			wantReason: "delete_denied",
			wantSubstr: "branch deletion is not allowed",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, decisions, reason, ok := evaluatePushUpdates(tc.updates, tc.rules)
			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v (reason=%q decisions=%+v)", ok, tc.wantOK, reason, decisions)
			}
			if !tc.wantOK {
				if reason != tc.wantReason {
					t.Fatalf("reason = %q, want %q", reason, tc.wantReason)
				}
				found := false
				for _, d := range decisions {
					if !d.Allowed && strings.Contains(d.Message, tc.wantSubstr) {
						found = true
					}
				}
				if !found {
					t.Fatalf("decisions %+v missing message %q", decisions, tc.wantSubstr)
				}
			}
		})
	}
}

func TestWriteReportStatus(t *testing.T) {
	decisions := []pushRefDecision{
		{Ref: "refs/heads/agent/a/ok", Allowed: true},
		{Ref: "refs/heads/main", Allowed: false, Reason: "access_denied", Message: "gateway: missing grant\nnext line"},
	}

	t.Run("plain_report_status", func(t *testing.T) {
		var buf bytes.Buffer
		if err := writeReportStatus(&buf, pushCapabilities{ReportStatus: true}, decisions); err != nil {
			t.Fatalf("writeReportStatus: %v", err)
		}
		want := testPktLine("unpack ok\n") +
			testPktLine("ng refs/heads/agent/a/ok gateway: push rejected because another ref was denied\n") +
			testPktLine("ng refs/heads/main gateway: missing grant next line\n") +
			"0000"
		if buf.String() != want {
			t.Fatalf("got %q, want %q", buf.String(), want)
		}
	})

	t.Run("sideband_64k_report_status_v2", func(t *testing.T) {
		var buf bytes.Buffer
		if err := writeReportStatus(&buf, pushCapabilities{ReportStatusV2: true, SideBand64k: true}, decisions); err != nil {
			t.Fatalf("writeReportStatus: %v", err)
		}
		inner := testPktLine("unpack ok\n") +
			testPktLine("ng refs/heads/agent/a/ok gateway: push rejected because another ref was denied\n") +
			testPktLine("ng refs/heads/main gateway: missing grant next line\n") +
			"0000"
		want := testPktLine("\x01"+inner) + "0000"
		if buf.String() != want {
			t.Fatalf("got %q, want %q", buf.String(), want)
		}
	})

	t.Run("sideband_1000_chunks_large_status", func(t *testing.T) {
		many := make([]pushRefDecision, 30)
		for i := range many {
			many[i] = pushRefDecision{
				Ref:     fmt.Sprintf("refs/heads/branch-%02d", i),
				Allowed: false,
				Message: "gateway: denied " + strings.Repeat("x", 40),
			}
		}
		var buf bytes.Buffer
		if err := writeReportStatus(&buf, pushCapabilities{ReportStatus: true, SideBand: true}, many); err != nil {
			t.Fatalf("writeReportStatus: %v", err)
		}
		// Demux side-band packets and verify every packet is <= 1000 bytes.
		r := bytes.NewReader(buf.Bytes())
		var demuxed bytes.Buffer
		packets := 0
		for {
			var lenBuf [4]byte
			if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
				t.Fatalf("read side-band len: %v", err)
			}
			n, ok := parsePktLineLen(lenBuf[:])
			if !ok {
				t.Fatalf("bad side-band len %q", lenBuf)
			}
			if n == 0 {
				break
			}
			if n > 1000 {
				t.Fatalf("side-band packet len %d > 1000", n)
			}
			payload := make([]byte, n-4)
			if _, err := io.ReadFull(r, payload); err != nil {
				t.Fatalf("read side-band payload: %v", err)
			}
			if payload[0] != 1 {
				t.Fatalf("band = %d, want 1", payload[0])
			}
			demuxed.Write(payload[1:])
			packets++
		}
		if packets < 2 {
			t.Fatalf("expected chunked side-band packets, got %d", packets)
		}
		if !strings.HasPrefix(demuxed.String(), testPktLine("unpack ok\n")) || !strings.HasSuffix(demuxed.String(), "0000") {
			t.Fatalf("unexpected demuxed payload: %q", demuxed.String())
		}
	})
}
