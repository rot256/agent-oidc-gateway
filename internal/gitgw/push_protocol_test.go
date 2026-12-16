package gitgw

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"runtime"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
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
		hdr := testPktLine(zero40+" "+oidA+" refs/heads/agent/alice/feat\x00 report-status side-band-64k atomic agent=git/2.47\n") + "0000"
		pack := []byte("PACK\x00\x00\x00\x02rest-of-pack")
		br := bufio.NewReader(iotest.OneByteReader(bytes.NewReader(append([]byte(hdr), pack...))))

		got, err := parsePushCommands(br)
		if err != nil {
			t.Fatalf("parsePushCommands: %v", err)
		}
		updates := got.Updates()
		if len(updates) != 1 {
			t.Fatalf("updates = %d, want 1", len(updates))
		}
		if updates[0] != (RefUpdate{OldOID: zero40, NewOID: oidA, Ref: "refs/heads/agent/alice/feat"}) {
			t.Fatalf("update = %+v", updates[0])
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
		got, err := parsePushCommands(bytes.NewReader([]byte(hdr)))
		if err != nil {
			t.Fatalf("parsePushCommands: %v", err)
		}
		shallow := got.Shallow()
		if len(shallow) != 1 || shallow[0] != oidC {
			t.Fatalf("shallow = %v, want [%s]", shallow, oidC)
		}
		if got.UpdateCount() != 2 || len(got.Updates()) != 2 {
			t.Fatalf("updates = %d, want 2", got.UpdateCount())
		}
		if !got.Caps.ReportStatusV2 || !got.Caps.PushOptions {
			t.Fatalf("caps = %+v", got.Caps)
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

		got, err := parsePushCommands(br)
		if err != nil {
			t.Fatalf("parsePushCommands: %v", err)
		}
		if !got.Caps.ReportStatus || !got.Caps.SideBand64k || !got.Caps.PushOptions || !got.Caps.Atomic || !got.Caps.Quiet {
			t.Fatalf("caps = %+v", got.Caps)
		}
		if string(got.RawBytes) != hdr {
			t.Fatalf("raw bytes mismatch")
		}
		rem, err := io.ReadAll(br)
		if err != nil {
			t.Fatalf("read remaining pack: %v", err)
		}
		if !bytes.Equal(rem, pack) {
			t.Fatalf("remaining pack = %q, want %q", rem, pack)
		}
	})

	t.Run("sideband_without_64k_does_not_enable_sideband_framing", func(t *testing.T) {
		hdr := testPktLine(zero40+" "+oidA+" refs/heads/a\x00report-status side-band\n") + "0000"
		got, err := parsePushCommands(bytes.NewReader([]byte(hdr)))
		if err != nil {
			t.Fatalf("parsePushCommands(side-band): %v", err)
		}
		if !got.Caps.ReportStatus || got.Caps.SideBand64k {
			t.Fatalf("caps = %+v, want ReportStatus=true SideBand64k=false", got.Caps)
		}
	})

	t.Run("empty_flush_and_initial_eof", func(t *testing.T) {
		got, err := parsePushCommands(bytes.NewReader([]byte("0000")))
		if err != nil {
			t.Fatalf("empty flush: %v", err)
		}
		if got.UpdateCount() != 0 || string(got.RawBytes) != "0000" {
			t.Fatalf("empty flush got updates=%v raw=%q", got.Updates(), got.RawBytes)
		}

		gotEOF, err := parsePushCommands(bytes.NewReader(nil))
		if err != nil {
			t.Fatalf("initial EOF: %v", err)
		}
		if gotEOF.UpdateCount() != 0 || len(gotEOF.RawBytes) != 0 {
			t.Fatalf("initial EOF got updates=%v raw=%q", gotEOF.Updates(), gotEOF.RawBytes)
		}
	})

	t.Run("sha256_commands_and_absent_pack_delete", func(t *testing.T) {
		hdr := testPktLine(oid64+" "+zero64+" refs/heads/old\x00report-status\n") + "0000"
		got, err := parsePushCommands(bytes.NewReader([]byte(hdr)))
		if err != nil {
			t.Fatalf("sha256 delete: %v", err)
		}
		updates := got.Updates()
		if len(updates) != 1 || !IsZeroOID(updates[0].NewOID) {
			t.Fatalf("updates = %+v", updates)
		}
	})

	t.Run("longest_valid_pkt_line_bounds", func(t *testing.T) {
		// git accepts pkt-lines up to 65523 bytes total (payload < LARGE_PACKET_MAX=65520).
		prefix := zero40 + " " + oidA + " refs/heads/a\x00report-status agent="
		for _, total := range []int{65520, 65521, 65522, 65523} {
			padLen := total - 4 - len(prefix) - 1
			line := prefix + strings.Repeat("x", padLen) + "\n"
			raw := fmt.Sprintf("%04x%s0000", total, line)
			got, err := parsePushCommands(bytes.NewReader([]byte(raw)))
			if err != nil {
				t.Fatalf("total=%d: unexpected error: %v", total, err)
			}
			if got.UpdateCount() != 1 || !got.Caps.ReportStatus {
				t.Fatalf("total=%d: updates=%+v caps=%+v", total, got.Updates(), got.Caps)
			}
		}

		// 65524 bytes exceeds maxPktLineLen and must be rejected as malformed.
		overPayload := prefix + strings.Repeat("x", 65524-4-len(prefix)-1) + "\n"
		overRaw := fmt.Sprintf("%04x%s0000", 65524, overPayload)
		if _, err := parsePushCommands(bytes.NewReader([]byte(overRaw))); !errors.Is(err, ErrPushMalformedPktLine) {
			t.Fatalf("total=65524 err = %v, want ErrPushMalformedPktLine", err)
		}
	})

	t.Run("no_gateway_ref_count_or_1mib_command_cap", func(t *testing.T) {
		// Verify more than 1000 refs and >1 MiB command section parse cleanly
		// under the 64 MiB command-list cap.
		var hdr bytes.Buffer
		const refCount = 1200
		longSeg := strings.Repeat("a", 900)
		for i := range refCount {
			line := fmt.Sprintf("%s %s refs/heads/agent/a/%s-%04d", zero40, oidA, longSeg, i)
			if i == 0 {
				line += "\x00report-status"
			}
			hdr.WriteString(testPktLine(line + "\n"))
		}
		hdr.WriteString("0000")
		if hdr.Len() <= 1<<20 {
			t.Fatalf("expected test header > 1 MiB, got %d bytes", hdr.Len())
		}
		got, err := parsePushCommands(bytes.NewReader(hdr.Bytes()))
		if err != nil {
			t.Fatalf("parsePushCommands(>1000 refs, >1 MiB): %v", err)
		}
		if got.UpdateCount() != refCount {
			t.Fatalf("updates = %d, want %d", got.UpdateCount(), refCount)
		}
		if len(got.RawBytes) != hdr.Len() {
			t.Fatalf("raw bytes = %d, want %d", len(got.RawBytes), hdr.Len())
		}
	})

	errCases := []struct {
		name    string
		input   string
		wantErr error
	}{
		{
			name:    "push_cert_rejected",
			input:   testPktLine("push-cert\x00report-status\n") + "0000",
			wantErr: ErrPushUnsupportedSection,
		},
		{
			name:    "unknown_section_rejected",
			input:   testPktLine("mystery-section arg\n") + "0000",
			wantErr: ErrPushUnsupportedSection,
		},
		{
			name:    "shallow_after_command_rejected",
			input:   testPktLine(zero40+" "+oidA+" refs/heads/a\x00report-status\n") + testPktLine("shallow "+oidB+"\n") + "0000",
			wantErr: ErrPushUnsupportedSection,
		},
		{
			name:    "delim_packet_rejected",
			input:   "0001",
			wantErr: ErrPushUnsupportedSection,
		},
		{
			name:    "response_end_packet_rejected",
			input:   "0002",
			wantErr: ErrPushUnsupportedSection,
		},
		{
			name:    "length_0003_rejected",
			input:   "0003",
			wantErr: ErrPushMalformedPktLine,
		},
		{
			name:    "non_hex_length_rejected",
			input:   "zzzz",
			wantErr: ErrPushMalformedPktLine,
		},
		{
			name:    "truncated_before_flush",
			input:   testPktLine(zero40 + " " + oidA + " refs/heads/a\x00report-status\n"),
			wantErr: ErrPushMalformedPktLine,
		},
		{
			name:    "truncated_push_options",
			input:   testPktLine(zero40+" "+oidA+" refs/heads/a\x00push-options\n") + "0000" + testPktLine("opt1\n"),
			wantErr: ErrPushMalformedPktLine,
		},
		{
			name:    "empty_command_packet",
			input:   "00040000",
			wantErr: ErrPushMalformedCommand,
		},
		{
			name:    "duplicate_ref",
			input:   testPktLine(zero40+" "+oidA+" refs/heads/a\x00report-status\n") + testPktLine(zero40+" "+oidB+" refs/heads/a\n") + "0000",
			wantErr: ErrPushDuplicateRef,
		},
		{
			name:    "mixed_oid_lengths",
			input:   testPktLine(zero40+" "+oidA+" refs/heads/a\x00report-status\n") + testPktLine(zero64+" "+oid64+" refs/heads/b\n") + "0000",
			wantErr: ErrPushMalformedCommand,
		},
		{
			name:    "nul_in_second_command",
			input:   testPktLine(zero40+" "+oidA+" refs/heads/a\x00report-status\n") + testPktLine(zero40+" "+oidB+" refs/heads/b\x00quiet\n") + "0000",
			wantErr: ErrPushMalformedCommand,
		},
		{
			name:    "unknown_capability_fails_closed",
			input:   testPktLine(zero40+" "+oidA+" refs/heads/a\x00report-status future-section\n") + "0000",
			wantErr: ErrPushUnsupportedSection,
		},
		{
			name:    "push_cert_capability_fails_closed",
			input:   testPktLine(zero40+" "+oidA+" refs/heads/a\x00report-status push-cert=nonce\n") + "0000",
			wantErr: ErrPushUnsupportedSection,
		},
		{
			name:    "tab_in_capabilities_rejected",
			input:   testPktLine(zero40+" "+oidA+" refs/heads/a\x00report-status\tpush-options\n") + "0000",
			wantErr: ErrPushMalformedCommand,
		},
		{
			name:    "cr_in_capabilities_rejected",
			input:   testPktLine(zero40+" "+oidA+" refs/heads/a\x00report-status\r\n") + "0000",
			wantErr: ErrPushMalformedCommand,
		},
		{
			name:    "nbsp_not_treated_as_capability_separator",
			input:   testPktLine(zero40+" "+oidA+" refs/heads/a\x00\u00a0push-options\n") + "0000",
			wantErr: ErrPushUnsupportedSection,
		},
		{
			name:    "empty_capability_name_rejected",
			input:   testPktLine(zero40+" "+oidA+" refs/heads/a\x00report-status =val\n") + "0000",
			wantErr: ErrPushMalformedCommand,
		},
	}

	for _, tc := range errCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parsePushCommands(bytes.NewReader([]byte(tc.input))); !errors.Is(err, tc.wantErr) {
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
		br := bufio.NewReader(bytes.NewReader(data))
		res, err := parsePushCommands(br)
		if err != nil {
			return
		}
		if len(res.RawBytes) > len(data) {
			t.Fatalf("RawBytes len %d exceeded input len %d", len(res.RawBytes), len(data))
		}
		rem, _ := io.ReadAll(br)
		if !bytes.Equal(append(append([]byte(nil), res.RawBytes...), rem...), data) {
			t.Fatalf("RawBytes + remaining != input")
		}
		updates := res.Updates()
		seen := make(map[string]struct{}, len(updates))
		oidLen := 0
		for _, s := range res.Shallow() {
			if !isHexOID(s) {
				t.Fatalf("invalid shallow oid %q", s)
			}
			if oidLen == 0 {
				oidLen = len(s)
			} else if len(s) != oidLen {
				t.Fatalf("mixed shallow oid len")
			}
		}
		for _, u := range updates {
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
	zero := strings.Repeat("0", 40)
	oldOID := strings.Repeat("1", 40)
	newOID := strings.Repeat("2", 40)

	cases := []struct {
		name          string
		updates       []RefUpdate
		wantOK        bool
		wantRefs      []grants.Target
		wantReason    string
		wantErr       error
		wantRefReason githubpolicy.RefNameReason
	}{
		{
			name:     "own_prefix_create_allowed",
			updates:  []RefUpdate{{OldOID: zero, NewOID: newOID, Ref: "refs/heads/agent/alice/feat"}},
			wantOK:   true,
			wantRefs: []grants.Target{{Kind: grants.TargetRepoBranch, Branch: "agent/alice/feat"}},
		},
		{
			name:     "own_prefix_update_allowed",
			updates:  []RefUpdate{{OldOID: oldOID, NewOID: newOID, Ref: "refs/heads/agent/alice/feat"}},
			wantOK:   true,
			wantRefs: []grants.Target{{Kind: grants.TargetRepoBranch, Branch: "agent/alice/feat"}},
		},
		{
			name:     "non_agent_branch_passes_for_grant_check",
			updates:  []RefUpdate{{OldOID: oldOID, NewOID: newOID, Ref: "refs/heads/main"}},
			wantOK:   true,
			wantRefs: []grants.Target{{Kind: grants.TargetRepoBranch, Branch: "main"}},
		},
		{
			name:     "foreign_agent_prefix_deferred_to_policy",
			updates:  []RefUpdate{{OldOID: zero, NewOID: newOID, Ref: "refs/heads/agent/bob/feat"}},
			wantOK:   true,
			wantRefs: []grants.Target{{Kind: grants.TargetRepoBranch, Branch: "agent/bob/feat"}},
		},
		{
			name:          "reserved_branch_head_refused",
			updates:       []RefUpdate{{OldOID: zero, NewOID: newOID, Ref: "refs/heads/HEAD"}},
			wantOK:        false,
			wantReason:    "disallowed_ref",
			wantErr:       githubpolicy.ErrReservedBranchName,
			wantRefReason: githubpolicy.RefNameReserved,
		},
		{
			name:          "reserved_branch_leading_dash_refused",
			updates:       []RefUpdate{{OldOID: zero, NewOID: newOID, Ref: "refs/heads/-bad"}},
			wantOK:        false,
			wantReason:    "disallowed_ref",
			wantErr:       githubpolicy.ErrReservedBranchName,
			wantRefReason: githubpolicy.RefNameReserved,
		},
		{
			name:     "branch_delete_produces_delete_target",
			updates:  []RefUpdate{{OldOID: oldOID, NewOID: zero, Ref: "refs/heads/agent/alice/feat"}},
			wantOK:   true,
			wantRefs: []grants.Target{{Kind: grants.TargetRepoBranch, Branch: "agent/alice/feat", AllowDelete: true}},
		},
		{
			name:     "tag_create_produces_tag_target",
			updates:  []RefUpdate{{OldOID: zero, NewOID: newOID, Ref: "refs/tags/v1.0.0"}},
			wantOK:   true,
			wantRefs: []grants.Target{{Kind: grants.TargetRepoTag, Tag: "v1.0.0"}},
		},
		{
			name:     "tag_head_allowed",
			updates:  []RefUpdate{{OldOID: zero, NewOID: newOID, Ref: "refs/tags/HEAD"}},
			wantOK:   true,
			wantRefs: []grants.Target{{Kind: grants.TargetRepoTag, Tag: "HEAD"}},
		},
		{
			name:     "tag_leading_dash_allowed",
			updates:  []RefUpdate{{OldOID: zero, NewOID: newOID, Ref: "refs/tags/-v1"}},
			wantOK:   true,
			wantRefs: []grants.Target{{Kind: grants.TargetRepoTag, Tag: "-v1"}},
		},
		{
			name:     "tag_update_produces_update_tag_target",
			updates:  []RefUpdate{{OldOID: oldOID, NewOID: newOID, Ref: "refs/tags/v1.0.0"}},
			wantOK:   true,
			wantRefs: []grants.Target{{Kind: grants.TargetRepoTag, Tag: "v1.0.0", AllowUpdate: true}},
		},
		{
			name:     "tag_delete_produces_delete_tag_target",
			updates:  []RefUpdate{{OldOID: oldOID, NewOID: zero, Ref: "refs/tags/v1.0.0"}},
			wantOK:   true,
			wantRefs: []grants.Target{{Kind: grants.TargetRepoTag, Tag: "v1.0.0", AllowDelete: true}},
		},
		{
			name:       "notes_namespace_refused",
			updates:    []RefUpdate{{OldOID: zero, NewOID: newOID, Ref: "refs/notes/commits"}},
			wantOK:     false,
			wantReason: "disallowed_ref",
			wantErr:    ErrDisallowedRefNamespace,
		},
		{
			name:       "bare_head_refused",
			updates:    []RefUpdate{{OldOID: oldOID, NewOID: newOID, Ref: "HEAD"}},
			wantOK:     false,
			wantReason: "disallowed_ref",
			wantErr:    ErrDisallowedRefNamespace,
		},
		{
			name: "multi_ref_fails_when_second_ref_invalid",
			updates: []RefUpdate{
				{OldOID: zero, NewOID: newOID, Ref: "refs/heads/agent/alice/ok"},
				{OldOID: zero, NewOID: newOID, Ref: "refs/notes/commits"},
			},
			wantOK:     false,
			wantReason: "disallowed_ref",
			wantErr:    ErrDisallowedRefNamespace,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			refs, decisions, reason, ok := evaluatePushUpdates(tc.updates)
			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v (reason=%q decisions=%+v)", ok, tc.wantOK, reason, decisions)
			}
			if tc.wantOK {
				if len(refs) != len(tc.wantRefs) {
					t.Fatalf("refs = %+v, want %+v", refs, tc.wantRefs)
				}
				for i := range tc.wantRefs {
					if refs[i] != tc.wantRefs[i] {
						t.Fatalf("refs[%d] = %+v, want %+v", i, refs[i], tc.wantRefs[i])
					}
				}
				return
			}
			if reason.String() != tc.wantReason {
				t.Fatalf("reason = %q, want %q", reason, tc.wantReason)
			}
			found := false
			for _, d := range decisions {
				if d.Allowed {
					continue
				}
				if tc.wantErr != nil && !errors.Is(d.Err, tc.wantErr) {
					continue
				}
				if tc.wantRefReason != "" {
					var refErr *githubpolicy.RefNameError
					if !errors.As(d.Err, &refErr) || refErr.Reason != tc.wantRefReason {
						continue
					}
				}
				found = true
			}
			if !found {
				t.Fatalf("decisions %+v missing typed error %v (reason %q)", decisions, tc.wantErr, tc.wantRefReason)
			}
		})
	}
}

func TestWriteReportStatus(t *testing.T) {
	decisions := []pushRefDecision{
		{Ref: "refs/heads/agent/a/ok", Allowed: true},
		{Ref: "refs/heads/main", Allowed: false, Reason: auditlog.DenialAccessDenied, Message: "Baxter: missing grant\nnext line"},
	}

	t.Run("plain_report_status", func(t *testing.T) {
		var buf bytes.Buffer
		if err := writeReportStatus(&buf, pushCapabilities{ReportStatus: true}, decisions); err != nil {
			t.Fatalf("writeReportStatus: %v", err)
		}
		want := testPktLine("unpack ok\n") +
			testPktLine("ng refs/heads/agent/a/ok Baxter: push rejected because another ref was denied\n") +
			testPktLine("ng refs/heads/main Baxter: missing grant next line\n") +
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
			testPktLine("ng refs/heads/agent/a/ok Baxter: push rejected because another ref was denied\n") +
			testPktLine("ng refs/heads/main Baxter: missing grant next line\n") +
			"0000"
		want := testPktLine("\x01"+inner) + "0000"
		if buf.String() != want {
			t.Fatalf("got %q, want %q", buf.String(), want)
		}
	})

	t.Run("sideband_alone_uses_plain_framing", func(t *testing.T) {
		caps, err := parsePushCapabilities("report-status side-band")
		if err != nil {
			t.Fatalf("parsePushCapabilities: %v", err)
		}
		var buf bytes.Buffer
		if err := writeReportStatus(&buf, caps, decisions); err != nil {
			t.Fatalf("writeReportStatus: %v", err)
		}
		want := testPktLine("unpack ok\n") +
			testPktLine("ng refs/heads/agent/a/ok Baxter: push rejected because another ref was denied\n") +
			testPktLine("ng refs/heads/main Baxter: missing grant next line\n") +
			"0000"
		if buf.String() != want {
			t.Fatalf("got %q, want plain report-status %q", buf.String(), want)
		}
	})

	t.Run("sideband_64k_chunks_large_status", func(t *testing.T) {
		many := make([]pushRefDecision, 800)
		for i := range many {
			many[i] = pushRefDecision{
				Ref:     fmt.Sprintf("refs/heads/branch-%04d", i),
				Allowed: false,
				Message: "Baxter: denied " + strings.Repeat("x", 60),
			}
		}
		var buf bytes.Buffer
		if err := writeReportStatus(&buf, pushCapabilities{ReportStatus: true, SideBand64k: true}, many); err != nil {
			t.Fatalf("writeReportStatus: %v", err)
		}
		// Demux side-band-64k packets and verify every packet is <= 65520 bytes.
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
			if n > 65520 {
				t.Fatalf("side-band-64k packet len %d > 65520", n)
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
			t.Fatalf("expected chunked side-band-64k packets, got %d", packets)
		}
		if !strings.HasPrefix(demuxed.String(), testPktLine("unpack ok\n")) || !strings.HasSuffix(demuxed.String(), "0000") {
			t.Fatalf("unexpected demuxed payload prefix/suffix")
		}
	})
}

type boundedChunkWriter struct {
	writes   int
	maxWrite int
	total    int64
}

func (w *boundedChunkWriter) Write(p []byte) (int, error) {
	w.writes++
	if len(p) > w.maxWrite {
		w.maxWrite = len(p)
	}
	w.total += int64(len(p))
	return len(p), nil
}

// TestWriteReportStatusIncremental verifies that refusal reporting emits
// pkt-lines incrementally with bounded O(1) memory instead of materializing
// the entire reply in memory before writing.
func TestWriteReportStatusIncremental(t *testing.T) {
	const count = 20000
	decisions := make([]pushRefDecision, count)
	msg := "Baxter: denied " + strings.Repeat("x", 80)
	for i := range decisions {
		decisions[i] = pushRefDecision{
			Ref:     fmt.Sprintf("refs/heads/branch-%05d", i),
			Allowed: false,
			Message: msg,
		}
	}

	for _, tc := range []struct {
		name string
		caps pushCapabilities
	}{
		{"plain", pushCapabilities{ReportStatus: true}},
		{"sideband_64k", pushCapabilities{ReportStatus: true, SideBand64k: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cw := &boundedChunkWriter{}
			if err := writeReportStatus(cw, tc.caps, decisions); err != nil {
				t.Fatalf("writeReportStatus: %v", err)
			}
			if cw.total < 2<<20 {
				t.Fatalf("total bytes written = %d, want >= 2 MiB", cw.total)
			}
			if cw.writes < 2 {
				t.Fatalf("expected incremental writes, got %d write(s)", cw.writes)
			}
			if cw.maxWrite > maxPktLineLen {
				t.Fatalf("single Write size = %d, exceeds maxPktLineLen (%d)", cw.maxWrite, maxPktLineLen)
			}

			res := testing.Benchmark(func(b *testing.B) {
				b.ReportAllocs()
				for range b.N {
					if err := writeReportStatus(io.Discard, tc.caps, decisions); err != nil {
						b.Fatalf("writeReportStatus: %v", err)
					}
				}
			})
			if allocBytes := res.AllocedBytesPerOp(); allocBytes > 512<<10 {
				t.Fatalf("writeReportStatus allocated %d B/op for %d-byte reply, want <= 512 KiB (incremental)", allocBytes, cw.total)
			}
		})
	}

	t.Run("overlong_line_truncated_to_max_pkt_line", func(t *testing.T) {
		var buf bytes.Buffer
		overlong := []pushRefDecision{{
			Ref:     "refs/heads/main",
			Allowed: false,
			Message: strings.Repeat("m", maxPktLineLen+100),
		}}
		if err := writeReportStatus(&buf, pushCapabilities{ReportStatus: true}, overlong); err != nil {
			t.Fatalf("writeReportStatus: %v", err)
		}
		got := buf.String()
		prefix := testPktLine("unpack ok\n")
		if !strings.HasPrefix(got, prefix) || !strings.HasSuffix(got, "0000") {
			t.Fatalf("unexpected framing")
		}
		linePkt := got[len(prefix) : len(got)-4]
		if len(linePkt) != maxPktLineLen {
			t.Fatalf("truncated pkt-line len = %d, want %d", len(linePkt), maxPktLineLen)
		}
		wantHdr := fmt.Sprintf("%04x", maxPktLineLen)
		if linePkt[:4] != wantHdr || linePkt[len(linePkt)-1] != '\n' {
			t.Fatalf("unexpected truncated pkt-line header=%q (want %q) tail=%q", linePkt[:4], wantHdr, linePkt[len(linePkt)-1:])
		}
	})
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func TestParsePushCommandsByteCap(t *testing.T) {
	if maxPushCommandBytes != 64<<20 {
		t.Fatalf("maxPushCommandBytes = %d, want %d", maxPushCommandBytes, 64<<20)
	}
	if pushCommandByteLimit != maxPushCommandBytes {
		t.Fatalf("pushCommandByteLimit = %d, want %d", pushCommandByteLimit, maxPushCommandBytes)
	}

	zero40 := strings.Repeat("0", 40)
	oidA := strings.Repeat("a", 40)

	t.Run("exact_at_cap_command_list_leaves_large_pack_untouched", func(t *testing.T) {
		hdr := testPktLine(zero40+" "+oidA+" refs/heads/agent/alice/feat\x00report-status\n") + "0000"
		pack := bytes.Repeat([]byte("P"), len(hdr)*16)
		cr := &countingReader{r: bytes.NewReader(append([]byte(hdr), pack...))}

		got, err := parsePushCommandsWithLimit(cr, len(hdr))
		if err != nil {
			t.Fatalf("parsePushCommandsWithLimit(exact=%d): %v", len(hdr), err)
		}
		if len(got.RawBytes) != len(hdr) {
			t.Fatalf("RawBytes len = %d, want %d", len(got.RawBytes), len(hdr))
		}
		if cr.n != int64(len(hdr)) {
			t.Fatalf("bytes read = %d, want exact %d (pack must remain unread)", cr.n, len(hdr))
		}
		rem, err := io.ReadAll(cr)
		if err != nil {
			t.Fatalf("read remaining pack: %v", err)
		}
		if !bytes.Equal(rem, pack) {
			t.Fatalf("remaining pack len = %d, want %d", len(rem), len(pack))
		}
	})

	t.Run("exact_at_cap_with_push_options", func(t *testing.T) {
		hdr := testPktLine(zero40+" "+oidA+" refs/heads/agent/alice/feat\x00report-status push-options\n") +
			"0000" +
			testPktLine("ci.skip\n") +
			"0000"
		pack := []byte("PACK-unbounded-tail")
		cr := &countingReader{r: bytes.NewReader(append([]byte(hdr), pack...))}

		got, err := parsePushCommandsWithLimit(cr, len(hdr))
		if err != nil {
			t.Fatalf("parsePushCommandsWithLimit(exact+opts=%d): %v", len(hdr), err)
		}
		if len(got.RawBytes) != len(hdr) || string(got.RawBytes) != hdr {
			t.Fatalf("unexpected raw bytes len=%d, want %d", len(got.RawBytes), len(hdr))
		}
		if cr.n != int64(len(hdr)) {
			t.Fatalf("bytes read = %d, want %d", cr.n, len(hdr))
		}
	})

	t.Run("cap_plus_one_variants_stop_without_draining", func(t *testing.T) {
		bigTail := strings.Repeat(testPktLine(zero40+" "+oidA+" refs/heads/agent/alice/"+strings.Repeat("z", 200)+"\n"), 1024) + "0000"

		cmd1 := testPktLine(zero40 + " " + oidA + " refs/heads/agent/alice/a\x00report-status\n")
		cmd2 := testPktLine(zero40 + " " + oidA + " refs/heads/agent/alice/b\n")
		cmdOpts := testPktLine(zero40 + " " + oidA + " refs/heads/agent/alice/a\x00report-status push-options\n")
		opt1 := testPktLine("opt=" + strings.Repeat("x", 40) + "\n")

		cases := []struct {
			name  string
			limit int
			input string
		}{
			{
				name:  "flush_crosses_by_one_rem_3",
				limit: len(cmd1) + 3, // cmd1 + "0000" == limit + 1
				input: cmd1 + "0000" + bigTail,
			},
			{
				name:  "flush_crosses_rem_2",
				limit: len(cmd1) + 2,
				input: cmd1 + "0000" + bigTail,
			},
			{
				name:  "flush_crosses_rem_1",
				limit: len(cmd1) + 1,
				input: cmd1 + "0000" + bigTail,
			},
			{
				name:  "flush_crosses_rem_0",
				limit: len(cmd1),
				input: cmd1 + "0000" + bigTail,
			},
			{
				name:  "second_packet_crosses_by_one",
				limit: len(cmd1) + len(cmd2) - 1,
				input: cmd1 + cmd2 + bigTail,
			},
			{
				name:  "push_option_crosses_by_one",
				limit: len(cmdOpts) + 4 + len(opt1) - 1,
				input: cmdOpts + "0000" + opt1 + bigTail,
			},
			{
				name:  "push_option_flush_crosses_by_one",
				limit: len(cmdOpts) + 4 + len(opt1) + 3,
				input: cmdOpts + "0000" + opt1 + "0000" + bigTail,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				cr := &countingReader{r: strings.NewReader(tc.input)}
				_, err := parsePushCommandsWithLimit(cr, tc.limit)
				if !errors.Is(err, ErrPushCommandListTooLarge) {
					t.Fatalf("err = %v, want ErrPushCommandListTooLarge", err)
				}
				if cr.n > int64(tc.limit+1) {
					t.Fatalf("reader drained %d bytes, exceeds cap+1 (%d)", cr.n, tc.limit+1)
				}
			})
		}
	})

	t.Run("truncated_within_cap_remains_malformed", func(t *testing.T) {
		cmd1 := testPktLine(zero40 + " " + oidA + " refs/heads/agent/alice/a\x00report-status\n")
		for _, limit := range []int{len(cmd1), len(cmd1) + 1, len(cmd1) + 2, len(cmd1) + 3, len(cmd1) + 4} {
			if _, err := parsePushCommandsWithLimit(strings.NewReader(cmd1), limit); !errors.Is(err, ErrPushMalformedPktLine) {
				t.Fatalf("limit=%d truncated err = %v, want ErrPushMalformedPktLine", limit, err)
			}
		}
	})

	t.Run("package_var_override_controls_parsePushCommands", func(t *testing.T) {
		orig := pushCommandByteLimit
		t.Cleanup(func() { pushCommandByteLimit = orig })

		hdr := testPktLine(zero40+" "+oidA+" refs/heads/agent/alice/a\x00report-status\n") + "0000"
		pushCommandByteLimit = len(hdr)
		if _, err := parsePushCommands(strings.NewReader(hdr)); err != nil {
			t.Fatalf("exact at package var limit: %v", err)
		}
		pushCommandByteLimit = len(hdr) - 1
		if _, err := parsePushCommands(strings.NewReader(hdr)); !errors.Is(err, ErrPushCommandListTooLarge) {
			t.Fatalf("over package var limit err = %v, want ErrPushCommandListTooLarge", err)
		}
	})

	t.Run("many_short_push_options_no_per_option_allocs", func(t *testing.T) {
		const numOpts = 20000
		var b strings.Builder
		b.WriteString(testPktLine(zero40 + " " + oidA + " refs/heads/agent/alice/a\x00report-status push-options\n"))
		b.WriteString("0000")
		for range numOpts {
			b.WriteString("0009abcd\n")
		}
		b.WriteString("0000")
		hdr := b.String()

		got, err := parsePushCommandsWithLimit(strings.NewReader(hdr), len(hdr))
		if err != nil {
			t.Fatalf("parsePushCommandsWithLimit: %v", err)
		}
		if string(got.RawBytes) != hdr {
			t.Fatalf("RawBytes len=%d, want %d matching input", len(got.RawBytes), len(hdr))
		}
		allocs := testing.AllocsPerRun(2, func() {
			if _, err := parsePushCommandsWithLimit(strings.NewReader(hdr), len(hdr)); err != nil {
				t.Fatalf("parsePushCommandsWithLimit: %v", err)
			}
		})
		if allocs > 200 {
			t.Fatalf("parsePushCommandsWithLimit allocated %.0f times for %d push options, expected O(1) allocs", allocs, numOpts)
		}
	})
}

type streamingPushCommandReader struct {
	totalRefs int
	idx       int
	oldOID    string
	newOID    string
	pad       string
	cur       []byte
	done      bool
}

func (r *streamingPushCommandReader) Read(p []byte) (int, error) {
	if len(r.cur) == 0 {
		if r.done {
			return 0, io.EOF
		}
		if r.idx >= r.totalRefs {
			r.cur = []byte("0000")
			r.done = true
		} else {
			caps := ""
			if r.idx == 0 {
				caps = "\x00report-status"
			}
			line := fmt.Sprintf("%s %s refs/heads/agent/alice/%s-%06d%s\n", r.oldOID, r.newOID, r.pad, r.idx, caps)
			r.cur = []byte(fmt.Sprintf("%04x%s", len(line)+4, line))
			r.idx++
		}
	}
	n := copy(p, r.cur)
	r.cur = r.cur[n:]
	return n, nil
}

// TestPushCommandListRetainedMemory verifies that parsing a ~40 MiB receive-pack
// command list retains only the raw wire buffer (approx 1x wire bytes), rather
// than keeping both RawBytes and per-command string copies in RefUpdate.
func TestPushCommandListRetainedMemory(t *testing.T) {
	const (
		refCount = 80000
		padLen   = 389 // ~510 bytes/line => ~40 MiB total wire size
	)
	src := &streamingPushCommandReader{
		totalRefs: refCount,
		oldOID:    strings.Repeat("0", 40),
		newOID:    strings.Repeat("a", 40),
		pad:       strings.Repeat("x", padLen),
	}

	runtime.GC()
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)

	got, err := parsePushCommandsWithLimit(src, maxPushCommandBytes)
	if err != nil {
		t.Fatalf("parsePushCommandsWithLimit(~40 MiB): %v", err)
	}
	runtime.GC()
	runtime.GC()
	runtime.ReadMemStats(&after)

	wireBytes := len(got.RawBytes)
	if wireBytes < 38<<20 || wireBytes > 45<<20 {
		t.Fatalf("unexpected test wire size = %.1f MiB, want ~40 MiB", float64(wireBytes)/(1<<20))
	}
	if got.UpdateCount() != refCount {
		t.Fatalf("UpdateCount() = %d, want %d", got.UpdateCount(), refCount)
	}

	var retained int64
	if after.HeapAlloc > before.HeapAlloc {
		retained = int64(after.HeapAlloc - before.HeapAlloc)
	}
	t.Logf("wire=%.1f MiB cap(RawBytes)=%.1f MiB retainedHeap=%.1f MiB",
		float64(wireBytes)/(1<<20), float64(cap(got.RawBytes))/(1<<20), float64(retained)/(1<<20))

	// With only RawBytes retained (no per-command RefUpdate string copies),
	// live heap delta must stay well below 1.6x wire bytes (pre-fix retained
	// ~2.5x+ due to bytes.Buffer 2x growth + []RefUpdate + string copies).
	maxRetained := int64(wireBytes) * 16 / 10
	if retained > maxRetained {
		t.Fatalf("retained heap %.1f MiB exceeded 1.6x wire size (%.1f MiB)",
			float64(retained)/(1<<20), float64(maxRetained)/(1<<20))
	}

	// Verify lazy iteration parses every command accurately with zero string
	// allocations per update.
	count := 0
	var firstRef, lastRef string
	got.ForEachUpdate(func(i int, oldOID, newOID, ref []byte) bool {
		if i == 0 {
			firstRef = string(ref)
		}
		if i == refCount-1 {
			lastRef = string(ref)
		}
		if len(oldOID) != 40 || len(newOID) != 40 {
			t.Fatalf("update %d: unexpected OID lengths %d/%d", i, len(oldOID), len(newOID))
		}
		count++
		return true
	})
	if count != refCount {
		t.Fatalf("ForEachUpdate visited %d updates, want %d", count, refCount)
	}
	if !strings.HasSuffix(firstRef, "-000000") || !strings.HasSuffix(lastRef, fmt.Sprintf("-%06d", refCount-1)) {
		t.Fatalf("unexpected first/last refs: %q / %q", firstRef, lastRef)
	}
	runtime.KeepAlive(got)
}
