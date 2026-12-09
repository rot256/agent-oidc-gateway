package gitgw

import (
	"bytes"
	"crypto/sha1"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"unicode/utf8"

	"github.com/rot256/agent-oidc-gateway/internal/sshgw"
)

func testSideBandPkt(band byte, payload string) string {
	return testPktLine(string([]byte{band}) + payload)
}

func TestReportStatusParserAndClassify(t *testing.T) {
	refA := "refs/heads/agent/alice-00000000/a"
	refB := "refs/heads/agent/alice-00000000/b"
	updatesOne := []RefUpdate{{OldOID: zeroOID, NewOID: strings.Repeat("1", 40), Ref: refA}}
	updatesTwo := []RefUpdate{
		{OldOID: zeroOID, NewOID: strings.Repeat("1", 40), Ref: refA},
		{OldOID: zeroOID, NewOID: strings.Repeat("2", 40), Ref: refB},
	}

	t.Run("plain_report_status_all_ok", func(t *testing.T) {
		raw := testPktLine("unpack ok\n") +
			testPktLine("ok "+refA+"\n") +
			"0000"
		p := newReportStatusParser(pushCapabilities{ReportStatus: true}, len(updatesOne))
		var relayed bytes.Buffer
		if _, err := io.Copy(io.MultiWriter(&relayed, p), iotest.OneByteReader(strings.NewReader(raw))); err != nil {
			t.Fatalf("copy: %v", err)
		}
		if relayed.String() != raw {
			t.Fatalf("relayed bytes altered: got %q, want %q", relayed.String(), raw)
		}
		sum := p.Summary()
		out := classifyPushOutcome(false, 0, updatesOne, &sum)
		if out.Result != "ok" || out.Reason != "" || out.Unpack != "ok" || !slices.Equal(out.RefStatus, []string{"ok " + refA}) {
			t.Fatalf("outcome = %+v", out)
		}
	})

	t.Run("sideband_64k_report_status_v2_with_options_and_progress", func(t *testing.T) {
		inner := testPktLine("unpack ok\n") +
			testPktLine("ok "+refA+"\n") +
			testPktLine("option refname "+refA+"\n") +
			testPktLine("option old-oid "+zeroOID+"\n") +
			testPktLine("option new-oid "+strings.Repeat("1", 40)+"\n") +
			testPktLine("option forced-update\n") +
			"0000"
		// Split inner across multiple channel-1 packets with interleaved channel-2 progress.
		raw := testSideBandPkt(2, "Resolving deltas: 100%\n") +
			testSideBandPkt(1, inner[:11]) +
			testSideBandPkt(2, "Checking connectivity: done.\n") +
			testSideBandPkt(1, inner[11:37]) +
			testSideBandPkt(1, inner[37:]) +
			"0000"

		p := newReportStatusParser(pushCapabilities{ReportStatusV2: true, SideBand64k: true}, len(updatesOne))
		var relayed bytes.Buffer
		if _, err := io.Copy(io.MultiWriter(&relayed, p), iotest.OneByteReader(strings.NewReader(raw))); err != nil {
			t.Fatalf("copy: %v", err)
		}
		if relayed.String() != raw {
			t.Fatalf("relayed bytes altered")
		}
		sum := p.Summary()
		out := classifyPushOutcome(false, 0, updatesOne, &sum)
		if out.Result != "ok" || out.Reason != "" || out.Unpack != "ok" || !slices.Equal(out.RefStatus, []string{"ok " + refA}) {
			t.Fatalf("outcome = %+v (summary=%+v)", out, sum)
		}
	})

	t.Run("sideband_64k_partial_ok_and_ng", func(t *testing.T) {
		inner := testPktLine("unpack ok\n") +
			testPktLine("ok "+refA+"\n") +
			testPktLine("ng "+refB+" non-fast-forward\n") +
			"0000"
		raw := testSideBandPkt(1, inner[:20]) + testSideBandPkt(1, inner[20:]) + "0000"

		p := newReportStatusParser(pushCapabilities{ReportStatus: true, SideBand64k: true}, len(updatesTwo))
		_, _ = p.Write([]byte(raw))
		sum := p.Summary()
		out := classifyPushOutcome(false, 0, updatesTwo, &sum)
		wantRefs := []string{"ok " + refA, "ng " + refB + " non-fast-forward"}
		if out.Result != "rejected_upstream" || out.Reason != "ref_rejected" || out.Unpack != "ok" || !slices.Equal(out.RefStatus, wantRefs) {
			t.Fatalf("outcome = %+v", out)
		}
	})

	t.Run("sideband_without_64k_matches_real_git_receive_pack", func(t *testing.T) {
		// Verify against real git-receive-pack that requesting `side-band` without
		// `side-band-64k` produces plain pkt-line report-status, whereas
		// `side-band-64k` produces channel-1 side-band framing.
		bare := filepath.Join(t.TempDir(), "bare.git")
		concGitMust(t, "", "init", "--bare", "--quiet", bare)

		emptyPack := func() []byte {
			hdr := []byte("PACK\x00\x00\x00\x02\x00\x00\x00\x00")
			sum := sha1.Sum(hdr)
			return append(hdr, sum[:]...)
		}

		for _, tc := range []struct {
			name     string
			caps     string
			wantBand bool
		}{
			{name: "side_band_alone", caps: "report-status side-band", wantBand: false},
			{name: "side_band_64k", caps: "report-status side-band-64k", wantBand: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				parsedCaps, err := parsePushCapabilities(tc.caps)
				if err != nil {
					t.Fatalf("parsePushCapabilities(%q): %v", tc.caps, err)
				}
				if parsedCaps.SideBand64k != tc.wantBand {
					t.Fatalf("SideBand64k = %v, want %v", parsedCaps.SideBand64k, tc.wantBand)
				}

				cmd := exec.Command("git", "receive-pack", bare)
				cmd.Env = concGitEnv()
				stdin, err := cmd.StdinPipe()
				if err != nil {
					t.Fatal(err)
				}
				stdout, err := cmd.StdoutPipe()
				if err != nil {
					t.Fatal(err)
				}
				if err := cmd.Start(); err != nil {
					t.Fatal(err)
				}

				sawFlush, err := relayAdvertisement(io.Discard, stdout)
				if err != nil || !sawFlush {
					t.Fatalf("relayAdvertisement: sawFlush=%v err=%v", sawFlush, err)
				}

				reqLine := zeroOID + " " + strings.Repeat("1", 40) + " " + refA + "\x00" + tc.caps + "\n"
				payload := append([]byte(testPktLine(reqLine)+"0000"), emptyPack()...)
				if _, err := stdin.Write(payload); err != nil {
					t.Fatal(err)
				}
				_ = stdin.Close()

				reportBytes, err := io.ReadAll(stdout)
				if err != nil {
					t.Fatal(err)
				}
				if err := cmd.Wait(); err != nil {
					t.Fatalf("git receive-pack: %v", err)
				}

				p := newReportStatusParser(parsedCaps, len(updatesOne))
				_, _ = p.Write(reportBytes)
				sum := p.Summary()
				if !sum.Complete || sum.Malformed || !sum.UnpackOK {
					t.Fatalf("summary = %+v (raw=%q)", sum, string(reportBytes))
				}
				out := classifyPushOutcome(false, 0, updatesOne, &sum)
				if out.Result != "rejected_upstream" || out.Reason != "ref_rejected" {
					t.Fatalf("outcome = %+v (raw=%q)", out, string(reportBytes))
				}
			})
		}
	})

	t.Run("unpack_failure_with_ng_lines", func(t *testing.T) {
		raw := testPktLine("unpack index-pack abnormal exit\n") +
			testPktLine("ng "+refA+" unpacker error\n") +
			"0000"
		p := newReportStatusParser(pushCapabilities{ReportStatus: true}, len(updatesOne))
		_, _ = p.Write([]byte(raw))
		sum := p.Summary()
		out := classifyPushOutcome(false, 0, updatesOne, &sum)
		if out.Result != "rejected_upstream" || out.Reason != "unpack_failed" || out.Unpack != "index-pack abnormal exit" {
			t.Fatalf("outcome = %+v", out)
		}
		if !slices.Equal(out.RefStatus, []string{"ng " + refA + " unpacker error"}) {
			t.Fatalf("ref_status = %v", out.RefStatus)
		}
	})

	t.Run("unpack_failure_without_ref_lines", func(t *testing.T) {
		raw := testSideBandPkt(1, testPktLine("unpack missing necessary objects\n")+"0000") + "0000"
		p := newReportStatusParser(pushCapabilities{ReportStatus: true, SideBand64k: true}, len(updatesOne))
		_, _ = p.Write([]byte(raw))
		sum := p.Summary()
		out := classifyPushOutcome(false, 1, updatesOne, &sum)
		if out.Result != "rejected_upstream" || out.Reason != "unpack_failed" || out.Unpack != "missing necessary objects" {
			t.Fatalf("outcome = %+v", out)
		}
		if len(out.RefStatus) != 0 {
			t.Fatalf("expected no ref_status on unpack-only failure, got %v", out.RefStatus)
		}
	})

	t.Run("missing_ref_never_ok", func(t *testing.T) {
		raw := testPktLine("unpack ok\n") + testPktLine("ok "+refA+"\n") + "0000"
		p := newReportStatusParser(pushCapabilities{ReportStatus: true}, len(updatesTwo))
		_, _ = p.Write([]byte(raw))
		sum := p.Summary()
		out := classifyPushOutcome(false, 0, updatesTwo, &sum)
		if out.Result != "error" || out.Reason != "incomplete_report_status" {
			t.Fatalf("outcome = %+v", out)
		}
		wantRefs := []string{"ok " + refA, "missing " + refB}
		if !slices.Equal(out.RefStatus, wantRefs) {
			t.Fatalf("ref_status = %v, want %v", out.RefStatus, wantRefs)
		}
	})

	t.Run("truncated_and_malformed_preserve_bytes_and_never_ok", func(t *testing.T) {
		cases := []struct {
			name       string
			caps       pushCapabilities
			raw        string
			wantResult string
			wantReason string
		}{
			{
				name:       "missing_inner_flush",
				caps:       pushCapabilities{ReportStatus: true},
				raw:        testPktLine("unpack ok\n") + testPktLine("ok "+refA+"\n"),
				wantResult: "error",
				wantReason: "incomplete_report_status",
			},
			{
				name:       "malformed_hex_length",
				caps:       pushCapabilities{ReportStatus: true},
				raw:        "zzzzgarbage\x00bytes",
				wantResult: "error",
				wantReason: "malformed_report_status",
			},
			{
				name:       "option_line_in_v1_rejected",
				caps:       pushCapabilities{ReportStatus: true},
				raw:        testPktLine("unpack ok\n") + testPktLine("ok "+refA+"\n") + testPktLine("option forced-update\n") + "0000",
				wantResult: "error",
				wantReason: "malformed_report_status",
			},
			{
				name:       "sideband_channel_3_fatal",
				caps:       pushCapabilities{ReportStatus: true, SideBand64k: true},
				raw:        testSideBandPkt(3, "fatal: internal error\n") + "0000",
				wantResult: "error",
				wantReason: "sideband_error",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				p := newReportStatusParser(tc.caps, len(updatesOne))
				var relayed bytes.Buffer
				if _, err := io.Copy(io.MultiWriter(&relayed, p), strings.NewReader(tc.raw)); err != nil {
					t.Fatalf("copy: %v", err)
				}
				if relayed.String() != tc.raw {
					t.Fatalf("relayed bytes altered: got %q, want %q", relayed.String(), tc.raw)
				}
				sum := p.Summary()
				out := classifyPushOutcome(false, 0, updatesOne, &sum)
				if out.Result != tc.wantResult || out.Reason != tc.wantReason {
					t.Fatalf("outcome = %+v, want result=%q reason=%q", out, tc.wantResult, tc.wantReason)
				}
			})
		}
	})

	t.Run("excess_status_lines_bounded_and_malformed", func(t *testing.T) {
		var raw bytes.Buffer
		raw.WriteString(testPktLine("unpack ok\n"))
		raw.WriteString(testPktLine("ok " + refA + "\n"))
		for range 500 {
			raw.WriteString(testPktLine("ok " + refB + "\n"))
		}
		raw.WriteString("0000")

		p := newReportStatusParser(pushCapabilities{ReportStatus: true}, len(updatesOne))
		var relayed bytes.Buffer
		if _, err := io.Copy(io.MultiWriter(&relayed, p), bytes.NewReader(raw.Bytes())); err != nil {
			t.Fatalf("copy: %v", err)
		}
		if !bytes.Equal(relayed.Bytes(), raw.Bytes()) {
			t.Fatalf("relayed bytes altered")
		}
		sum := p.Summary()
		if !sum.Malformed {
			t.Fatalf("expected Malformed=true when upstream sends more lines than updates, got %+v", sum)
		}
		if len(sum.Refs) != len(updatesOne) {
			t.Fatalf("len(sum.Refs) = %d, want capped at %d", len(sum.Refs), len(updatesOne))
		}
		out := classifyPushOutcome(false, 0, updatesOne, &sum)
		if out.Result != "error" || out.Reason != "malformed_report_status" {
			t.Fatalf("outcome = %+v, want error/malformed_report_status", out)
		}
	})

	t.Run("duplicate_ref_within_update_count_malformed", func(t *testing.T) {
		raw := testPktLine("unpack ok\n") +
			testPktLine("ok "+refA+"\n") +
			testPktLine("ok "+refA+"\n") +
			"0000"
		p := newReportStatusParser(pushCapabilities{ReportStatus: true}, len(updatesTwo))
		_, _ = p.Write([]byte(raw))
		sum := p.Summary()
		out := classifyPushOutcome(false, 0, updatesTwo, &sum)
		if out.Result != "error" || out.Reason != "malformed_report_status" {
			t.Fatalf("outcome = %+v, want error/malformed_report_status", out)
		}
	})

	t.Run("no_report_status_logs_unreported", func(t *testing.T) {
		if out := classifyPushOutcome(false, 0, updatesOne, nil); out.Result != "unreported" || out.Reason != "" {
			t.Fatalf("status=nil exit=0: outcome = %+v, want result=unreported", out)
		}
		if out := classifyPushOutcome(false, 1, updatesOne, nil); out.Result != "error" || out.Reason != "" {
			t.Fatalf("status=nil exit=1: outcome = %+v, want result=error", out)
		}
		if out := classifyPushOutcome(true, 0, updatesOne, nil); out.Result != "denied" || out.Reason != "grant_ended" {
			t.Fatalf("status=nil grantEnded: outcome = %+v, want denied/grant_ended", out)
		}
	})
}

type gitOpLogRecord struct {
	Level                string   `json:"level"`
	Msg                  string   `json:"msg"`
	Direction            string   `json:"direction"`
	Result               string   `json:"result"`
	Reason               string   `json:"reason"`
	ExitStatus           int      `json:"exit_status"`
	Unpack               string   `json:"unpack"`
	RefCount             int      `json:"ref_count"`
	Refs                 []string `json:"refs"`
	RefsTruncated        int      `json:"refs_truncated"`
	RefusedRefs          []string `json:"refused_refs"`
	RefusedRefsTruncated int      `json:"refused_refs_truncated"`
	RefStatusOKCount     int      `json:"ref_status_ok_count"`
	RefStatus            []string `json:"ref_status"`
	RefStatusTruncated   int      `json:"ref_status_truncated"`
}

func parseGitOpLogs(t testing.TB, raw string) []gitOpLogRecord {
	t.Helper()
	var out []gitOpLogRecord
	for line := range strings.SplitSeq(strings.TrimSpace(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var rec gitOpLogRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("unmarshal audit log line %q: %v", line, err)
		}
		if rec.Msg == "git_op" {
			out = append(out, rec)
		}
	}
	return out
}

func lastPushLog(t testing.TB, raw string) gitOpLogRecord {
	t.Helper()
	recs := parseGitOpLogs(t, raw)
	for i := len(recs) - 1; i >= 0; i-- {
		if recs[i].Direction == DirectionPush {
			return recs[i]
		}
	}
	t.Fatalf("no push git_op record found in:\n%s", raw)
	return gitOpLogRecord{}
}

func TestRelayAuditLogUpstreamRejection(t *testing.T) {
	t.Run("upstream_hook_ng_and_partial_accept", func(t *testing.T) {
		e := newConcEnv(t, "alice")
		env := e.clientEnv("alice")

		refOK := concRef("alice", "hook-ok")
		refNG := concRef("alice", "hook-ng")

		// Install an upstream update hook that accepts refOK and rejects refNG.
		updateHook := "#!/bin/sh\nif [ \"$1\" = \"" + refNG + "\" ]; then\n  echo \"branch blocked by ruleset\" >&2\n  exit 1\nfi\nexit 0\n"
		if err := os.WriteFile(filepath.Join(e.upRepo, "hooks", "update"), []byte(updateHook), 0o755); err != nil {
			t.Fatal(err)
		}

		c1 := e.commit(e.mainOID, "accepted ref")
		c2 := e.commit(e.mainOID, "rejected ref")

		// 1. Single accepted ref -> result=ok, unpack=ok, ref_status=["ok <refOK>"].
		if out, err := concGit(e.local, env, "push", e.url(), c1+":"+refOK); err != nil {
			t.Fatalf("accepted push failed: %v\n%s", err, out)
		}
		e.assertHandlersReturned()
		okRec := lastPushLog(t, e.logBuf.String())
		if okRec.Result != "ok" || okRec.Unpack != "ok" || okRec.ExitStatus != 0 {
			t.Fatalf("accepted push log = %+v", okRec)
		}
		if !slices.Equal(okRec.RefStatus, []string{"ok " + refOK}) {
			t.Fatalf("accepted push ref_status = %v, want [ok %s]", okRec.RefStatus, refOK)
		}

		// 2. Mixed push (refOK advances, refNG rejected by upstream hook with exit 0)
		//    -> result=rejected_upstream, reason=ref_rejected, per-ref ok and ng logged.
		c1Next := e.commit(c1, "accepted ref 2")
		out, err := concGit(e.local, env, "push", e.url(), c1Next+":"+refOK, c2+":"+refNG)
		if err == nil {
			t.Fatalf("mixed push unexpectedly succeeded:\n%s", out)
		}
		if !strings.Contains(out, "[remote rejected]") || !strings.Contains(out, "hook declined") {
			t.Fatalf("mixed push output missing native upstream ng:\n%s", out)
		}
		e.assertHandlersReturned()
		ngRec := lastPushLog(t, e.logBuf.String())
		if ngRec.Result != "rejected_upstream" || ngRec.Reason != "ref_rejected" || ngRec.Unpack != "ok" {
			t.Fatalf("upstream ng log = %+v", ngRec)
		}
		if ngRec.ExitStatus != 0 {
			t.Fatalf("expected receive-pack exit_status=0 on upstream ng, got %+v", ngRec)
		}
		if ngRec.Level != "WARN" {
			t.Fatalf("upstream ng log level = %q, want WARN", ngRec.Level)
		}
		if !slices.Contains(ngRec.RefStatus, "ok "+refOK) {
			t.Fatalf("ref_status %v missing accepted ref %q", ngRec.RefStatus, refOK)
		}
		foundNG := false
		for _, rs := range ngRec.RefStatus {
			if strings.HasPrefix(rs, "ng "+refNG+" ") && strings.Contains(rs, "hook declined") {
				foundNG = true
			}
		}
		if !foundNG {
			t.Fatalf("ref_status %v missing ng reason for %q", ngRec.RefStatus, refNG)
		}
	})

	t.Run("no_report_status_upstream_rejection_logs_unreported", func(t *testing.T) {
		e := newConcEnv(t, "alice")
		refNG := concRef("alice", "no-report-status-ng")

		updateHook := "#!/bin/sh\necho \"blocked by hook\" >&2\nexit 1\n"
		if err := os.WriteFile(filepath.Join(e.upRepo, "hooks", "update"), []byte(updateHook), 0o755); err != nil {
			t.Fatal(err)
		}

		c1 := e.commit(e.mainOID, "rejected without report-status")
		packCmd := exec.Command("git", "pack-objects", "--revs", "--stdout", "--quiet")
		packCmd.Dir = e.local
		packCmd.Env = concGitEnv()
		packCmd.Stdin = strings.NewReader(c1 + "\n^" + e.mainOID + "\n")
		packBytes, err := packCmd.Output()
		if err != nil {
			t.Fatalf("git pack-objects: %v", err)
		}

		// Negotiate without report-status / report-status-v2.
		cmdLine := zeroOID + " " + c1 + " " + refNG + "\x00quiet\n"
		stdin := append([]byte(testPktLine(cmdLine)+"0000"), packBytes...)
		res := runRawExec(t, e.h, sshgw.GitExecRequest{
			SessionID: "alice",
			Command:   "git-receive-pack '" + concOwner + "/" + concRepo + ".git'",
		}, true, stdin)
		if res.exitCode != 0 {
			t.Fatalf("expected receive-pack exit 0 on update-hook rejection, got %d (stderr=%q)", res.exitCode, res.stderr)
		}
		if _, exists := refsOf(t, e.upRepo)[refNG]; exists {
			t.Fatalf("expected upstream hook to reject %s", refNG)
		}
		rec := lastPushLog(t, e.logBuf.String())
		if rec.Result != "unreported" || rec.ExitStatus != 0 || rec.Level != "WARN" {
			t.Fatalf("audit log = %+v, want result=unreported exit_status=0 level=WARN", rec)
		}
	})
}

func TestAuditLogBounds(t *testing.T) {
	t.Run("truncate_utf8_boundary", func(t *testing.T) {
		in := strings.Repeat("é", 200) // 400 bytes
		got := truncateLogString(in, 20)
		if len(got) > 20 || !strings.HasSuffix(got, "...") || !utf8.ValidString(got) {
			t.Fatalf("truncateLogString = %q (len=%d valid=%v)", got, len(got), utf8.ValidString(got))
		}
	})

	t.Run("ref_status_prioritizes_ng_and_bounds_entries", func(t *testing.T) {
		const total = 100
		updates := make([]RefUpdate, total)
		refs := make([]refPushStatus, total)
		oid := strings.Repeat("a", 40)
		for i := range total {
			ref := fmt.Sprintf("refs/heads/agent/alice-00000000/b-%03d", i)
			updates[i] = RefUpdate{OldOID: zeroOID, NewOID: oid, Ref: ref}
			if i >= total-2 {
				refs[i] = refPushStatus{Ref: ref, OK: false, Reason: "hook declined"}
			} else {
				refs[i] = refPushStatus{Ref: ref, OK: true}
			}
		}
		sum := reportStatusSummary{
			UnpackSeen: true,
			UnpackOK:   true,
			Refs:       refs,
			Complete:   true,
		}
		out := classifyPushOutcome(false, 0, updates, &sum)
		if out.Result != "rejected_upstream" || out.Reason != "ref_rejected" {
			t.Fatalf("outcome = %+v", out)
		}
		if out.RefStatusOKCount != total-2 {
			t.Fatalf("RefStatusOKCount = %d, want %d", out.RefStatusOKCount, total-2)
		}
		if len(out.RefStatus) != maxLoggedRefs {
			t.Fatalf("len(RefStatus) = %d, want %d", len(out.RefStatus), maxLoggedRefs)
		}
		if out.RefStatusTruncated != total-maxLoggedRefs {
			t.Fatalf("RefStatusTruncated = %d, want %d", out.RefStatusTruncated, total-maxLoggedRefs)
		}
		for _, idx := range []int{total - 2, total - 1} {
			want := "ng " + updates[idx].Ref + " hook declined"
			if !slices.Contains(out.RefStatus, want) {
				t.Fatalf("RefStatus missing tail ng %q: %v", want, out.RefStatus)
			}
		}
	})

	t.Run("ref_status_caps_many_ng_entries", func(t *testing.T) {
		const total = 40
		updates := make([]RefUpdate, total)
		refs := make([]refPushStatus, total)
		oid := strings.Repeat("b", 40)
		for i := range total {
			ref := fmt.Sprintf("refs/heads/agent/alice-00000000/ng-%03d", i)
			updates[i] = RefUpdate{OldOID: zeroOID, NewOID: oid, Ref: ref}
			if i < 10 {
				refs[i] = refPushStatus{Ref: ref, OK: true}
			} else {
				refs[i] = refPushStatus{Ref: ref, OK: false, Reason: "denied"}
			}
		}
		sum := reportStatusSummary{UnpackSeen: true, UnpackOK: true, Refs: refs, Complete: true}
		out := classifyPushOutcome(false, 0, updates, &sum)
		if out.RefStatusOKCount != 10 || len(out.RefStatus) != maxLoggedRefs || out.RefStatusTruncated != total-maxLoggedRefs {
			t.Fatalf("outcome = %+v", out)
		}
		for _, entry := range out.RefStatus {
			if !strings.HasPrefix(entry, "ng ") {
				t.Fatalf("expected all %d entries to be ng when 30 ng exist, got %q", maxLoggedRefs, entry)
			}
		}
	})
}

func TestRelayAuditLogBoundedEntries(t *testing.T) {
	t.Run("many_forwarded_refs_relayed_fully_and_logged_bounded", func(t *testing.T) {
		e := newConcEnv(t, "alice")
		env := e.clientEnv("alice")

		const total = 35
		c1 := e.commit(e.mainOID, "many refs commit")
		refNG1 := concRef("alice", fmt.Sprintf("bulk-%02d", total-2))
		refNG2 := concRef("alice", fmt.Sprintf("bulk-%02d", total-1))

		updateHook := "#!/bin/sh\nif [ \"$1\" = \"" + refNG1 + "\" ] || [ \"$1\" = \"" + refNG2 + "\" ]; then\n  exit 1\nfi\nexit 0\n"
		if err := os.WriteFile(filepath.Join(e.upRepo, "hooks", "update"), []byte(updateHook), 0o755); err != nil {
			t.Fatal(err)
		}

		args := []string{"push", e.url()}
		for i := range total {
			args = append(args, c1+":"+concRef("alice", fmt.Sprintf("bulk-%02d", i)))
		}
		out, err := concGit(e.local, env, args...)
		if err == nil {
			t.Fatalf("expected partial upstream rejection, got:\n%s", out)
		}
		e.assertHandlersReturned()

		// All 33 non-hook-rejected refs must have been relayed upstream.
		upRefs := refsOf(t, e.upRepo)
		for i := range total - 2 {
			ref := concRef("alice", fmt.Sprintf("bulk-%02d", i))
			if upRefs[ref] != c1 {
				t.Fatalf("expected %s to land upstream, got %q", ref, upRefs[ref])
			}
		}

		rec := lastPushLog(t, e.logBuf.String())
		if rec.Result != "rejected_upstream" || rec.Reason != "ref_rejected" {
			t.Fatalf("log = %+v", rec)
		}
		if rec.RefCount != total || len(rec.Refs) != maxLoggedRefs || rec.RefsTruncated != total-maxLoggedRefs {
			t.Fatalf("refs fields = count:%d len:%d trunc:%d", rec.RefCount, len(rec.Refs), rec.RefsTruncated)
		}
		if rec.RefStatusOKCount != total-2 || len(rec.RefStatus) != maxLoggedRefs || rec.RefStatusTruncated != total-maxLoggedRefs {
			t.Fatalf("ref_status fields = ok:%d len:%d trunc:%d", rec.RefStatusOKCount, len(rec.RefStatus), rec.RefStatusTruncated)
		}
		for _, ngRef := range []string{refNG1, refNG2} {
			found := false
			for _, rs := range rec.RefStatus {
				if strings.HasPrefix(rs, "ng "+ngRef+" ") {
					found = true
				}
			}
			if !found {
				t.Fatalf("ref_status %v missing ng entry for %s", rec.RefStatus, ngRef)
			}
		}
	})

	t.Run("many_gateway_refused_refs_logged_bounded", func(t *testing.T) {
		e := newConcEnv(t, "alice")
		c1 := e.commit(e.mainOID, "many refused")
		const total = 35

		// Case 1: 34 allowed branches + 1 refused tag at the end -> refused_refs includes the tail tag.
		var cmdTail bytes.Buffer
		for i := range total - 1 {
			line := fmt.Sprintf("%s %s %s", zeroOID, c1, concRef("alice", fmt.Sprintf("ok-%02d", i)))
			if i == 0 {
				line += "\x00report-status"
			}
			cmdTail.WriteString(testPktLine(line + "\n"))
		}
		cmdTail.WriteString(testPktLine(fmt.Sprintf("%s %s refs/tags/v-tail\n", zeroOID, c1)))
		cmdTail.WriteString("0000")

		res := runRawExec(t, e.h, sshgw.GitExecRequest{
			SessionID: "alice",
			Command:   "git-receive-pack '" + concOwner + "/" + concRepo + ".git'",
		}, true, cmdTail.Bytes())
		if res.exitCode != 0 || !strings.Contains(res.stdout, "ng refs/tags/v-tail") {
			t.Fatalf("tail refusal res = %+v", res)
		}
		rec := lastPushLog(t, e.logBuf.String())
		if rec.RefCount != total || len(rec.Refs) != maxLoggedRefs || rec.RefsTruncated != total-maxLoggedRefs {
			t.Fatalf("tail refusal refs = count:%d len:%d trunc:%d", rec.RefCount, len(rec.Refs), rec.RefsTruncated)
		}
		if !slices.Equal(rec.RefusedRefs, []string{"refs/tags/v-tail: tag_denied"}) || rec.RefusedRefsTruncated != 0 {
			t.Fatalf("tail refusal refused_refs = %v trunc=%d", rec.RefusedRefs, rec.RefusedRefsTruncated)
		}

		// Case 2: all 35 refs are refused tags -> refused_refs capped at maxLoggedRefs.
		var cmdAll bytes.Buffer
		for i := range total {
			line := fmt.Sprintf("%s %s refs/tags/v-%02d", zeroOID, c1, i)
			if i == 0 {
				line += "\x00report-status"
			}
			cmdAll.WriteString(testPktLine(line + "\n"))
		}
		cmdAll.WriteString("0000")

		_ = runRawExec(t, e.h, sshgw.GitExecRequest{
			SessionID: "alice",
			Command:   "git-receive-pack '" + concOwner + "/" + concRepo + ".git'",
		}, true, cmdAll.Bytes())
		recAll := lastPushLog(t, e.logBuf.String())
		if recAll.RefCount != total || len(recAll.Refs) != maxLoggedRefs || recAll.RefsTruncated != total-maxLoggedRefs {
			t.Fatalf("all refused refs = count:%d len:%d trunc:%d", recAll.RefCount, len(recAll.Refs), recAll.RefsTruncated)
		}
		if len(recAll.RefusedRefs) != maxLoggedRefs || recAll.RefusedRefsTruncated != total-maxLoggedRefs {
			t.Fatalf("all refused refused_refs len=%d trunc=%d", len(recAll.RefusedRefs), recAll.RefusedRefsTruncated)
		}

		// Case 3: single huge invalid ref name (20 KiB) -> audit JSON line stays compact.
		hugeRef := "refs/heads/" + strings.Repeat("x", 20*1024)
		hugeCmd := testPktLine(zeroOID+" "+c1+" "+hugeRef+"\x00report-status\n") + "0000"
		beforeLen := len(e.logBuf.String())
		_ = runRawExec(t, e.h, sshgw.GitExecRequest{
			SessionID: "alice",
			Command:   "git-receive-pack '" + concOwner + "/" + concRepo + ".git'",
		}, true, []byte(hugeCmd))
		newLine := strings.TrimSpace(e.logBuf.String()[beforeLen:])
		if len(newLine) > 4096 {
			t.Fatalf("huge ref produced oversized audit log line: %d bytes", len(newLine))
		}
		recHuge := lastPushLog(t, newLine)
		if recHuge.RefCount != 1 || len(recHuge.RefusedRefs) != 1 || !strings.Contains(recHuge.RefusedRefs[0], "...") {
			t.Fatalf("huge ref audit record = %+v", recHuge)
		}
	})
}
