package gitgw

import (
	"bytes"
	"crypto/sha1"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/iotest"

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
	Level      string   `json:"level"`
	Msg        string   `json:"msg"`
	Direction  string   `json:"direction"`
	Result     string   `json:"result"`
	Reason     string   `json:"reason"`
	ExitStatus int      `json:"exit_status"`
	Unpack     string   `json:"unpack"`
	Refs       []string `json:"refs"`
	RefStatus  []string `json:"ref_status"`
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
