package gitgw

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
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

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/logscrub"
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
	Level            string   `json:"level"`
	Msg              string   `json:"msg"`
	Session          string   `json:"session"`
	Grant            string   `json:"grant"`
	Repo             string   `json:"repo"`
	Client           string   `json:"client"`
	Direction        string   `json:"direction"`
	OpID             string   `json:"op_id"`
	Chunk            int      `json:"chunk"`
	Chunks           int      `json:"chunks"`
	Result           string   `json:"result"`
	Reason           string   `json:"reason"`
	ExitStatus       int      `json:"exit_status"`
	Unpack           string   `json:"unpack"`
	RefCount         int      `json:"ref_count"`
	Refs             []string `json:"refs"`
	RefusedRefs      []string `json:"refused_refs"`
	RefStatusOKCount int      `json:"ref_status_ok_count"`
	RefStatus        []string `json:"ref_status"`
}

func parseAllGitAuditLogs(t testing.TB, raw string) []gitOpLogRecord {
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
		if rec.Msg == "git_op" || rec.Msg == "git_op_refs" {
			out = append(out, rec)
		}
	}
	return out
}

func parseGitOpLogs(t testing.TB, raw string) []gitOpLogRecord {
	t.Helper()
	var out []gitOpLogRecord
	for _, rec := range parseAllGitAuditLogs(t, raw) {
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

type pushAuditGroup struct {
	Main          gitOpLogRecord
	Continuations []gitOpLogRecord
	AllRefs       []string
	AllRefused    []string
	AllRefStatus  []string
}

// collectPushAuditGroup parses all git_op / git_op_refs lines in raw (typically
// a slice of logBuf captured for one push), validates chunk numbering, bounds,
// and correlation metadata, and concatenates the refs, refused_refs, and
// ref_status entries across the main and continuation records.
func collectPushAuditGroup(t testing.TB, raw string) pushAuditGroup {
	t.Helper()
	recs := parseAllGitAuditLogs(t, raw)
	var mainIdx = -1
	for i := len(recs) - 1; i >= 0; i-- {
		if recs[i].Msg == "git_op" && recs[i].Direction == DirectionPush {
			mainIdx = i
			break
		}
	}
	if mainIdx < 0 {
		t.Fatalf("no push git_op record found in:\n%s", raw)
	}
	main := recs[mainIdx]
	g := pushAuditGroup{Main: main}
	checkBounds := func(rec gitOpLogRecord) {
		if len(rec.Refs) > maxLoggedRefs {
			t.Fatalf("%s chunk %d exceeded maxLoggedRefs in refs: %d > %d", rec.Msg, rec.Chunk, len(rec.Refs), maxLoggedRefs)
		}
		if len(rec.RefusedRefs) > maxLoggedRefs {
			t.Fatalf("%s chunk %d exceeded maxLoggedRefs in refused_refs: %d > %d", rec.Msg, rec.Chunk, len(rec.RefusedRefs), maxLoggedRefs)
		}
		if len(rec.RefStatus) > maxLoggedRefs {
			t.Fatalf("%s chunk %d exceeded maxLoggedRefs in ref_status: %d > %d", rec.Msg, rec.Chunk, len(rec.RefStatus), maxLoggedRefs)
		}
	}
	checkBounds(main)
	g.AllRefs = append(g.AllRefs, main.Refs...)
	g.AllRefused = append(g.AllRefused, main.RefusedRefs...)
	g.AllRefStatus = append(g.AllRefStatus, main.RefStatus...)

	if main.Chunks <= 1 {
		if main.OpID != "" || main.Chunk != 0 || main.Chunks != 0 {
			t.Fatalf("single-chunk git_op should omit op_id/chunk/chunks: %+v", main)
		}
		for _, rec := range recs[mainIdx+1:] {
			if rec.Msg == "git_op_refs" {
				t.Fatalf("unexpected continuation entry after single-chunk git_op: %+v", rec)
			}
		}
		return g
	}

	if main.OpID == "" || main.Chunk != 1 {
		t.Fatalf("multi-chunk git_op missing op_id or chunk=1: %+v", main)
	}
	for _, rec := range recs[mainIdx+1:] {
		if rec.Msg != "git_op_refs" || rec.OpID != main.OpID {
			continue
		}
		checkBounds(rec)
		if rec.Session != main.Session || rec.Grant != main.Grant || rec.Repo != main.Repo || rec.Client != main.Client || rec.Direction != main.Direction || rec.Level != main.Level {
			t.Fatalf("continuation metadata mismatch:\nmain: %+v\ncont: %+v", main, rec)
		}
		if rec.Chunks != main.Chunks {
			t.Fatalf("continuation chunks=%d, want %d", rec.Chunks, main.Chunks)
		}
		wantChunk := len(g.Continuations) + 2
		if rec.Chunk != wantChunk {
			t.Fatalf("continuation chunk=%d, want %d", rec.Chunk, wantChunk)
		}
		if len(rec.Refs) == 0 && len(rec.RefusedRefs) == 0 && len(rec.RefStatus) == 0 {
			t.Fatalf("empty git_op_refs continuation chunk %d", rec.Chunk)
		}
		g.Continuations = append(g.Continuations, rec)
		g.AllRefs = append(g.AllRefs, rec.Refs...)
		g.AllRefused = append(g.AllRefused, rec.RefusedRefs...)
		g.AllRefStatus = append(g.AllRefStatus, rec.RefStatus...)
	}
	if len(g.Continuations) != main.Chunks-1 {
		t.Fatalf("got %d continuation entries, want %d (chunks=%d)", len(g.Continuations), main.Chunks-1, main.Chunks)
	}
	return g
}

func assertExactSet(t testing.TB, label string, got, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s count = %d, want %d", label, len(got), len(want))
	}
	counts := make(map[string]int, len(got))
	for _, item := range got {
		counts[item]++
	}
	for _, w := range want {
		if counts[w] != 1 {
			t.Fatalf("%s entry %q appeared %d times, want 1", label, w, counts[w])
		}
		delete(counts, w)
	}
	if len(counts) != 0 {
		t.Fatalf("%s had unexpected extra entries: %v", label, counts)
	}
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
		if len(got) > 20 || !strings.HasSuffix(got, `\...`) || !utf8.ValidString(got) {
			t.Fatalf("truncateLogString = %q (len=%d valid=%v)", got, len(got), utf8.ValidString(got))
		}
	})

	t.Run("truncated_refs_append_distinct_sha256_suffix", func(t *testing.T) {
		// Two refs sharing the exact same 288-byte prefix (exceeding maxLoggedRefLen)
		// must remain distinguishable via a 128-bit (16-byte / 32-hex) SHA-256 suffix.
		base := "refs/heads/agent/alice-00000000/"
		prefix288 := base + strings.Repeat("a", 288-len(base))
		if len(prefix288) != 288 {
			t.Fatalf("prefix288 len = %d, want 288", len(prefix288))
		}
		ref1 := prefix288 + strings.Repeat("x", 20) + "-one"
		ref2 := prefix288 + strings.Repeat("x", 20) + "-two"

		sum1 := sha256.Sum256([]byte(ref1))
		sum2 := sha256.Sum256([]byte(ref2))
		wantSuffix1 := `\...#` + hex.EncodeToString(sum1[:16])
		wantSuffix2 := `\...#` + hex.EncodeToString(sum2[:16])
		if len(wantSuffix1) != 5+32 {
			t.Fatalf("unexpected suffix length: %d", len(wantSuffix1))
		}

		got1 := formatLoggedRef(ref1)
		got2 := formatLoggedRef(ref2)
		if len(got1) > maxLoggedRefLen || len(got2) > maxLoggedRefLen {
			t.Fatalf("truncated refs exceeded maxLoggedRefLen: %d, %d", len(got1), len(got2))
		}
		if !strings.HasSuffix(got1, wantSuffix1) || !strings.HasSuffix(got2, wantSuffix2) {
			t.Fatalf("unexpected hash suffixes:\n  got1=%q (want suffix %q)\n  got2=%q (want suffix %q)", got1, wantSuffix1, got2, wantSuffix2)
		}
		if got1 == got2 {
			t.Fatalf("distinct long refs logged identically: %q", got1)
		}

		// Two refs sharing the same 288-byte prefix that still fit within maxLoggedRefLen
		// also remain distinct without truncation.
		fit1 := prefix288 + "1"
		fit2 := prefix288 + "2"
		if gotFit1, gotFit2 := formatLoggedRef(fit1), formatLoggedRef(fit2); gotFit1 == gotFit2 || gotFit1 != fit1 || gotFit2 != fit2 {
			t.Fatalf("289-byte refs altered or collided: %q vs %q", gotFit1, gotFit2)
		}

		// Same truncated ref formatting applies consistently to refs, refused_refs, and ref_status.
		oid := strings.Repeat("1", 40)
		upd1 := formatLoggedRefUpdate(RefUpdate{OldOID: zeroOID, NewOID: oid, Ref: ref1})
		upd2 := formatLoggedRefUpdate(RefUpdate{OldOID: zeroOID, NewOID: oid, Ref: ref2})
		if upd1 == upd2 || !strings.HasPrefix(upd1, got1+":") || !strings.HasPrefix(upd2, got2+":") {
			t.Fatalf("formatLoggedRefUpdate mismatch: %q vs %q", upd1, upd2)
		}
		refused := formatLoggedRefusedRefs([]pushRefDecision{
			{Ref: ref1, Allowed: false, Reason: "disallowed_ref"},
			{Ref: ref2, Allowed: false, Reason: "disallowed_ref"},
		})
		if len(refused) != 2 || refused[0] == refused[1] || !strings.HasPrefix(refused[0], got1+": ") || !strings.HasPrefix(refused[1], got2+": ") {
			t.Fatalf("formatLoggedRefusedRefs mismatch: %v", refused)
		}
		sum := reportStatusSummary{
			UnpackSeen: true,
			UnpackOK:   true,
			Refs: []refPushStatus{
				{Ref: ref1, OK: true},
				{Ref: ref2, OK: false, Reason: "hook declined"},
			},
			Complete: true,
		}
		out := classifyPushOutcome(false, 0, []RefUpdate{
			{OldOID: zeroOID, NewOID: oid, Ref: ref1},
			{OldOID: zeroOID, NewOID: oid, Ref: ref2},
		}, &sum)
		if !slices.Equal(out.RefStatus, []string{"ok " + got1, "ng " + got2 + " hook declined"}) {
			t.Fatalf("ref_status = %v, want distinct hashed refs", out.RefStatus)
		}

		// Short clean ref must not gain a hash suffix.
		short := "refs/heads/agent/alice-00000000/ok"
		if got := formatLoggedRef(short); got != short {
			t.Fatalf("short ref altered: got %q, want %q", got, short)
		}
	})

	t.Run("escaped_form_bound_holds_in_json_for_hostile_inputs", func(t *testing.T) {
		inputs := []struct {
			name string
			raw  string
		}{
			{name: "c0_controls", raw: "refs/heads/" + strings.Repeat("\x01\x02\x1b", 200)},
			{name: "del_and_quotes", raw: "refs/heads/" + strings.Repeat("\x7f\"", 200)},
			{name: "backslashes", raw: "refs/heads/" + strings.Repeat(`\`, 300)},
			{name: "invalid_utf8", raw: "refs/heads/" + strings.Repeat("\xff\xfe", 200)},
			{name: "line_sep_and_bidi", raw: "refs/heads/" + strings.Repeat("\u2028\u2029\u202e", 100)},
		}
		for _, tc := range inputs {
			t.Run(tc.name, func(t *testing.T) {
				gotRef := formatLoggedRef(tc.raw)
				if !utf8.ValidString(gotRef) {
					t.Fatalf("formatLoggedRef returned invalid UTF-8: %q", gotRef)
				}
				var refBuf bytes.Buffer
				enc := json.NewEncoder(&refBuf)
				enc.SetEscapeHTML(false)
				if err := enc.Encode(gotRef); err != nil {
					t.Fatal(err)
				}
				// Strip quotes and trailing newline from JSON encoding.
				jsonBodyLen := refBuf.Len() - 3
				if jsonBodyLen > maxLoggedRefLen {
					t.Fatalf("JSON-encoded ref len = %d > %d: %s", jsonBodyLen, maxLoggedRefLen, refBuf.String())
				}
				if !strings.Contains(gotRef, `\...#`) {
					t.Fatalf("expected truncated hash suffix, got %q", gotRef)
				}

				gotReason := truncateLogString(tc.raw, maxLoggedReasonLen)
				if !utf8.ValidString(gotReason) {
					t.Fatalf("truncateLogString returned invalid UTF-8: %q", gotReason)
				}
				var reasonBuf bytes.Buffer
				rEnc := json.NewEncoder(&reasonBuf)
				rEnc.SetEscapeHTML(false)
				if err := rEnc.Encode(gotReason); err != nil {
					t.Fatal(err)
				}
				reasonJSONLen := reasonBuf.Len() - 3
				if reasonJSONLen > maxLoggedReasonLen {
					t.Fatalf("JSON-encoded reason len = %d > %d: %s", reasonJSONLen, maxLoggedReasonLen, reasonBuf.String())
				}
			})
		}

		// Two short refs with control bytes that differ only after the escaped
		// bound must still hash distinctly and escape cleanly without splitting \xNN.
		a := strings.Repeat("\x01", 80) + "A"
		b := strings.Repeat("\x01", 80) + "B"
		fa, fb := formatLoggedRef(a), formatLoggedRef(b)
		if fa == fb {
			t.Fatalf("distinct control-byte refs collided: %q", fa)
		}
		if strings.Contains(fa, "\x01") || !strings.HasPrefix(fa, `\x01`) {
			t.Fatalf("control byte not escaped cleanly: %q", fa)
		}

		// Upstream report-status reasons with control bytes must not double-escape.
		p := newReportStatusParser(pushCapabilities{ReportStatus: true}, 1)
		raw := testPktLine("unpack \x01"+strings.Repeat("x", 400)+"\n") +
			testPktLine("ng refs/heads/a \x02bad\n") +
			"0000"
		_, _ = p.Write([]byte(raw))
		sum := p.Summary()
		out := classifyPushOutcome(false, 0, []RefUpdate{{OldOID: zeroOID, NewOID: strings.Repeat("1", 40), Ref: "refs/heads/a"}}, &sum)
		if !strings.HasPrefix(out.Unpack, `\x01`) || strings.HasPrefix(out.Unpack, `\\x01`) {
			t.Fatalf("unpack reason escaping wrong (possible double-escape): %q", out.Unpack)
		}
		if len(out.RefStatus) != 1 || out.RefStatus[0] != `ng refs/heads/a \x02bad` {
			t.Fatalf("ref_status = %v, want single-escaped reason", out.RefStatus)
		}
	})

	t.Run("markers_are_unforgeable_by_literal_refs", func(t *testing.T) {
		// 1. Redaction marker forgery: literal "[REDACTED]#<hash>" and
		// "\[REDACTED]#<hash>" cannot match a genuine redacted ref "\[REDACTED]#<hash>".
		secretRef := "refs/heads/agent/alice-00000000/ghp_" + strings.Repeat("a", 36)
		redactedLogged := formatLoggedRef(secretRef)
		hash := loggedRefHash(secretRef)
		wantRedacted := `\[REDACTED]#` + hash
		if redactedLogged != wantRedacted {
			t.Fatalf("formatLoggedRef(secret) = %q, want %q", redactedLogged, wantRedacted)
		}

		forgedPlain := "[REDACTED]#" + hash
		if got := formatLoggedRef(forgedPlain); got != forgedPlain || got == redactedLogged {
			t.Fatalf("literal %q logged as %q (collides with redacted=%v)", forgedPlain, got, got == redactedLogged)
		}
		forgedBackslash := `\[REDACTED]#` + hash
		if got := formatLoggedRef(forgedBackslash); got != `\\[REDACTED]#`+hash || got == redactedLogged {
			t.Fatalf("literal %q logged as %q, want %q", forgedBackslash, got, `\\[REDACTED]#`+hash)
		}

		// 2. Truncation marker forgery: literal refs mimicking "...#<hash>" or
		// "\...#<hash>" (even copying the exact prefix and hash of a truncated
		// ref) cannot log identically to a truncated ref.
		longRef := "refs/heads/agent/alice-00000000/" + strings.Repeat("x", 400)
		truncatedLogged := formatLoggedRef(longRef)
		if !strings.Contains(truncatedLogged, `\...#`+loggedRefHash(longRef)) {
			t.Fatalf("formatLoggedRef(longRef) = %q, missing unforgeable truncation marker", truncatedLogged)
		}

		forgedTruncPlain := strings.Replace(truncatedLogged, `\...#`, "...#", 1)
		if got := formatLoggedRef(forgedTruncPlain); got == truncatedLogged || got != forgedTruncPlain {
			t.Fatalf("forged plain truncation %q logged as %q (collides=%v)", forgedTruncPlain, got, got == truncatedLogged)
		}

		// Feed the exact truncated output string as a literal ref name: its
		// backslash is doubled (and if doubling pushes it past maxLoggedRefLen,
		// it gets its own hash), so it can never equal truncatedLogged.
		if got := formatLoggedRef(truncatedLogged); got == truncatedLogged {
			t.Fatalf("forged backslash truncation %q logged identically to truncated ref", truncatedLogged)
		}

		// Shorter literal ref containing "\...#<hash>" has its backslash doubled.
		shortForgedTrunc := `refs/heads/a\...#` + loggedRefHash(longRef)
		wantShortForged := `refs/heads/a\\...#` + loggedRefHash(longRef)
		if got := formatLoggedRef(shortForgedTrunc); got != wantShortForged {
			t.Fatalf("formatLoggedRef(%q) = %q, want %q", shortForgedTrunc, got, wantShortForged)
		}

		// Truncated reason marker "\..." and redacted reason marker "\[REDACTED]"
		// are also unforgeable by literal upstream reasons.
		longReason := strings.Repeat("r", maxLoggedReasonLen+20)
		truncReason := formatLoggedReason(longReason)
		if !strings.HasSuffix(truncReason, `\...`) {
			t.Fatalf("formatLoggedReason(long) = %q, want trailing \\...", truncReason)
		}
		if got := formatLoggedReason(`short\...`); got != `short\\...` {
			t.Fatalf("formatLoggedReason(literal) = %q, want %q", got, `short\\...`)
		}
		if got := formatLoggedReason("ghp_" + strings.Repeat("a", 36)); got != `\[REDACTED]` {
			t.Fatalf("formatLoggedReason(secret) = %q, want %q", got, `\[REDACTED]`)
		}
		if got := formatLoggedReason("[REDACTED]"); got != "[REDACTED]" {
			t.Fatalf("formatLoggedReason(literal plain) = %q, want %q", got, "[REDACTED]")
		}
		if got := formatLoggedReason(`\[REDACTED]`); got != `\\[REDACTED]` {
			t.Fatalf("formatLoggedReason(literal backslash) = %q, want %q", got, `\\[REDACTED]`)
		}

		// Verify reportStatusParser + classifyPushOutcome cannot have literal
		// "[REDACTED]" or "\[REDACTED]" unpack/ng reasons forge "\[REDACTED]".
		forgedRef := "refs/heads/agent/alice-00000000/a"
		forgedUpdates := []RefUpdate{{OldOID: zeroOID, NewOID: strings.Repeat("1", 40), Ref: forgedRef}}
		forgedRaw := testPktLine("unpack [REDACTED]\n") +
			testPktLine(`ng `+forgedRef+` \[REDACTED]`+"\n") +
			"0000"
		fp := newReportStatusParser(pushCapabilities{ReportStatus: true}, 2)
		_, _ = fp.Write([]byte(forgedRaw))
		fsum := fp.Summary()
		fout := classifyPushOutcome(false, 1, forgedUpdates, &fsum)
		if fout.Unpack != "[REDACTED]" {
			t.Fatalf("forged plain unpack = %q, want literal [REDACTED]", fout.Unpack)
		}
		if want := "ng " + forgedRef + ` \\[REDACTED]`; !slices.Equal(fout.RefStatus, []string{want}) {
			t.Fatalf("forged backslash ng = %v, want [%q]", fout.RefStatus, want)
		}
	})

	t.Run("ref_status_exact_boundary_preserves_wire_order", func(t *testing.T) {
		const total = maxLoggedRefs
		updates := make([]RefUpdate, total)
		refs := make([]refPushStatus, total)
		oid := strings.Repeat("c", 40)
		for i := range total {
			ref := fmt.Sprintf("refs/heads/agent/alice-00000000/exact-%02d", i)
			updates[i] = RefUpdate{OldOID: zeroOID, NewOID: oid, Ref: ref}
			if i == total-1 {
				refs[i] = refPushStatus{Ref: ref, OK: false, Reason: "hook declined"}
			} else {
				refs[i] = refPushStatus{Ref: ref, OK: true}
			}
		}
		sum := reportStatusSummary{UnpackSeen: true, UnpackOK: true, Refs: refs, Complete: true}
		out := classifyPushOutcome(false, 0, updates, &sum)
		if len(out.RefStatus) != total || out.RefStatusOKCount != total-1 {
			t.Fatalf("outcome = %+v", out)
		}
		wantLast := "ng " + updates[total-1].Ref + " hook declined"
		if out.RefStatus[total-1] != wantLast {
			t.Fatalf("exact-boundary ref_status should preserve wire order: last=%q want %q", out.RefStatus[total-1], wantLast)
		}
	})

	t.Run("ref_status_prioritizes_ng_and_retains_all_entries", func(t *testing.T) {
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
		if len(out.RefStatus) != total {
			t.Fatalf("len(RefStatus) = %d, want %d", len(out.RefStatus), total)
		}
		firstChunk := auditChunkSlice(out.RefStatus, 0)
		for _, idx := range []int{total - 2, total - 1} {
			want := "ng " + updates[idx].Ref + " hook declined"
			if !slices.Contains(firstChunk, want) {
				t.Fatalf("first RefStatus chunk missing tail ng %q: %v", want, firstChunk)
			}
		}
		var wantAll []string
		for i := range total - 2 {
			wantAll = append(wantAll, "ok "+updates[i].Ref)
		}
		for _, idx := range []int{total - 2, total - 1} {
			wantAll = append(wantAll, "ng "+updates[idx].Ref+" hook declined")
		}
		assertExactSet(t, "ref_status", out.RefStatus, wantAll)
	})

	t.Run("ref_status_retains_all_when_many_ng_entries", func(t *testing.T) {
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
		if out.RefStatusOKCount != 10 || len(out.RefStatus) != total {
			t.Fatalf("outcome = %+v", out)
		}
		for _, entry := range auditChunkSlice(out.RefStatus, 0) {
			if !strings.HasPrefix(entry, "ng ") {
				t.Fatalf("expected all %d first-chunk entries to be ng when 30 ng exist, got %q", maxLoggedRefs, entry)
			}
		}
		var wantAll []string
		for i := range total {
			if i < 10 {
				wantAll = append(wantAll, "ok "+updates[i].Ref)
			} else {
				wantAll = append(wantAll, "ng "+updates[i].Ref+" denied")
			}
		}
		assertExactSet(t, "ref_status", out.RefStatus, wantAll)
	})
}

func TestRelayAuditLogBoundedEntries(t *testing.T) {
	t.Run("padding_forwarded_21st_ref_appears_in_continuation", func(t *testing.T) {
		e := newConcEnv(t, "alice")
		env := e.clientEnv("alice")
		c1 := e.commit(e.mainOID, "padded forwarded push")

		var sentRefs []string
		args := []string{"push", e.url()}
		for i := range maxLoggedRefs {
			ref := concRef("alice", fmt.Sprintf("pad-%02d", i))
			sentRefs = append(sentRefs, ref)
			args = append(args, c1+":"+ref)
		}
		interesting := concRef("alice", "INTERESTING")
		sentRefs = append(sentRefs, interesting)
		args = append(args, c1+":"+interesting)

		beforeLen := len(e.logBuf.String())
		if out, err := concGit(e.local, env, args...); err != nil {
			t.Fatalf("padded push failed: %v\n%s", err, out)
		}
		e.assertHandlersReturned()

		upRefs := refsOf(t, e.upRepo)
		if upRefs[interesting] != c1 {
			t.Fatalf("expected %s to land upstream, got %q", interesting, upRefs[interesting])
		}

		g := collectPushAuditGroup(t, e.logBuf.String()[beforeLen:])
		if g.Main.Result != "ok" || g.Main.RefCount != len(sentRefs) || g.Main.Chunks != 2 || g.Main.RefStatusOKCount != len(sentRefs) {
			t.Fatalf("main audit = %+v", g.Main)
		}
		if len(g.Main.Refs) != maxLoggedRefs || len(g.Continuations) != 1 || len(g.Continuations[0].Refs) != 1 {
			t.Fatalf("unexpected chunk sizes: main=%d cont=%+v", len(g.Main.Refs), g.Continuations)
		}

		var wantRefs, wantStatuses []string
		for _, ref := range sentRefs {
			wantRefs = append(wantRefs, formatLoggedRefUpdate(RefUpdate{OldOID: zeroOID, NewOID: c1, Ref: ref}))
			wantStatuses = append(wantStatuses, "ok "+ref)
		}
		assertExactSet(t, "refs", g.AllRefs, wantRefs)
		assertExactSet(t, "ref_status", g.AllRefStatus, wantStatuses)
	})

	t.Run("padding_refused_21st_ref_appears_in_continuation", func(t *testing.T) {
		e := newConcEnv(t, "alice")
		c1 := e.commit(e.mainOID, "padded refused push")

		// Case A: 20 refs/junk/* followed by refs/heads/main -> main attempt appears in chunk 2.
		var cmd bytes.Buffer
		var sentRefs []string
		var wantRefused []string
		for i := range maxLoggedRefs {
			ref := fmt.Sprintf("refs/junk/pad-%02d", i)
			sentRefs = append(sentRefs, ref)
			wantRefused = append(wantRefused, ref+": disallowed_ref")
			line := fmt.Sprintf("%s %s %s", zeroOID, c1, ref)
			if i == 0 {
				line += "\x00report-status"
			}
			cmd.WriteString(testPktLine(line + "\n"))
		}
		sentRefs = append(sentRefs, "refs/heads/main")
		cmd.WriteString(testPktLine(fmt.Sprintf("%s %s refs/heads/main\n", e.mainOID, c1)))
		cmd.WriteString("0000")

		beforeLen := len(e.logBuf.String())
		res := runRawExec(t, e.h, sshgw.GitExecRequest{
			SessionID: "alice",
			Command:   "git-receive-pack '" + concOwner + "/" + concRepo + ".git'",
		}, true, cmd.Bytes())
		if res.exitCode != 0 || !strings.Contains(res.stdout, "ng refs/heads/main") {
			t.Fatalf("padded refusal res = %+v", res)
		}

		g := collectPushAuditGroup(t, e.logBuf.String()[beforeLen:])
		if g.Main.Result != "rejected" || g.Main.RefCount != len(sentRefs) || g.Main.Chunks != 2 {
			t.Fatalf("main audit = %+v", g.Main)
		}
		var wantRefs []string
		for i, ref := range sentRefs {
			oldOID := zeroOID
			if i == len(sentRefs)-1 {
				oldOID = e.mainOID
			}
			wantRefs = append(wantRefs, formatLoggedRefUpdate(RefUpdate{OldOID: oldOID, NewOID: c1, Ref: ref}))
		}
		assertExactSet(t, "refs", g.AllRefs, wantRefs)
		assertExactSet(t, "refused_refs", g.AllRefused, wantRefused)

		// Case B: 20 refs/junk/* followed by a refused 21st ref (refs/heads/main deletion) ->
		// the 21st ref appears in both refs and refused_refs in chunk 2.
		var cmdDel bytes.Buffer
		var sentDelRefs []string
		var wantDelRefused []string
		for i := range maxLoggedRefs {
			ref := fmt.Sprintf("refs/junk/delpad-%02d", i)
			sentDelRefs = append(sentDelRefs, ref)
			wantDelRefused = append(wantDelRefused, ref+": disallowed_ref")
			line := fmt.Sprintf("%s %s %s", zeroOID, c1, ref)
			if i == 0 {
				line += "\x00report-status"
			}
			cmdDel.WriteString(testPktLine(line + "\n"))
		}
		sentDelRefs = append(sentDelRefs, "refs/heads/main")
		wantDelRefused = append(wantDelRefused, "refs/heads/main: delete_denied")
		cmdDel.WriteString(testPktLine(fmt.Sprintf("%s %s refs/heads/main\n", e.mainOID, zeroOID)))
		cmdDel.WriteString("0000")

		beforeDel := len(e.logBuf.String())
		_ = runRawExec(t, e.h, sshgw.GitExecRequest{
			SessionID: "alice",
			Command:   "git-receive-pack '" + concOwner + "/" + concRepo + ".git'",
		}, true, cmdDel.Bytes())

		gDel := collectPushAuditGroup(t, e.logBuf.String()[beforeDel:])
		if gDel.Main.Result != "rejected" || gDel.Main.RefCount != len(sentDelRefs) || gDel.Main.Chunks != 2 {
			t.Fatalf("delpad main audit = %+v", gDel.Main)
		}
		var wantDelRefs []string
		for i, ref := range sentDelRefs {
			oldOID, newOID := zeroOID, c1
			if i == len(sentDelRefs)-1 {
				oldOID, newOID = e.mainOID, zeroOID
			}
			wantDelRefs = append(wantDelRefs, formatLoggedRefUpdate(RefUpdate{OldOID: oldOID, NewOID: newOID, Ref: ref}))
		}
		assertExactSet(t, "delpad refs", gDel.AllRefs, wantDelRefs)
		assertExactSet(t, "delpad refused_refs", gDel.AllRefused, wantDelRefused)
	})

	t.Run("many_forwarded_refs_relayed_fully_and_logged_in_chunks", func(t *testing.T) {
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
		var wantRefs []string
		for i := range total {
			ref := concRef("alice", fmt.Sprintf("bulk-%02d", i))
			args = append(args, c1+":"+ref)
			wantRefs = append(wantRefs, formatLoggedRefUpdate(RefUpdate{OldOID: zeroOID, NewOID: c1, Ref: ref}))
		}
		beforeLen := len(e.logBuf.String())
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

		g := collectPushAuditGroup(t, e.logBuf.String()[beforeLen:])
		if g.Main.Result != "rejected_upstream" || g.Main.Reason != "ref_rejected" {
			t.Fatalf("log = %+v", g.Main)
		}
		if g.Main.RefCount != total || g.Main.Chunks != 2 || len(g.Main.Refs) != maxLoggedRefs {
			t.Fatalf("refs fields = count:%d chunks:%d main_len:%d", g.Main.RefCount, g.Main.Chunks, len(g.Main.Refs))
		}
		if g.Main.RefStatusOKCount != total-2 || len(g.Main.RefStatus) != maxLoggedRefs {
			t.Fatalf("ref_status fields = ok:%d main_len:%d", g.Main.RefStatusOKCount, len(g.Main.RefStatus))
		}
		for _, ngRef := range []string{refNG1, refNG2} {
			found := false
			for _, rs := range g.Main.RefStatus {
				if strings.HasPrefix(rs, "ng "+ngRef+" ") {
					found = true
				}
			}
			if !found {
				t.Fatalf("main ref_status %v missing ng entry for %s", g.Main.RefStatus, ngRef)
			}
		}
		assertExactSet(t, "refs", g.AllRefs, wantRefs)
		if len(g.AllRefStatus) != total {
			t.Fatalf("total ref_status = %d, want %d", len(g.AllRefStatus), total)
		}
		for i := range total - 2 {
			wantOK := "ok " + concRef("alice", fmt.Sprintf("bulk-%02d", i))
			if !slices.Contains(g.AllRefStatus, wantOK) {
				t.Fatalf("all ref_status missing %q", wantOK)
			}
		}
	})

	t.Run("many_gateway_refused_refs_logged_in_chunks", func(t *testing.T) {
		e := newConcEnv(t, "alice")
		c1 := e.commit(e.mainOID, "many refused")
		const total = 35

		// Case 1: 34 allowed branches + 1 refused tag at the end -> all 35 refs across 2 chunks, refused tag in main.
		var cmdTail bytes.Buffer
		var wantTailRefs []string
		for i := range total - 1 {
			ref := concRef("alice", fmt.Sprintf("ok-%02d", i))
			wantTailRefs = append(wantTailRefs, formatLoggedRefUpdate(RefUpdate{OldOID: zeroOID, NewOID: c1, Ref: ref}))
			line := fmt.Sprintf("%s %s %s", zeroOID, c1, ref)
			if i == 0 {
				line += "\x00report-status"
			}
			cmdTail.WriteString(testPktLine(line + "\n"))
		}
		wantTailRefs = append(wantTailRefs, formatLoggedRefUpdate(RefUpdate{OldOID: zeroOID, NewOID: c1, Ref: "refs/tags/v-tail"}))
		cmdTail.WriteString(testPktLine(fmt.Sprintf("%s %s refs/tags/v-tail\n", zeroOID, c1)))
		cmdTail.WriteString("0000")

		beforeTail := len(e.logBuf.String())
		res := runRawExec(t, e.h, sshgw.GitExecRequest{
			SessionID: "alice",
			Command:   "git-receive-pack '" + concOwner + "/" + concRepo + ".git'",
		}, true, cmdTail.Bytes())
		if res.exitCode != 0 || !strings.Contains(res.stdout, "ng refs/tags/v-tail") {
			t.Fatalf("tail refusal res = %+v", res)
		}
		gTail := collectPushAuditGroup(t, e.logBuf.String()[beforeTail:])
		if gTail.Main.RefCount != total || gTail.Main.Chunks != 2 || len(gTail.Main.Refs) != maxLoggedRefs {
			t.Fatalf("tail refusal main = %+v", gTail.Main)
		}
		assertExactSet(t, "tail refs", gTail.AllRefs, wantTailRefs)
		assertExactSet(t, "tail refused_refs", gTail.AllRefused, []string{"refs/tags/v-tail: tag_denied"})

		// Case 2: all 35 refs are refused tags -> all 35 refs and all 35 refusals logged across 2 bounded chunks.
		var cmdAll bytes.Buffer
		var wantAllRefs, wantAllRefused []string
		for i := range total {
			ref := fmt.Sprintf("refs/tags/v-%02d", i)
			wantAllRefs = append(wantAllRefs, formatLoggedRefUpdate(RefUpdate{OldOID: zeroOID, NewOID: c1, Ref: ref}))
			wantAllRefused = append(wantAllRefused, ref+": tag_denied")
			line := fmt.Sprintf("%s %s %s", zeroOID, c1, ref)
			if i == 0 {
				line += "\x00report-status"
			}
			cmdAll.WriteString(testPktLine(line + "\n"))
		}
		cmdAll.WriteString("0000")

		beforeAll := len(e.logBuf.String())
		_ = runRawExec(t, e.h, sshgw.GitExecRequest{
			SessionID: "alice",
			Command:   "git-receive-pack '" + concOwner + "/" + concRepo + ".git'",
		}, true, cmdAll.Bytes())
		gAll := collectPushAuditGroup(t, e.logBuf.String()[beforeAll:])
		if gAll.Main.RefCount != total || gAll.Main.Chunks != 2 || len(gAll.Main.Refs) != maxLoggedRefs || len(gAll.Main.RefusedRefs) != maxLoggedRefs {
			t.Fatalf("all refused main = %+v", gAll.Main)
		}
		assertExactSet(t, "all refs", gAll.AllRefs, wantAllRefs)
		assertExactSet(t, "all refused_refs", gAll.AllRefused, wantAllRefused)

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
		gHuge := collectPushAuditGroup(t, newLine)
		if gHuge.Main.RefCount != 1 || len(gHuge.Main.RefusedRefs) != 1 || !strings.Contains(gHuge.Main.RefusedRefs[0], `\...#`) {
			t.Fatalf("huge ref audit record = %+v", gHuge.Main)
		}
	})

	t.Run("large_push_1000_refs_chunk_count_and_bounds", func(t *testing.T) {
		e := newConcEnv(t, "alice")
		c1 := e.commit(e.mainOID, "thousand refs commit")

		packCmd := exec.Command("git", "pack-objects", "--revs", "--stdout", "--quiet")
		packCmd.Dir = e.local
		packCmd.Env = concGitEnv()
		packCmd.Stdin = strings.NewReader(c1 + "\n^" + e.mainOID + "\n")
		packBytes, err := packCmd.Output()
		if err != nil {
			t.Fatalf("git pack-objects: %v", err)
		}

		const total = 1000
		const wantChunks = total / maxLoggedRefs

		// 1. 1000 forwarded refs accepted upstream.
		var fwdCmd bytes.Buffer
		wantFwdRefs := make([]string, total)
		wantFwdStatuses := make([]string, total)
		for i := range total {
			ref := concRef("alice", fmt.Sprintf("bulk-%04d", i))
			wantFwdRefs[i] = formatLoggedRefUpdate(RefUpdate{OldOID: zeroOID, NewOID: c1, Ref: ref})
			wantFwdStatuses[i] = "ok " + ref
			line := fmt.Sprintf("%s %s %s", zeroOID, c1, ref)
			if i == 0 {
				line += "\x00report-status side-band-64k"
			}
			fwdCmd.WriteString(testPktLine(line + "\n"))
		}
		fwdCmd.WriteString("0000")
		fwdCmd.Write(packBytes)

		beforeFwd := len(e.logBuf.String())
		resFwd := runRawExec(t, e.h, sshgw.GitExecRequest{
			SessionID: "alice",
			Command:   "git-receive-pack '" + concOwner + "/" + concRepo + ".git'",
		}, true, fwdCmd.Bytes())
		if resFwd.exitCode != 0 {
			t.Fatalf("1000-ref forwarded push failed: exit=%d stderr=%q", resFwd.exitCode, resFwd.stderr)
		}
		gFwd := collectPushAuditGroup(t, e.logBuf.String()[beforeFwd:])
		if gFwd.Main.Result != "ok" || gFwd.Main.RefCount != total || gFwd.Main.Chunks != wantChunks || gFwd.Main.RefStatusOKCount != total {
			t.Fatalf("1000-ref forwarded main = %+v", gFwd.Main)
		}
		assertExactSet(t, "1000 forwarded refs", gFwd.AllRefs, wantFwdRefs)
		assertExactSet(t, "1000 forwarded ref_status", gFwd.AllRefStatus, wantFwdStatuses)

		// 2. 1000 refused refs.
		var refCmd bytes.Buffer
		wantRefusedRefs := make([]string, total)
		wantRefusedReasons := make([]string, total)
		for i := range total {
			ref := fmt.Sprintf("refs/tags/bulk-%04d", i)
			wantRefusedRefs[i] = formatLoggedRefUpdate(RefUpdate{OldOID: zeroOID, NewOID: c1, Ref: ref})
			wantRefusedReasons[i] = ref + ": tag_denied"
			line := fmt.Sprintf("%s %s %s", zeroOID, c1, ref)
			if i == 0 {
				line += "\x00report-status"
			}
			refCmd.WriteString(testPktLine(line + "\n"))
		}
		refCmd.WriteString("0000")

		beforeRef := len(e.logBuf.String())
		resRef := runRawExec(t, e.h, sshgw.GitExecRequest{
			SessionID: "alice",
			Command:   "git-receive-pack '" + concOwner + "/" + concRepo + ".git'",
		}, true, refCmd.Bytes())
		if resRef.exitCode != 0 {
			t.Fatalf("1000-ref refused push failed: exit=%d stderr=%q", resRef.exitCode, resRef.stderr)
		}
		gRef := collectPushAuditGroup(t, e.logBuf.String()[beforeRef:])
		if gRef.Main.Result != "rejected" || gRef.Main.RefCount != total || gRef.Main.Chunks != wantChunks {
			t.Fatalf("1000-ref refused main = %+v", gRef.Main)
		}
		assertExactSet(t, "1000 refused refs", gRef.AllRefs, wantRefusedRefs)
		assertExactSet(t, "1000 refused_refs", gRef.AllRefused, wantRefusedReasons)
	})

	t.Run("hostile_control_byte_refs_stay_compact_and_distinct_in_json", func(t *testing.T) {
		e := newConcEnv(t, "alice")
		c1 := e.commit(e.mainOID, "hostile control refs")

		// Push 25 hostile refused refs (2 chunks: 20 + 5) packed with control
		// bytes, quotes, backslashes, invalid UTF-8, and U+2028/U+2029, sharing
		// a long prefix so both escaping bounds and hash disambiguation apply.
		const total = maxLoggedRefs + 5
		sharedCtrlPrefix := "refs/heads/" + strings.Repeat("\x01\x02\x1b\x7f", 100)
		var cmd bytes.Buffer
		wantRefs := make([]string, total)
		wantRefused := make([]string, total)
		for i := range total {
			var ref string
			switch i % 4 {
			case 0:
				ref = fmt.Sprintf("%s-ctrl-%02d", sharedCtrlPrefix, i)
			case 1:
				ref = fmt.Sprintf("refs/heads/%s-quote-%02d", strings.Repeat(`"\`, 250), i)
			case 2:
				ref = fmt.Sprintf("refs/heads/%s-badutf8-%02d", strings.Repeat("\xff\xfe", 200), i)
			default:
				ref = fmt.Sprintf("refs/heads/%s-sep-%02d", strings.Repeat("\u2028\u2029", 150), i)
			}
			wantRefs[i] = formatLoggedRefUpdate(RefUpdate{OldOID: zeroOID, NewOID: c1, Ref: ref})
			wantRefused[i] = formatLoggedRef(ref) + ": disallowed_ref"
			line := fmt.Sprintf("%s %s %s", zeroOID, c1, ref)
			if i == 0 {
				line += "\x00report-status"
			}
			cmd.WriteString(testPktLine(line + "\n"))
		}
		cmd.WriteString("0000")

		beforeLen := len(e.logBuf.String())
		res := runRawExec(t, e.h, sshgw.GitExecRequest{
			SessionID: "alice",
			Command:   "git-receive-pack '" + concOwner + "/" + concRepo + ".git'",
		}, true, cmd.Bytes())
		if res.exitCode != 0 {
			t.Fatalf("hostile refused push exit = %d, stderr = %q", res.exitCode, res.stderr)
		}

		rawChunk := strings.TrimSpace(e.logBuf.String()[beforeLen:])
		lines := strings.Split(rawChunk, "\n")
		if len(lines) != 2 {
			t.Fatalf("expected 2 JSON audit lines (main + 1 continuation), got %d", len(lines))
		}
		// Previously 20 control-byte refs expanded ~6x in JSON to ~73 KB; with
		// escaping bounded before truncation, every serialized JSON line stays
		// well under 16 KiB (matching ordinary 300-byte ASCII refs).
		const (
			maxSerializedLineBytes = 16 * 1024
			maxRefUpdateJSONLen    = maxLoggedRefLen + len(":") + 12 + len("->") + 12
			maxRefusedJSONLen      = maxLoggedRefLen + len(": ") + maxLoggedReasonLen
		)
		for idx, line := range lines {
			if len(line) > maxSerializedLineBytes {
				t.Fatalf("audit JSON line %d size = %d bytes > %d", idx, len(line), maxSerializedLineBytes)
			}
			var rawLine struct {
				Refs        []json.RawMessage `json:"refs"`
				RefusedRefs []json.RawMessage `json:"refused_refs"`
			}
			if err := json.Unmarshal([]byte(line), &rawLine); err != nil {
				t.Fatalf("unmarshal audit JSON line %d: %v", idx, err)
			}
			for j, raw := range rawLine.Refs {
				if bodyLen := len(raw) - 2; bodyLen > maxRefUpdateJSONLen {
					t.Fatalf("line %d refs[%d] JSON body len = %d > %d: %s", idx, j, bodyLen, maxRefUpdateJSONLen, raw)
				}
			}
			for j, raw := range rawLine.RefusedRefs {
				if bodyLen := len(raw) - 2; bodyLen > maxRefusedJSONLen {
					t.Fatalf("line %d refused_refs[%d] JSON body len = %d > %d: %s", idx, j, bodyLen, maxRefusedJSONLen, raw)
				}
			}
		}

		g := collectPushAuditGroup(t, rawChunk)
		if g.Main.Result != "rejected" || g.Main.RefCount != total || g.Main.Chunks != 2 {
			t.Fatalf("hostile push main audit = %+v", g.Main)
		}
		assertExactSet(t, "hostile refs", g.AllRefs, wantRefs)
		assertExactSet(t, "hostile refused_refs", g.AllRefused, wantRefused)
	})

	t.Run("secret_refs_and_reasons_pass_auditlog_unchanged_within_json_bounds", func(t *testing.T) {
		oidOld := zeroOID
		oidNew := strings.Repeat("1", 40)
		oidSuffix := ":" + shortOID(oidOld) + "->" + shortOID(oidNew)

		// Reviewer cases:
		// 1. PRIVATEKEY----- branch keeps OIDs and distinct branches differ.
		pk1 := "refs/heads/agent/alice-00000000/PRIVATEKEY-----one"
		pk2 := "refs/heads/agent/alice-00000000/PRIVATEKEY-----two"
		// 2. Token-shaped refs ghp_<36>A vs ghp_<36>B are distinguishable.
		ghpTokA := "ghp_" + strings.Repeat("A", 35) + "1"
		ghpTokB := "ghp_" + strings.Repeat("B", 35) + "2"
		ghpA := "refs/heads/agent/alice-00000000/" + ghpTokA
		ghpB := "refs/heads/agent/alice-00000000/" + ghpTokB
		// 3. Accidental-leak encodings (percent-encoded underscores, newline-split)
		// are redacted whole (no trailing secret characters survive).
		pat22 := "ABCDEFGHIJKLMNOPQRSTUV"
		pat59 := "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVW"
		pctPatBody := "refs/heads/agent/alice-00000000/github_pat_" + pat22 + "%5F" + pat59
		pctPatPrefix := "refs/heads/agent/alice-00000000/github%5Fpat_" + pat22 + "_" + pat59
		nlBody := "refs/heads/agent/alice-00000000/ghp_FIRSTPART1234567890\nSECONDPART1234567890"
		nlPrefix := "refs/heads/agent/alice-00000000/gh\np_SPLITPREFIX1234567890123456789012345"
		// 4. Secret-dense ref that previously expanded past maxLoggedRefLen under substring redaction.
		denseGHP := "refs/heads/" + strings.Repeat(ghpTokA+"/", 10)

		secretRefs := []string{
			pk1, pk2, ghpA, ghpB,
			pctPatBody, pctPatPrefix,
			nlBody, nlPrefix,
			denseGHP,
		}
		seenFormatted := make(map[string]string, len(secretRefs))
		updates := make([]RefUpdate, 0, len(secretRefs)+2)
		decisions := make([]pushRefDecision, 0, len(secretRefs)+1)
		for _, raw := range secretRefs {
			got := formatLoggedRef(raw)
			want := `\[REDACTED]#` + loggedRefHash(raw)
			if got != want {
				t.Fatalf("formatLoggedRef(%q) = %q, want %q", raw, got, want)
			}
			if prev, dup := seenFormatted[got]; dup {
				t.Fatalf("distinct secret refs %q and %q collided on %q", prev, raw, got)
			}
			seenFormatted[got] = raw
			if logscrub.ContainsSecret(got) {
				t.Fatalf("formatted ref still matches ContainsSecret: %q", got)
			}
			upd := formatLoggedRefUpdate(RefUpdate{OldOID: oidOld, NewOID: oidNew, Ref: raw})
			if upd != want+oidSuffix {
				t.Fatalf("formatLoggedRefUpdate(%q) = %q, want %q", raw, upd, want+oidSuffix)
			}
			updates = append(updates, RefUpdate{OldOID: oidOld, NewOID: oidNew, Ref: raw})
			decisions = append(decisions, pushRefDecision{Ref: raw, Allowed: false, Reason: "disallowed_ref"})
		}

		// Also include a clean long ref (> 300 bytes) and a cross-boundary PEM
		// status case (clean ref ending in PRIVATE + clean upstream reason KEY-----).
		cleanLong := "refs/heads/agent/alice-00000000/" + strings.Repeat("z", 350)
		crossRef := "refs/heads/agent/alice-00000000/PRIVATE"
		updates = append(updates,
			RefUpdate{OldOID: oidOld, NewOID: oidNew, Ref: cleanLong},
			RefUpdate{OldOID: oidOld, NewOID: oidNew, Ref: crossRef},
		)

		// Upstream report-status with secret-bearing unpack reason (past byte 256),
		// secret-bearing ng reason, and cross-boundary PRIVATE + KEY----- ng reason.
		unpackTok := "ghp_UPSTREAMUNPACK0123456789012345678901"
		rawStatus := testPktLine("unpack "+strings.Repeat("x", 300)+" "+unpackTok+"\n") +
			testPktLine("ng "+ghpA+" denied because github_pat_"+pat22+"%5F"+pat59+"\n") +
			testPktLine("ng "+crossRef+" KEY----- rejected by hook\n") +
			testPktLine("ok "+pk1+"\n") +
			testPktLine("ok "+cleanLong+"\n") +
			"0000"
		p := newReportStatusParser(pushCapabilities{ReportStatus: true}, 10)
		_, _ = p.Write([]byte(rawStatus))
		sum := p.Summary()
		out := classifyPushOutcome(false, 0, updates, &sum)

		if out.Unpack != `\[REDACTED]` {
			t.Fatalf("out.Unpack = %q, want \\[REDACTED]", out.Unpack)
		}
		wantCrossStatus := "ng " + crossRef + ` \[REDACTED]`
		if !slices.Contains(out.RefStatus, wantCrossStatus) {
			t.Fatalf("cross-boundary PEM status = %v, want entry %q", out.RefStatus, wantCrossStatus)
		}
		wantNGSecretStatus := `ng \[REDACTED]#` + loggedRefHash(ghpA) + ` \[REDACTED]`
		if !slices.Contains(out.RefStatus, wantNGSecretStatus) {
			t.Fatalf("secret ng status = %v, want entry %q", out.RefStatus, wantNGSecretStatus)
		}

		// Pass every composed slice and unpack scalar through auditlog and verify:
		// (a) NO secret fragment appears in the emitted JSON line;
		// (b) auditlog leaves EVERY composed element completely unchanged (no double redaction);
		// (c) EVERY element's serialized JSON length obeys the stated bounds on the final JSON line.
		formattedRefs := formatLoggedRefUpdates(updates)
		formattedRefused := formatLoggedRefusedRefs(decisions)
		var buf bytes.Buffer
		al := auditlog.New(&buf, 10)
		al.Warn("git_op",
			"refs", formattedRefs,
			"refused_refs", formattedRefused,
			"ref_status", out.RefStatus,
			"unpack", out.Unpack,
		)

		line := strings.TrimSpace(buf.String())
		if strings.Contains(line, "\n") {
			t.Fatalf("auditlog emitted multi-line JSON: %q", line)
		}
		for _, leaked := range []string{
			"PRIVATEKEY", "KEY-----",
			"ghp_", "github_pat_", "github%5Fpat_",
			pat22, pat59,
			"FIRSTPART", "SECONDPART1234567890", "SPLITPREFIX1234567890123456789012345",
			"UPSTREAMUNPACK",
		} {
			if strings.Contains(line, leaked) {
				t.Fatalf("secret fragment %q leaked in final JSON line:\n%s", leaked, line)
			}
		}

		var rec struct {
			Refs        []string `json:"refs"`
			RefusedRefs []string `json:"refused_refs"`
			RefStatus   []string `json:"ref_status"`
			Unpack      string   `json:"unpack"`
		}
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("unmarshal final JSON line: %v\n%s", err, line)
		}
		if !slices.Equal(rec.Refs, formattedRefs) {
			t.Fatalf("auditlog modified refs (double redaction):\n  got:  %#v\n  want: %#v", rec.Refs, formattedRefs)
		}
		if !slices.Equal(rec.RefusedRefs, formattedRefused) {
			t.Fatalf("auditlog modified refused_refs (double redaction):\n  got:  %#v\n  want: %#v", rec.RefusedRefs, formattedRefused)
		}
		if !slices.Equal(rec.RefStatus, out.RefStatus) {
			t.Fatalf("auditlog modified ref_status (double redaction):\n  got:  %#v\n  want: %#v", rec.RefStatus, out.RefStatus)
		}
		if rec.Unpack != out.Unpack {
			t.Fatalf("auditlog modified unpack: got %q, want %q", rec.Unpack, out.Unpack)
		}

		// Assert serialized JSON string bounds directly on the raw JSON elements of the final line.
		var rawRec struct {
			Refs        []json.RawMessage `json:"refs"`
			RefusedRefs []json.RawMessage `json:"refused_refs"`
			RefStatus   []json.RawMessage `json:"ref_status"`
			Unpack      json.RawMessage   `json:"unpack"`
		}
		if err := json.Unmarshal([]byte(line), &rawRec); err != nil {
			t.Fatalf("unmarshal raw JSON fields: %v", err)
		}
		const (
			maxRefUpdateJSONLen = maxLoggedRefLen + len(":") + 12 + len("->") + 12
			maxRefusedJSONLen   = maxLoggedRefLen + len(": ") + maxLoggedReasonLen
			maxRefStatusJSONLen = len("ng ") + maxLoggedRefLen + len(" ") + maxLoggedReasonLen
		)
		for i, raw := range rawRec.Refs {
			if bodyLen := len(raw) - 2; bodyLen > maxRefUpdateJSONLen {
				t.Fatalf("final JSON refs[%d] body len = %d > %d: %s", i, bodyLen, maxRefUpdateJSONLen, raw)
			}
		}
		for i, raw := range rawRec.RefusedRefs {
			if bodyLen := len(raw) - 2; bodyLen > maxRefusedJSONLen {
				t.Fatalf("final JSON refused_refs[%d] body len = %d > %d: %s", i, bodyLen, maxRefusedJSONLen, raw)
			}
		}
		for i, raw := range rawRec.RefStatus {
			if bodyLen := len(raw) - 2; bodyLen > maxRefStatusJSONLen {
				t.Fatalf("final JSON ref_status[%d] body len = %d > %d: %s", i, bodyLen, maxRefStatusJSONLen, raw)
			}
		}
		if bodyLen := len(rawRec.Unpack) - 2; bodyLen > maxLoggedReasonLen {
			t.Fatalf("final JSON unpack body len = %d > %d: %s", bodyLen, maxLoggedReasonLen, rawRec.Unpack)
		}
	})

	t.Run("secret_like_branch_name_keeps_oids_and_distinguishes_refs", func(t *testing.T) {
		e := newConcEnv(t, "alice")
		env := e.clientEnv("alice")
		c1 := e.commit(e.mainOID, "secret-shaped branches")

		refA := concRef("alice", "ghp_"+strings.Repeat("A", 35)+"1")
		refB := concRef("alice", "ghp_"+strings.Repeat("B", 35)+"2")
		refPK := concRef("alice", "PRIVATEKEY-----demo")
		refBenign := concRef("alice", "highs_and_lows")
		beforeLen := len(e.logBuf.String())
		if out, err := concGit(e.local, env, "push", e.url(), c1+":"+refA, c1+":"+refB, c1+":"+refPK, c1+":"+refBenign); err != nil {
			t.Fatalf("push failed: %v\n%s", err, out)
		}
		e.assertHandlersReturned()

		rawLog := strings.TrimSpace(e.logBuf.String()[beforeLen:])
		for _, secret := range []string{"ghp_", "PRIVATEKEY", "-----demo"} {
			if strings.Contains(rawLog, secret) {
				t.Fatalf("secret-shaped branch token %q leaked in audit log:\n%s", secret, rawLog)
			}
		}
		rec := lastPushLog(t, rawLog)
		wantRefs := []string{
			`\[REDACTED]#` + loggedRefHash(refA) + ":" + shortOID(zeroOID) + "->" + shortOID(c1),
			`\[REDACTED]#` + loggedRefHash(refB) + ":" + shortOID(zeroOID) + "->" + shortOID(c1),
			`\[REDACTED]#` + loggedRefHash(refPK) + ":" + shortOID(zeroOID) + "->" + shortOID(c1),
			refBenign + ":" + shortOID(zeroOID) + "->" + shortOID(c1),
		}
		assertExactSet(t, "refs", rec.Refs, wantRefs)
		wantStatuses := []string{
			`ok \[REDACTED]#` + loggedRefHash(refA),
			`ok \[REDACTED]#` + loggedRefHash(refB),
			`ok \[REDACTED]#` + loggedRefHash(refPK),
			"ok " + refBenign,
		}
		assertExactSet(t, "ref_status", rec.RefStatus, wantStatuses)
	})
}
