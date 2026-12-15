package gitgw

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	mathrand "math/rand/v2"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/sshgw"
)

func TestRelayFetchClonePushAndStaleRef(t *testing.T) {
	e := newConcEnv(t, "alice")
	env := e.clientEnv("alice")

	// Seed a tag and a non-default branch on upstream so both v0 and v2 fetches
	// observe identical live upstream state.
	extraOID := e.commit(e.mainOID, "extra branch")
	tagOID := extraOID
	concGitMust(t, e.local, "push", "--quiet", e.upRepo, extraOID+":refs/heads/extra", tagOID+":refs/tags/v1.0.0")
	_ = os.Remove(filepath.Join(e.upRepo, "push.log"))

	// 1. Protocol v0 and v2 ls-remote and fetch/clone.
	for _, proto := range []string{"0", "2"} {
		t.Run("protocol_v"+proto+"_clone_and_fetch", func(t *testing.T) {
			ls, err := concGit("", env, "-c", "protocol.version="+proto, "ls-remote", e.url())
			if err != nil {
				t.Fatalf("v%s ls-remote: %v\n%s", proto, err, ls)
			}
			for _, want := range []string{
				e.mainOID + "\trefs/heads/main",
				extraOID + "\trefs/heads/extra",
				tagOID + "\trefs/tags/v1.0.0",
			} {
				if !strings.Contains(ls, want) {
					t.Errorf("v%s ls-remote missing %q:\n%s", proto, want, ls)
				}
			}

			cloneDir := filepath.Join(t.TempDir(), "clone-v"+proto)
			args := []string{"-c", "protocol.version=" + proto, "clone", "--quiet"}
			if proto == "2" {
				args = append(args, "--filter=blob:none")
			}
			args = append(args, e.url(), cloneDir)
			if out, err := concGit("", env, args...); err != nil {
				t.Fatalf("v%s clone: %v\n%s", proto, err, out)
			}
			gotHead := concGitMust(t, cloneDir, "rev-parse", "HEAD")
			if gotHead != e.mainOID {
				t.Fatalf("v%s cloned HEAD = %s, want %s", proto, gotHead, e.mainOID)
			}

			// Advance upstream directly and verify incremental fetch picks it up immediately.
			adv := e.commit(extraOID, "upstream advance v"+proto)
			concGitMust(t, e.local, "push", "--quiet", "--force", e.upRepo, adv+":refs/heads/extra")
			if out, err := concGit(cloneDir, env, "-c", "protocol.version="+proto, "fetch", "--quiet", "origin", "extra"); err != nil {
				t.Fatalf("v%s incremental fetch: %v\n%s", proto, err, out)
			}
			if got := concGitMust(t, cloneDir, "rev-parse", "FETCH_HEAD"); got != adv {
				t.Fatalf("v%s FETCH_HEAD = %s, want %s", proto, got, adv)
			}
			extraOID = adv
		})
	}

	// 2. Allowed push with push-options and empty up-to-date push.
	t.Run("allowed_push_with_push_options_and_noop", func(t *testing.T) {
		ownRef := concRef("alice", "feature")
		c1 := e.commit(e.mainOID, "feature c1")
		if out, err := concGit(e.local, env, "push", "--quiet", "-o", "ci.skip", e.url(), c1+":"+ownRef); err != nil {
			t.Fatalf("push with push-option: %v\n%s", err, out)
		}
		if got := refsOf(t, e.upRepo)[ownRef]; got != c1 {
			t.Fatalf("upstream %s = %q, want %s", ownRef, got, c1)
		}
		// Pushing the same OID again sends an empty command list (flush only).
		if out, err := concGit(e.local, env, "push", e.url(), c1+":"+ownRef); err != nil {
			t.Fatalf("no-op push: %v\n%s", err, out)
		}
	})

	// 3. Refused pushes show native `[remote rejected] ... (Bastion: ...)` to real git
	//    and never touch upstream.
	t.Run("refused_push_native_ng_output", func(t *testing.T) {
		ownRef := concRef("alice", "feature")
		before := refsOf(t, e.upRepo)
		beforeLog := len(e.upstreamPushLog())

		cases := []struct {
			name       string
			args       []string
			wantSubstr string
		}{
			{
				name:       "branch_delete",
				args:       []string{"push", e.url(), ":" + ownRef},
				wantSubstr: "(Bastion: access denied: missing github:contents:write test-owner/test-repo@agent/alice/feature delete",
			},
			{
				name:       "tag_push",
				args:       []string{"push", e.url(), e.mainOID + ":refs/tags/v2.0.0"},
				wantSubstr: "(Bastion: access denied: missing github:contents:write test-owner/test-repo@tag:v2.0.0",
			},
			{
				name:       "tag_update",
				args:       []string{"push", "--force", e.url(), e.mainOID + ":refs/tags/v1.0.0"},
				wantSubstr: "(Bastion: access denied: missing github:contents:write test-owner/test-repo@tag:v1.0.0 update",
			},
			{
				name:       "foreign_agent_prefix",
				args:       []string{"push", e.url(), e.mainOID + ":refs/heads/agent/bob/x"},
				wantSubstr: "(Bastion: access denied: missing github:contents:write test-owner/test-repo@agent/bob/x",
			},
			{
				name:       "notes_namespace",
				args:       []string{"push", e.url(), e.mainOID + ":refs/notes/commits"},
				wantSubstr: "(Bastion: ref \"refs/notes/commits\" is not under refs/heads/ or refs/tags/)",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				out, err := concGit(e.local, env, tc.args...)
				if err == nil {
					t.Fatalf("expected %s to fail, got:\n%s", tc.name, out)
				}
				if !strings.Contains(out, "[remote rejected]") || !strings.Contains(out, tc.wantSubstr) {
					t.Fatalf("%s output missing native ng rejection %q:\n%s", tc.name, tc.wantSubstr, out)
				}
			})
		}

		if got := len(e.upstreamPushLog()); got != beforeLog {
			t.Fatalf("refused pushes reached upstream: log len %d, want %d", got, beforeLog)
		}
		if after := refsOf(t, e.upRepo); fmt.Sprint(after) != fmt.Sprint(before) {
			t.Fatalf("upstream refs changed after refused pushes: got %v, want %v", after, before)
		}
	})

	// 4. Concurrent upstream change: advance the upstream ref after receive-pack
	//    sends its advertisement and before the client's command reaches
	//    receive-pack so GitHub's native compare-and-set rejects the stale old-OID
	//    server-side with `ng` while exiting 0, and verify the audit log records
	//    `rejected_upstream` with the per-ref reason.
	t.Run("concurrent_upstream_change_stale_ref", func(t *testing.T) {
		ownRef := concRef("alice", "stale-test")
		base := e.commit(e.mainOID, "stale base")
		if out, err := e.push("alice", base, ownRef); err != nil {
			t.Fatalf("seed %s: %v\n%s", ownRef, err, out)
		}

		localNext := e.commit(base, "local change")
		upstreamWin := e.commit(base, "concurrent upstream update")

		// Advance upstream between the advertisement the client sees (base) and
		// receive-pack processing the client's `<base> <localNext> <ownRef>` command.
		e.up.setBeforeReceiveCommand(func() {
			concGitMust(t, e.local, "push", "--quiet", e.upRepo, upstreamWin+":"+ownRef)
		})

		out, err := concGit(e.local, env, "push", e.url(), localNext+":"+ownRef)
		if err == nil {
			t.Fatalf("stale push unexpectedly succeeded:\n%s", out)
		}
		if !strings.Contains(out, "[remote rejected]") {
			t.Fatalf("expected server-side [remote rejected] from stale ref race, got:\n%s", out)
		}
		if got := refsOf(t, e.upRepo)[ownRef]; got != upstreamWin {
			t.Fatalf("upstream %s overwritten: got %s, want %s", ownRef, got, upstreamWin)
		}
		e.assertHandlersReturned()
		rec := lastPushLog(t, e.logBuf.String())
		if rec.Result != "rejected_upstream" || rec.Reason != "ref_rejected" || rec.Unpack != "ok" || rec.ExitStatus != 0 {
			t.Fatalf("stale-ref race audit log = %+v", rec)
		}
		foundNG := false
		for _, rs := range rec.RefStatus {
			if strings.HasPrefix(rs, "ng "+ownRef+" ") {
				foundNG = true
			}
		}
		if !foundNG {
			t.Fatalf("stale-ref race audit log ref_status = %v, want ng for %s", rec.RefStatus, ownRef)
		}
	})
}

// TestRelaySeededUpstreamChurn interleaves seeded upstream churn (D/F ref
// swaps, force pushes, tags, HEAD changes including unborn, gc) with agent
// fetches and allowed/refused pushes through the stateless relay.
func TestRelaySeededUpstreamChurn(t *testing.T) {
	e := newConcEnv(t, "alice")
	env := e.clientEnv("alice")
	rng := mathrand.New(mathrand.NewPCG(20261209, 23))

	steps := concSize(30, 12)
	tip := e.mainOID
	ownBase := concRef("alice", "churn")
	dfAsFile := true

	for step := range steps {
		// Upstream churn event.
		switch rng.IntN(6) {
		case 0: // D/F ref swap: refs/heads/topic <-> refs/heads/topic/sub
			c := e.commit(tip, fmt.Sprintf("df %d", step))
			if dfAsFile {
				_, _ = concGit(e.upRepo, concGitEnv(), "update-ref", "-d", "refs/heads/topic/sub")
				concGitMust(t, e.local, "push", "--quiet", "--force", e.upRepo, c+":refs/heads/topic")
			} else {
				_, _ = concGit(e.upRepo, concGitEnv(), "update-ref", "-d", "refs/heads/topic")
				concGitMust(t, e.local, "push", "--quiet", "--force", e.upRepo, c+":refs/heads/topic/sub")
			}
			dfAsFile = !dfAsFile
		case 1: // Upstream force push on main
			c := e.commit(e.mainOID, fmt.Sprintf("force main %d", step))
			concGitMust(t, e.local, "push", "--quiet", "--force", e.upRepo, c+":refs/heads/main")
			tip = c
		case 2: // Tag creation or rewrite
			c := e.commit(tip, fmt.Sprintf("tag %d", step))
			concGitMust(t, e.local, "push", "--quiet", "--force", e.upRepo, c+":refs/tags/v"+fmt.Sprintf("%d", step%3))
		case 3: // HEAD switch (including unborn branch)
			if step%2 == 0 {
				concGitMust(t, e.upRepo, "symbolic-ref", "HEAD", "refs/heads/unborn-branch")
			} else {
				concGitMust(t, e.upRepo, "symbolic-ref", "HEAD", "refs/heads/main")
			}
		case 4: // Upstream gc and pack-refs
			concGitMust(t, e.upRepo, "gc", "--quiet", "--prune=now")
		case 5: // Ordinary upstream branch advance
			c := e.commit(tip, fmt.Sprintf("advance %d", step))
			concGitMust(t, e.local, "push", "--quiet", "--force", e.upRepo, c+":refs/heads/main")
			tip = c
		}

		// Invariant 1: every fetch (alternating v0 and v2) sees exact upstream refs.
		proto := "2"
		if step%2 == 0 {
			proto = "0"
		}
		ls, err := concGit("", env, "-c", "protocol.version="+proto, "ls-remote", "--heads", "--tags", e.url())
		if err != nil {
			t.Fatalf("step %d v%s ls-remote failed: %v\n%s", step, proto, err, ls)
		}
		gotRefs := make(map[string]string)
		for _, line := range strings.Split(strings.TrimSpace(ls), "\n") {
			if oid, ref, ok := strings.Cut(line, "\t"); ok {
				gotRefs[ref] = oid
			}
		}
		wantRefs := refsOf(t, e.upRepo)
		if fmt.Sprint(gotRefs) != fmt.Sprint(wantRefs) {
			t.Fatalf("step %d v%s fetch refs mismatch:\ngot:  %v\nwant: %v", step, proto, gotRefs, wantRefs)
		}

		// Invariant 2: allowed agent push succeeds (force or create).
		agentOID := e.commit(tip, fmt.Sprintf("agent %d", step))
		if out, err := concGit(e.local, env, "push", "--quiet", "--force", e.url(), agentOID+":"+ownBase); err != nil {
			t.Fatalf("step %d allowed push failed: %v\n%s", step, err, out)
		}
		if got := refsOf(t, e.upRepo)[ownBase]; got != agentOID {
			t.Fatalf("step %d upstream %s = %q, want %s", step, ownBase, got, agentOID)
		}

		// Invariant 3: refused push keeps its reason and leaves upstream unchanged.
		before := refsOf(t, e.upRepo)
		out, err := concGit(e.local, env, "push", e.url(), ":"+ownBase)
		if err == nil || !strings.Contains(out, "missing github:contents:write test-owner/test-repo@"+strings.TrimPrefix(ownBase, "refs/heads/")+" delete") {
			t.Fatalf("step %d delete push unexpected result: err=%v\n%s", step, err, out)
		}
		if after := refsOf(t, e.upRepo); fmt.Sprint(after) != fmt.Sprint(before) {
			t.Fatalf("step %d refused push mutated upstream: got %v, want %v", step, after, before)
		}
	}
}

// TestRefusalDrainSlowPackNoTimeout verifies that a refused push does not impose
// an idle timeout while draining the client's pack: a client that pauses > 2 s
// after sending its command section before streaming a large pack still receives
// clean `[remote rejected]` output from git.
func TestRefusalDrainSlowPackNoTimeout(t *testing.T) {
	e := newConcEnv(t, "alice")
	env := append(e.clientEnv("alice"), testEnvBridgeDelayPackMS+"=2300")

	// Build a commit with a 512 KiB incompressible blob so git's pack exceeds
	// OS pipe buffers and must be drained by Bastion to avoid SIGPIPE.
	raw := make([]byte, 512*1024)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	blobFile := filepath.Join(t.TempDir(), "blob.bin")
	if err := os.WriteFile(blobFile, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	oid := concGitMust(t, e.local, "hash-object", "-w", blobFile)
	treeOID := concGitMustWithStdin(t, e.local, fmt.Sprintf("100644 blob %s\tbig.dat\n", oid), "mktree")
	commitOID := concGitMust(t, e.local, "commit-tree", treeOID, "-p", e.mainOID, "-m", "slow pack refused push")

	beforeRefs := refsOf(t, e.upRepo)
	beforeLog := len(e.upstreamPushLog())

	start := time.Now()
	out, err := concGit(e.local, env, "push", e.url(), commitOID+":refs/tags/v-slow-pack")
	elapsed := time.Since(start)
	if err == nil {
		t.Fatalf("expected tag push refusal, got success:\n%s", out)
	}
	if elapsed < 2200*time.Millisecond {
		t.Fatalf("push finished too early (%v), expected > 2.2s delay before pack", elapsed)
	}
	if !strings.Contains(out, "[remote rejected]") || !strings.Contains(out, "missing github:contents:write test-owner/test-repo@tag:v-slow-pack") {
		t.Fatalf("slow refused push lost clean [remote rejected] output:\n%s", out)
	}
	if got := len(e.upstreamPushLog()); got != beforeLog {
		t.Fatalf("refused push reached upstream: log len %d, want %d", got, beforeLog)
	}
	if after := refsOf(t, e.upRepo); fmt.Sprint(after) != fmt.Sprint(beforeRefs) {
		t.Fatalf("upstream refs changed: got %v, want %v", after, beforeRefs)
	}
	e.assertHandlersReturned()
}

func concGitMustWithStdin(t testing.TB, dir, stdin string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = concGitEnv()
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// TestRefusalDrainCancelsOnDisconnectRevocationAndShutdown verifies that a
// stalled client refusing to send EOF after a Bastion refusal unblocks promptly
// on disconnect, grant revocation, or Bastion shutdown.
func TestRefusalDrainCancelsOnDisconnectRevocationAndShutdown(t *testing.T) {
	for _, cause := range []string{"disconnect", "revoke", "shutdown"} {
		t.Run(cause, func(t *testing.T) {
			e := newConcEnv(t, "alice")
			c1 := e.commit(e.mainOID, "stalled refusal "+cause)

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			server, client := net.Pipe()
			defer client.Close()

			done := make(chan struct{})
			go func() {
				defer close(done)
				e.h.HandleExec(ctx, sshgw.GitExecRequest{
					SessionID: "alice",
					Command:   "git-receive-pack '" + concOwner + "/" + concRepo + ".git'",
					Channel:   &frameChannel{conn: server},
					Transport: server,
				})
			}()

			var (
				outBuf    bytes.Buffer
				flushOnce sync.Once
				flushSeen = make(chan struct{})
				ngOnce    sync.Once
				ngSeen    = make(chan struct{})
				readDone  = make(chan struct{})
			)
			go func() {
				defer close(readDone)
				for {
					typ, payload, err := readFrame(client)
					if err != nil {
						return
					}
					if typ == frameStdout {
						outBuf.Write(payload)
						if bytes.Contains(outBuf.Bytes(), []byte("0000")) {
							flushOnce.Do(func() { close(flushSeen) })
						}
						if bytes.Contains(outBuf.Bytes(), []byte("ng refs/tags/v-stall")) {
							ngOnce.Do(func() { close(ngSeen) })
						}
					}
				}
			}()

			select {
			case <-flushSeen:
			case <-time.After(5 * time.Second):
				t.Fatal("timed out waiting for advertisement flush")
			}

			// Send refused command without sending frameStdinEOF so the handler
			// blocks waiting for client EOF or cancellation.
			cmd := testPktLine(zeroOID+" "+c1+" refs/tags/v-stall\x00report-status\n") + "0000"
			if err := writeFrame(client, frameStdin, []byte(cmd)); err != nil {
				t.Fatalf("write command: %v", err)
			}

			select {
			case <-ngSeen:
			case <-time.After(5 * time.Second):
				t.Fatal("timed out waiting for Bastion ng report-status")
			}

			// Audit entry must already be logged before the stalled client's stream drains.
			preDrainRecs := parseGitOpLogs(t, e.logBuf.String())
			if len(preDrainRecs) != 1 || preDrainRecs[0].Result != "denied" || preDrainRecs[0].Reason != "tag_denied" || preDrainRecs[0].ExitStatus != 0 {
				t.Fatalf("expected refused push logged before drain finished, got %+v", preDrainRecs)
			}

			switch cause {
			case "disconnect":
				cancel()
			case "revoke":
				e.auth.Revoke("alice")
			case "shutdown":
				closeDone := make(chan struct{})
				go func() {
					_ = e.h.Close()
					close(closeDone)
				}()
				select {
				case <-closeDone:
				case <-time.After(5 * time.Second):
					t.Fatal("Handler.Close timed out during stalled refusal drain")
				}
			}

			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatalf("HandleExec did not exit after %s", cause)
			}
			_ = client.Close()
			<-readDone

			// Closing/cancelling the stalled stream must not emit a duplicate audit entry.
			if postDrainRecs := parseGitOpLogs(t, e.logBuf.String()); len(postDrainRecs) != 1 {
				t.Fatalf("expected exactly 1 git_op record after drain, got %d: %+v", len(postDrainRecs), postDrainRecs)
			}
		})
	}
}

// TestRefusedPushLogsBeforeStreamDrains verifies that refused pushes emit all
// audit entries (including continuation chunks and fallback-stderr refusals)
// before the agent's stdin stream finishes draining.
func TestRefusedPushLogsBeforeStreamDrains(t *testing.T) {
	cases := []struct {
		name           string
		reportStatus   bool
		refCount       int
		wantExitStatus int
		wantChunks     int
	}{
		{
			name:           "report_status_multi_chunk",
			reportStatus:   true,
			refCount:       maxLoggedRefs + 2,
			wantExitStatus: 0,
			wantChunks:     2,
		},
		{
			name:           "fallback_stderr_no_report_status",
			reportStatus:   false,
			refCount:       1,
			wantExitStatus: 1,
			wantChunks:     0,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newConcEnv(t, "alice")
			c1 := e.commit(e.mainOID, "pre-drain audit "+tc.name)

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			server, client := net.Pipe()
			defer client.Close()

			done := make(chan struct{})
			go func() {
				defer close(done)
				e.h.HandleExec(ctx, sshgw.GitExecRequest{
					SessionID: "alice",
					Command:   "git-receive-pack '" + concOwner + "/" + concRepo + ".git'",
					Channel:   &frameChannel{conn: server},
					Transport: server,
				})
			}()

			var (
				outBuf    bytes.Buffer
				errBuf    bytes.Buffer
				flushOnce sync.Once
				flushSeen = make(chan struct{})
				replyOnce sync.Once
				replySeen = make(chan struct{})
				readDone  = make(chan struct{})
			)
			go func() {
				defer close(readDone)
				for {
					typ, payload, err := readFrame(client)
					if err != nil {
						return
					}
					switch typ {
					case frameStdout:
						outBuf.Write(payload)
						if bytes.Contains(outBuf.Bytes(), []byte("0000")) {
							flushOnce.Do(func() { close(flushSeen) })
						}
						if tc.reportStatus && bytes.Contains(outBuf.Bytes(), []byte("ng refs/tags/v-predrain-00")) {
							replyOnce.Do(func() { close(replySeen) })
						}
					case frameStderr:
						errBuf.Write(payload)
						if !tc.reportStatus && bytes.Contains(errBuf.Bytes(), []byte("missing github:contents:write")) {
							replyOnce.Do(func() { close(replySeen) })
						}
					}
				}
			}()

			select {
			case <-flushSeen:
			case <-time.After(5 * time.Second):
				t.Fatal("timed out waiting for advertisement flush")
			}

			var cmd bytes.Buffer
			for i := range tc.refCount {
				line := fmt.Sprintf("%s %s refs/tags/v-predrain-%02d", zeroOID, c1, i)
				if i == 0 && tc.reportStatus {
					line += "\x00report-status"
				}
				cmd.WriteString(testPktLine(line + "\n"))
			}
			cmd.WriteString("0000")

			if err := writeFrame(client, frameStdin, cmd.Bytes()); err != nil {
				t.Fatalf("write command: %v", err)
			}

			select {
			case <-replySeen:
			case <-time.After(5 * time.Second):
				t.Fatal("timed out waiting for Bastion refusal reply")
			}

			// Handler must still be blocked draining client stdin while audit
			// entries are already written.
			select {
			case <-done:
				t.Fatal("HandleExec returned before client sent EOF or cancelled")
			default:
			}

			g := collectPushAuditGroup(t, e.logBuf.String())
			if g.Main.Result != "denied" || g.Main.Reason != "tag_denied" || g.Main.ExitStatus != tc.wantExitStatus {
				t.Fatalf("pre-drain audit main = %+v, want denied/tag_denied/exit=%d", g.Main, tc.wantExitStatus)
			}
			if g.Main.RefCount != tc.refCount || g.Main.Chunks != tc.wantChunks {
				t.Fatalf("pre-drain audit counts = ref_count:%d chunks:%d, want %d/%d", g.Main.RefCount, g.Main.Chunks, tc.refCount, tc.wantChunks)
			}
			if len(g.AllRefusalReasons) != tc.refCount {
				t.Fatalf("pre-drain audit refusal reason count = %d, want %d", len(g.AllRefusalReasons), tc.refCount)
			}

			// Now finish stdin cleanly and confirm HandleExec exits with no duplicate entries.
			if err := writeFrame(client, frameStdinEOF, nil); err != nil {
				t.Fatalf("write stdin EOF: %v", err)
			}
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("HandleExec did not exit after client EOF")
			}
			_ = client.Close()
			<-readDone

			if all := parseGitOpLogs(t, e.logBuf.String()); len(all) != 1 {
				t.Fatalf("expected 1 git_op entry total, got %d", len(all))
			}
		})
	}
}

type blockingStderrChannel struct {
	*frameChannel
	blockedOnce sync.Once
	blocked     chan struct{}
	release     <-chan struct{}
}

type blockingStderrRW struct {
	ch *blockingStderrChannel
}

func (blockingStderrRW) Read([]byte) (int, error) { return 0, io.EOF }

func (w blockingStderrRW) Write(p []byte) (int, error) {
	w.ch.blockedOnce.Do(func() { close(w.ch.blocked) })
	<-w.ch.release
	return w.ch.frameChannel.Stderr().Write(p)
}

func (c *blockingStderrChannel) Stderr() io.ReadWriter { return blockingStderrRW{ch: c} }

// TestRefusedPushLogsBeforeStderrWait verifies that a client stalling stderr
// reads (blocking the upstream-to-client stderr copy and stderrWG.Wait) cannot
// delay the refusal audit log.
func TestRefusedPushLogsBeforeStderrWait(t *testing.T) {
	e := newConcEnv(t, "alice")
	c1 := e.commit(e.mainOID, "stderr-blocked refusal")
	e.up.setReceiveStderrBanner("upstream banner\n")

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	server, client := net.Pipe()
	defer client.Close()

	stderrBlocked := make(chan struct{})
	releaseStderr := make(chan struct{})
	defer func() {
		select {
		case <-releaseStderr:
		default:
			close(releaseStderr)
		}
	}()

	ch := &blockingStderrChannel{
		frameChannel: &frameChannel{conn: server},
		blocked:      stderrBlocked,
		release:      releaseStderr,
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		e.h.HandleExec(ctx, sshgw.GitExecRequest{
			SessionID: "alice",
			Command:   "git-receive-pack '" + concOwner + "/" + concRepo + ".git'",
			Channel:   ch,
			Transport: server,
		})
	}()

	var (
		outBuf    bytes.Buffer
		flushOnce sync.Once
		flushSeen = make(chan struct{})
		replyOnce sync.Once
		replySeen = make(chan struct{})
		readDone  = make(chan struct{})
	)
	go func() {
		defer close(readDone)
		for {
			typ, payload, err := readFrame(client)
			if err != nil {
				return
			}
			if typ == frameStdout {
				outBuf.Write(payload)
				if bytes.Contains(outBuf.Bytes(), []byte("0000")) {
					flushOnce.Do(func() { close(flushSeen) })
				}
				if bytes.Contains(outBuf.Bytes(), []byte("ng refs/tags/v-stderr-blocked")) {
					replyOnce.Do(func() { close(replySeen) })
				}
			}
		}
	}()

	select {
	case <-flushSeen:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for advertisement flush")
	}
	select {
	case <-stderrBlocked:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for stderr copy goroutine to block on client stderr")
	}

	cmd := testPktLine(fmt.Sprintf("%s %s refs/tags/v-stderr-blocked\x00report-status\n", zeroOID, c1)) + "0000"
	if err := writeFrame(client, frameStdin, []byte(cmd)); err != nil {
		t.Fatalf("write command: %v", err)
	}

	// Refusal audit log must appear while stderrWG.Wait is still blocked.
	deadline := time.Now().Add(5 * time.Second)
	for {
		if strings.Contains(e.logBuf.String(), `"msg":"git_op"`) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("refusal audit log did not appear while stderrWG.Wait was blocked; logBuf=%q", e.logBuf.String())
		}
		time.Sleep(5 * time.Millisecond)
	}

	select {
	case <-done:
		t.Fatal("HandleExec returned while stderr copy was still blocked")
	default:
	}

	g := collectPushAuditGroup(t, e.logBuf.String())
	if g.Main.Result != "denied" || g.Main.Reason != "tag_denied" || g.Main.ExitStatus != 0 {
		t.Fatalf("pre-stderr-wait audit = %+v, want denied/tag_denied/exit=0", g.Main)
	}

	// Unblock stderr and finish stdin cleanly; HandleExec must exit with no duplicate logs.
	close(releaseStderr)
	select {
	case <-replySeen:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for refusal reply after unblocking stderr")
	}
	if err := writeFrame(client, frameStdinEOF, nil); err != nil {
		t.Fatalf("write stdin EOF: %v", err)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("HandleExec did not exit after unblocking stderr and closing stdin")
	}
	_ = client.Close()
	<-readDone

	if all := parseGitOpLogs(t, e.logBuf.String()); len(all) != 1 {
		t.Fatalf("expected 1 git_op entry total, got %d", len(all))
	}
}

// TestForwardedPushLogsWhenAgentStopsReading verifies that an agent which stops
// reading stdout/stderr after sending its pack and EOF cannot withhold or
// falsify the push audit entry: the truthful per-ref ok/ng audit entry is
// emitted as soon as upstream finishes while the connection is still open, and
// a subsequent client disconnect or Bastion shutdown/restart neither alters nor
// duplicates it.
func TestForwardedPushLogsWhenAgentStopsReading(t *testing.T) {
	makePack := func(t *testing.T, e *concEnv, oid string) []byte {
		t.Helper()
		packCmd := exec.Command("git", "pack-objects", "--revs", "--stdout", "--quiet")
		packCmd.Dir = e.local
		packCmd.Env = concGitEnv()
		packCmd.Stdin = strings.NewReader(oid + "\n^" + e.mainOID + "\n")
		out, err := packCmd.Output()
		if err != nil {
			t.Fatalf("git pack-objects: %v", err)
		}
		return out
	}

	t.Run("partial_ok_ng_logged_while_open_and_unchanged_on_disconnect", func(t *testing.T) {
		e := newConcEnv(t, "alice")
		c1 := e.commit(e.mainOID, "stalled reader partial push")
		packBytes := makePack(t, e, c1)

		refOK := concRef("alice", "stalled-ok")
		refNG := concRef("alice", "stalled-ng")
		updateHook := fmt.Sprintf("#!/bin/sh\nif [ \"$1\" = %q ]; then echo 'denied by hook' >&2; exit 1; fi\nexit 0\n", refNG)
		if err := os.WriteFile(filepath.Join(e.upRepo, "hooks", "update"), []byte(updateHook), 0o755); err != nil {
			t.Fatal(err)
		}

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		server, client := net.Pipe()
		defer client.Close()

		done := make(chan struct{})
		go func() {
			defer close(done)
			e.h.HandleExec(ctx, sshgw.GitExecRequest{
				SessionID: "alice",
				Command:   "git-receive-pack '" + concOwner + "/" + concRepo + ".git'",
				Channel:   &frameChannel{conn: server},
				Transport: server,
			})
		}()

		// Read only the initial ref advertisement up to flush, then stop reading
		// completely so any write to req.Channel blocks on the net.Pipe().
		var advBuf bytes.Buffer
		for !bytes.HasSuffix(advBuf.Bytes(), []byte("0000")) {
			typ, payload, err := readFrame(client)
			if err != nil {
				t.Fatalf("read advertisement frame: %v", err)
			}
			if typ == frameStdout {
				advBuf.Write(payload)
			}
		}

		var push bytes.Buffer
		push.WriteString(testPktLine(fmt.Sprintf("%s %s %s\x00report-status side-band-64k\n", zeroOID, c1, refOK)))
		push.WriteString(testPktLine(fmt.Sprintf("%s %s %s\n", zeroOID, c1, refNG)))
		push.WriteString("0000")
		push.Write(packBytes)

		if err := writeFrame(client, frameStdin, push.Bytes()); err != nil {
			t.Fatalf("write push payload: %v", err)
		}
		if err := writeFrame(client, frameStdinEOF, nil); err != nil {
			t.Fatalf("write stdin EOF: %v", err)
		}

		// Audit entry must appear while the connection is still open and the
		// agent has not read a single byte of report-status.
		deadline := time.Now().Add(5 * time.Second)
		for !strings.Contains(e.logBuf.String(), `"msg":"git_op"`) {
			if time.Now().After(deadline) {
				t.Fatalf("push audit log did not appear while agent stopped reading; logBuf=%q", e.logBuf.String())
			}
			time.Sleep(5 * time.Millisecond)
		}

		select {
		case <-done:
			t.Fatal("HandleExec returned while agent was still open and not reading stdout")
		default:
		}

		beforeDisconnectLog := e.logBuf.String()
		g := collectPushAuditGroup(t, beforeDisconnectLog)
		if g.Main.Result != "rejected_upstream" || g.Main.Reason != "ref_rejected" || g.Main.ExitStatus != 0 || g.Main.Unpack != "ok" {
			t.Fatalf("pre-disconnect audit = %+v, want rejected_upstream/ref_rejected/exit=0/unpack=ok", g.Main)
		}
		if g.Main.RefStatusOKCount != 1 {
			t.Fatalf("ref_status_ok_count = %d, want 1", g.Main.RefStatusOKCount)
		}
		if !slices.Contains(g.AllRefStatus, "ok "+refOK) {
			t.Fatalf("ref_status %v missing ok entry for %s", g.AllRefStatus, refOK)
		}
		foundNG := false
		for _, rs := range g.AllRefStatus {
			if strings.HasPrefix(rs, "ng "+refNG+" ") {
				foundNG = true
			}
		}
		if !foundNG {
			t.Fatalf("ref_status %v missing ng entry for %s", g.AllRefStatus, refNG)
		}
		upRefs := refsOf(t, e.upRepo)
		if upRefs[refOK] != c1 {
			t.Fatalf("expected %s to land upstream, got %q", refOK, upRefs[refOK])
		}
		if _, exists := upRefs[refNG]; exists {
			t.Fatalf("expected %s to be rejected upstream", refNG)
		}

		// Disconnect the agent; HandleExec must exit without altering or
		// duplicating the already-emitted audit entry.
		cancel()
		_ = client.Close()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("HandleExec did not exit after agent disconnect")
		}

		if e.logBuf.String() != beforeDisconnectLog {
			t.Fatalf("audit log changed after disconnect:\nbefore: %s\nafter:  %s", beforeDisconnectLog, e.logBuf.String())
		}
		if all := parseGitOpLogs(t, e.logBuf.String()); len(all) != 1 {
			t.Fatalf("expected 1 git_op entry total, got %d", len(all))
		}
	})

	t.Run("ok_push_logged_while_open_and_unchanged_on_gateway_restart", func(t *testing.T) {
		e := newConcEnv(t, "alice")
		c1 := e.commit(e.mainOID, "stalled reader ok push")
		packBytes := makePack(t, e, c1)
		e.up.setReceiveStderrBanner("remote: banner\n")

		refOK := concRef("alice", "stalled-restart-ok")

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		// Pause endOp between closeAgent() and cancelOp() until handlePush
		// returns, so pushCtx.Err() is guaranteed to be nil when finishRelay
		// checks whether the dropped agent pipe should log git_relay_failed.
		var hookOnce sync.Once
		hookDone := make(chan struct{})
		e.h.beforeCancelOp = func(opDone <-chan struct{}) {
			hookOnce.Do(func() {
				defer close(hookDone)
				select {
				case <-opDone:
				case <-time.After(5 * time.Second):
					t.Error("handlePush did not return after closeAgent while opCtx remained active")
				}
			})
		}

		server, client := net.Pipe()
		defer client.Close()

		done := make(chan struct{})
		go func() {
			defer close(done)
			e.h.HandleExec(ctx, sshgw.GitExecRequest{
				SessionID: "alice",
				Command:   "git-receive-pack '" + concOwner + "/" + concRepo + ".git'",
				Channel:   &frameChannel{conn: server},
				Transport: server,
			})
		}()

		var advBuf bytes.Buffer
		for !bytes.HasSuffix(advBuf.Bytes(), []byte("0000")) {
			typ, payload, err := readFrame(client)
			if err != nil {
				t.Fatalf("read advertisement frame: %v", err)
			}
			if typ == frameStdout {
				advBuf.Write(payload)
			}
		}

		var push bytes.Buffer
		push.WriteString(testPktLine(fmt.Sprintf("%s %s %s\x00report-status side-band-64k\n", zeroOID, c1, refOK)))
		push.WriteString("0000")
		push.Write(packBytes)

		if err := writeFrame(client, frameStdin, push.Bytes()); err != nil {
			t.Fatalf("write push payload: %v", err)
		}
		if err := writeFrame(client, frameStdinEOF, nil); err != nil {
			t.Fatalf("write stdin EOF: %v", err)
		}

		deadline := time.Now().Add(5 * time.Second)
		for !strings.Contains(e.logBuf.String(), `"msg":"git_op"`) {
			if time.Now().After(deadline) {
				t.Fatalf("push audit log did not appear while agent stopped reading; logBuf=%q", e.logBuf.String())
			}
			time.Sleep(5 * time.Millisecond)
		}

		select {
		case <-done:
			t.Fatal("HandleExec returned while agent was still open and not reading stdout")
		default:
		}

		beforeCloseLog := e.logBuf.String()
		g := collectPushAuditGroup(t, beforeCloseLog)
		if g.Main.Result != "ok" || g.Main.ExitStatus != 0 || g.Main.Unpack != "ok" || g.Main.RefStatusOKCount != 1 {
			t.Fatalf("pre-restart audit = %+v, want ok/exit=0/unpack=ok/ok_count=1", g.Main)
		}
		if !slices.Equal(g.AllRefStatus, []string{"ok " + refOK}) {
			t.Fatalf("ref_status = %v, want [ok %s]", g.AllRefStatus, refOK)
		}

		// Simulate Bastion shutdown/restart while the stalled connection is still open.
		if err := e.h.Close(); err != nil {
			t.Fatalf("Handler.Close: %v", err)
		}
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("HandleExec did not exit after Bastion Close")
		}
		// The shutdown callback can finish after Close returns.
		select {
		case <-hookDone:
		case <-time.After(5 * time.Second):
			t.Fatal("beforeCancelOp hook did not finish during Bastion Close")
		}

		if e.logBuf.String() != beforeCloseLog {
			t.Fatalf("audit log changed after Bastion Close:\nbefore: %s\nafter:  %s", beforeCloseLog, e.logBuf.String())
		}
		if all := parseGitOpLogs(t, e.logBuf.String()); len(all) != 1 {
			t.Fatalf("expected 1 git_op entry total, got %d", len(all))
		}
	})

	t.Run("ok_push_logged_while_open_and_unchanged_on_grant_revocation", func(t *testing.T) {
		e := newConcEnv(t, "alice")
		c1 := e.commit(e.mainOID, "stalled reader revoke push")
		packBytes := makePack(t, e, c1)
		e.up.setReceiveStderrBanner("remote: banner\n")

		refOK := concRef("alice", "stalled-revoke-ok")

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		server, client := net.Pipe()
		defer client.Close()

		done := make(chan struct{})
		go func() {
			defer close(done)
			e.h.HandleExec(ctx, sshgw.GitExecRequest{
				SessionID: "alice",
				Command:   "git-receive-pack '" + concOwner + "/" + concRepo + ".git'",
				Channel:   &frameChannel{conn: server},
				Transport: server,
			})
		}()

		var advBuf bytes.Buffer
		for !bytes.HasSuffix(advBuf.Bytes(), []byte("0000")) {
			typ, payload, err := readFrame(client)
			if err != nil {
				t.Fatalf("read advertisement frame: %v", err)
			}
			if typ == frameStdout {
				advBuf.Write(payload)
			}
		}

		var push bytes.Buffer
		push.WriteString(testPktLine(fmt.Sprintf("%s %s %s\x00report-status side-band-64k\n", zeroOID, c1, refOK)))
		push.WriteString("0000")
		push.Write(packBytes)

		if err := writeFrame(client, frameStdin, push.Bytes()); err != nil {
			t.Fatalf("write push payload: %v", err)
		}
		if err := writeFrame(client, frameStdinEOF, nil); err != nil {
			t.Fatalf("write stdin EOF: %v", err)
		}

		deadline := time.Now().Add(5 * time.Second)
		for !strings.Contains(e.logBuf.String(), `"msg":"git_op"`) {
			if time.Now().After(deadline) {
				t.Fatalf("push audit log did not appear while agent stopped reading; logBuf=%q", e.logBuf.String())
			}
			time.Sleep(5 * time.Millisecond)
		}

		select {
		case <-done:
			t.Fatal("HandleExec returned while agent was still open and not reading stdout")
		default:
		}

		beforeRevokeLog := e.logBuf.String()
		g := collectPushAuditGroup(t, beforeRevokeLog)
		if g.Main.Result != "ok" || g.Main.ExitStatus != 0 || g.Main.Unpack != "ok" || g.Main.RefStatusOKCount != 1 {
			t.Fatalf("pre-revoke audit = %+v, want ok/exit=0/unpack=ok/ok_count=1", g.Main)
		}

		// Revoke the grant while the stalled connection is still open: Bastion
		// closes the operation and must leave the recorded git_op audit unchanged.
		e.auth.Revoke("alice")
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("HandleExec did not exit after grant revocation")
		}

		if e.logBuf.String() != beforeRevokeLog {
			t.Fatalf("audit log changed after grant revocation:\nbefore: %s\nafter:  %s", beforeRevokeLog, e.logBuf.String())
		}
		if all := parseGitOpLogs(t, e.logBuf.String()); len(all) != 1 {
			t.Fatalf("expected 1 git_op entry total, got %d", len(all))
		}
	})
}

type countingPushChannel struct {
	stdin  io.Reader
	readN  atomic.Int64
	mu     sync.Mutex
	stdout bytes.Buffer
	stderr bytes.Buffer
	exit   int
	closed atomic.Bool
}

func (c *countingPushChannel) Read(p []byte) (int, error) {
	if c.closed.Load() {
		return 0, io.EOF
	}
	n, err := c.stdin.Read(p)
	c.readN.Add(int64(n))
	return n, err
}

func (c *countingPushChannel) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.stdout.Write(p)
}

type countingChannelStderr struct{ c *countingPushChannel }

func (countingChannelStderr) Read([]byte) (int, error) { return 0, io.EOF }
func (s countingChannelStderr) Write(p []byte) (int, error) {
	s.c.mu.Lock()
	defer s.c.mu.Unlock()
	return s.c.stderr.Write(p)
}

func (c *countingPushChannel) Stderr() io.ReadWriter { return countingChannelStderr{c} }
func (c *countingPushChannel) CloseWrite() error     { return nil }
func (c *countingPushChannel) Close() error {
	c.closed.Store(true)
	return nil
}

func (c *countingPushChannel) SendRequest(name string, _ bool, payload []byte) (bool, error) {
	if name == "exit-status" && len(payload) == 4 {
		c.mu.Lock()
		c.exit = int(binary.BigEndian.Uint32(payload))
		c.mu.Unlock()
		return true, nil
	}
	return false, nil
}

// TestPushCommandListByteCap verifies that the receive-pack command list plus
// push options cap allows exact-at-cap pushes with unbounded packs, refuses
// cap+1 pushes with a typed audit reason and client error, and stops reading
// without draining oversized input.
func TestPushCommandListByteCap(t *testing.T) {
	makePack := func(t *testing.T, e *concEnv, oid string) []byte {
		t.Helper()
		packCmd := exec.Command("git", "pack-objects", "--revs", "--stdout", "--quiet")
		packCmd.Dir = e.local
		packCmd.Env = concGitEnv()
		packCmd.Stdin = strings.NewReader(oid + "\n^" + e.mainOID + "\n")
		out, err := packCmd.Output()
		if err != nil {
			t.Fatalf("git pack-objects: %v", err)
		}
		return out
	}

	t.Run("exact_at_cap_forwards_and_streams_pack_larger_than_cap", func(t *testing.T) {
		e := newConcEnv(t, "alice")

		// Build a commit with a 64 KiB incompressible blob so the pack is orders
		// of magnitude larger than the overridden command-list cap.
		raw := make([]byte, 64*1024)
		if _, err := rand.Read(raw); err != nil {
			t.Fatal(err)
		}
		blobFile := filepath.Join(t.TempDir(), "pack-blob.bin")
		if err := os.WriteFile(blobFile, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		blobOID := concGitMust(t, e.local, "hash-object", "-w", blobFile)
		treeOID := concGitMustWithStdin(t, e.local, fmt.Sprintf("100644 blob %s\tbig.bin\n", blobOID), "mktree")
		commitOID := concGitMust(t, e.local, "commit-tree", treeOID, "-p", e.mainOID, "-m", "exact-at-cap push with large pack")
		packBytes := makePack(t, e, commitOID)

		ref := concRef("alice", "exact-cap")
		cmdSection := testPktLine(fmt.Sprintf("%s %s %s\x00report-status push-options\n", zeroOID, commitOID, ref)) +
			"0000" +
			testPktLine("ci.skip\n") +
			"0000"
		if len(packBytes) <= len(cmdSection)*10 {
			t.Fatalf("expected pack (%d bytes) much larger than command section (%d bytes)", len(packBytes), len(cmdSection))
		}

		e.h.maxPushCommandBytes = len(cmdSection)
		ch := &countingPushChannel{
			stdin: bytes.NewReader(append([]byte(cmdSection), packBytes...)),
			exit:  -1,
		}
		e.h.HandleExec(t.Context(), sshgw.GitExecRequest{
			SessionID: "alice",
			Command:   "git-receive-pack '" + concOwner + "/" + concRepo + ".git'",
			Channel:   ch,
		})

		if ch.exit != 0 {
			t.Fatalf("exact-at-cap push exit = %d, want 0 (stderr=%q stdout=%q)", ch.exit, ch.stderr.String(), ch.stdout.String())
		}
		if got := refsOf(t, e.upRepo)[ref]; got != commitOID {
			t.Fatalf("upstream %s = %q, want %s", ref, got, commitOID)
		}
		rec := lastPushLog(t, e.logBuf.String())
		if rec.Result != "ok" || rec.ExitStatus != 0 {
			t.Fatalf("exact-at-cap audit log = %+v, want ok/0", rec)
		}
	})

	t.Run("cap_plus_one_refused_without_draining_stream", func(t *testing.T) {
		e := newConcEnv(t, "alice")
		c1 := e.commit(e.mainOID, "oversized command list")
		beforeRefs := refsOf(t, e.upRepo)
		beforeLog := len(e.upstreamPushLog())

		ref := concRef("alice", "cap-plus-one")
		cmdSection := testPktLine(fmt.Sprintf("%s %s %s\x00report-status push-options\n", zeroOID, c1, ref)) +
			"0000" +
			testPktLine("ci.skip\n") +
			"0000"
		// Follow with 4 MiB of extra data to prove HandleExec does not drain past cap+1.
		hugeTail := bytes.Repeat([]byte("A"), 4<<20)
		limit := len(cmdSection) - 1
		e.h.maxPushCommandBytes = limit

		ch := &countingPushChannel{
			stdin: bytes.NewReader(append([]byte(cmdSection), hugeTail...)),
			exit:  -1,
		}
		e.h.HandleExec(t.Context(), sshgw.GitExecRequest{
			SessionID: "alice",
			Command:   "git-receive-pack '" + concOwner + "/" + concRepo + ".git'",
			Channel:   ch,
		})

		if ch.exit != 1 {
			t.Fatalf("over-cap push exit = %d, want 1", ch.exit)
		}
		if !strings.Contains(ch.stderr.String(), "Bastion: push command list exceeds size limit") {
			t.Fatalf("over-cap stderr = %q, want size-limit refusal", ch.stderr.String())
		}
		if readN := ch.readN.Load(); readN > int64(limit+1) {
			t.Fatalf("handler read %d bytes from channel, exceeds cap+1 (%d)", readN, limit+1)
		}
		if got := len(e.upstreamPushLog()); got != beforeLog {
			t.Fatalf("over-cap push reached upstream: log len %d, want %d", got, beforeLog)
		}
		if after := refsOf(t, e.upRepo); fmt.Sprint(after) != fmt.Sprint(beforeRefs) {
			t.Fatalf("upstream refs changed: got %v, want %v", after, beforeRefs)
		}
		rec := lastPushLog(t, e.logBuf.String())
		if rec.Result != "rejected" || rec.Reason != PushReasonCommandListTooLarge || rec.ExitStatus != 1 {
			t.Fatalf("over-cap audit log = %+v, want rejected/%s/1", rec, PushReasonCommandListTooLarge)
		}
	})

	t.Run("real_git_push_over_cap_reports_error_to_client", func(t *testing.T) {
		e := newConcEnv(t, "alice")
		env := e.clientEnv("alice")
		c1 := e.commit(e.mainOID, "real git over cap")
		ref := concRef("alice", "git-over-cap")
		beforeRefs := refsOf(t, e.upRepo)
		beforeLog := len(e.upstreamPushLog())

		// Cap small enough that one ref + a large push option exceeds it.
		e.h.maxPushCommandBytes = 300
		out, err := concGit(e.local, env, "push", "-o", "pad="+strings.Repeat("x", 300), e.url(), c1+":"+ref)
		if err == nil {
			t.Fatalf("expected oversized git push to fail, got success:\n%s", out)
		}
		if !strings.Contains(out, "Bastion: push command list exceeds size limit") {
			t.Fatalf("git push output missing Bastion size limit message:\n%s", out)
		}
		if got := len(e.upstreamPushLog()); got != beforeLog {
			t.Fatalf("oversized git push reached upstream: log len %d, want %d", got, beforeLog)
		}
		if after := refsOf(t, e.upRepo); fmt.Sprint(after) != fmt.Sprint(beforeRefs) {
			t.Fatalf("upstream refs changed: got %v, want %v", after, beforeRefs)
		}
		e.assertHandlersReturned()
		rec := lastPushLog(t, e.logBuf.String())
		if rec.Result != "rejected" || rec.Reason != PushReasonCommandListTooLarge || rec.ExitStatus != 1 {
			t.Fatalf("real git over-cap audit log = %+v, want rejected/%s/1", rec, PushReasonCommandListTooLarge)
		}
	})
}

type gatedWriter struct {
	mu      sync.Mutex
	buf     bytes.Buffer
	blocked chan struct{}
	release chan struct{}
	once    sync.Once
	failErr error
}

func (g *gatedWriter) Write(p []byte) (int, error) {
	g.once.Do(func() { close(g.blocked) })
	<-g.release
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.failErr != nil {
		return 0, g.failErr
	}
	return g.buf.Write(p)
}

func TestAsyncRelayBackpressureWhenClientStopsReading(t *testing.T) {
	t.Run("pauses_upstream_reads_and_resumes_cleanly", func(t *testing.T) {
		const (
			limit = 4096
			total = 256 * 1024
		)
		payload := bytes.Repeat([]byte("progress-line-0123456789abcdef\n"), total/31+1)[:total]

		pr, pw := io.Pipe()
		var srcWritten atomic.Int64
		writerDone := make(chan error, 1)
		go func() {
			defer pw.Close()
			for off := 0; off < len(payload); {
				end := min(off+1024, len(payload))
				n, err := pw.Write(payload[off:end])
				srcWritten.Add(int64(n))
				if err != nil {
					writerDone <- err
					return
				}
				off += n
			}
			writerDone <- nil
		}()

		dst := &gatedWriter{
			blocked: make(chan struct{}),
			release: make(chan struct{}),
		}
		var tapBuf bytes.Buffer
		relay := startAsyncRelayWithLimit(dst, pr, &tapBuf, limit, nil)

		// Wait until dst is blocked in its first Write (client stopped reading).
		select {
		case <-dst.blocked:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for dst.Write to block")
		}

		// Wait briefly for the reader goroutine to fill its bounded queue and
		// stall on backpressure.
		time.Sleep(50 * time.Millisecond)

		// At most one in-flight chunk in dst.Write plus maxQueued bytes queued
		// (plus one 1024-byte pipe write in progress) may have been read.
		if got := srcWritten.Load(); got > int64(2*limit+1024) {
			close(dst.release)
			t.Fatalf("upstream advanced to %d bytes while client stopped reading, want <= %d (limit=%d)", got, 2*limit+1024, limit)
		}
		select {
		case <-relay.readDone:
			close(dst.release)
			t.Fatal("relay finished reading full upstream stream while client stopped reading")
		default:
		}

		// Resume client reads; full payload must arrive intact on both dst and tap.
		close(dst.release)
		select {
		case <-relay.deliverDone:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for relay delivery after client resumed reading")
		}
		select {
		case <-relay.readDone:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for relay readDone")
		}
		if err := <-writerDone; err != nil {
			t.Fatalf("upstream writer err: %v", err)
		}
		if !relay.readClean.Load() {
			t.Fatal("expected readClean=true")
		}
		if !bytes.Equal(dst.buf.Bytes(), payload) {
			t.Fatalf("dst received %d bytes, want %d matching payload", dst.buf.Len(), len(payload))
		}
		if !bytes.Equal(tapBuf.Bytes(), payload) {
			t.Fatalf("tap received %d bytes, want %d matching payload", tapBuf.Len(), len(payload))
		}
	})

	t.Run("client_disconnect_unblocks_backpressured_reader", func(t *testing.T) {
		const (
			limit = 4096
			total = 128 * 1024
		)
		payload := bytes.Repeat([]byte("z"), total)

		pr, pw := io.Pipe()
		var srcWritten atomic.Int64
		writerDone := make(chan error, 1)
		go func() {
			defer pw.Close()
			for off := 0; off < len(payload); {
				end := min(off+1024, len(payload))
				n, err := pw.Write(payload[off:end])
				srcWritten.Add(int64(n))
				if err != nil {
					writerDone <- err
					return
				}
				off += n
			}
			writerDone <- nil
		}()

		dst := &gatedWriter{
			blocked: make(chan struct{}),
			release: make(chan struct{}),
			failErr: io.ErrClosedPipe,
		}
		var tapBuf bytes.Buffer
		relay := startAsyncRelayWithLimit(dst, pr, &tapBuf, limit, nil)

		select {
		case <-dst.blocked:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for dst.Write to block")
		}
		time.Sleep(50 * time.Millisecond)

		if got := srcWritten.Load(); got > int64(2*limit+1024) {
			close(dst.release)
			t.Fatalf("upstream advanced to %d bytes while client stopped reading, want <= %d", got, 2*limit+1024)
		}

		// Simulate client disconnect: dst.Write returns an error, which must
		// wake the backpressured reader so it drains upstream into tap and exits.
		close(dst.release)
		select {
		case <-relay.deliverDone:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for deliverDone after disconnect")
		}
		select {
		case <-relay.readDone:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for readDone after disconnect")
		}
		if err := <-writerDone; err != nil {
			t.Fatalf("upstream writer err: %v", err)
		}
		if !bytes.Equal(tapBuf.Bytes(), payload) {
			t.Fatalf("tap received %d bytes, want %d", tapBuf.Len(), len(payload))
		}
	})

	t.Run("push_backpressures_large_progress_until_client_reads", func(t *testing.T) {
		e := newConcEnv(t, "alice")
		c1 := e.commit(e.mainOID, "backpressure push")
		packCmd := exec.Command("git", "pack-objects", "--revs", "--stdout", "--quiet")
		packCmd.Dir = e.local
		packCmd.Env = concGitEnv()
		packCmd.Stdin = strings.NewReader(c1 + "\n^" + e.mainOID + "\n")
		packBytes, err := packCmd.Output()
		if err != nil {
			t.Fatalf("git pack-objects: %v", err)
		}

		refOK := concRef("alice", "backpressure-ok")
		hookDoneFile := filepath.Join(t.TempDir(), "hook-done")
		// Emit ~4 MiB (exceeding asyncRelayMaxQueuedBytes plus the 2 MiB SSH
		// channel window and OS pipe buffers) of hook output, then touch
		// hookDoneFile so the test observes backpressure stalling the hook
		// while the client stops reading.
		updateHook := fmt.Sprintf("#!/bin/sh\ndd if=/dev/zero bs=1024 count=4096 2>/dev/null | tr '\\0' 'p'\ntouch %q\nexit 0\n", hookDoneFile)
		if err := os.WriteFile(filepath.Join(e.upRepo, "hooks", "update"), []byte(updateHook), 0o755); err != nil {
			t.Fatal(err)
		}

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		server, client := net.Pipe()
		defer client.Close()

		done := make(chan struct{})
		go func() {
			defer close(done)
			e.h.HandleExec(ctx, sshgw.GitExecRequest{
				SessionID: "alice",
				Command:   "git-receive-pack '" + concOwner + "/" + concRepo + ".git'",
				Channel:   &frameChannel{conn: server},
				Transport: server,
			})
		}()

		// Read only the initial ref advertisement up to flush, then stop reading.
		var advBuf bytes.Buffer
		for !bytes.HasSuffix(advBuf.Bytes(), []byte("0000")) {
			typ, payload, err := readFrame(client)
			if err != nil {
				t.Fatalf("read advertisement frame: %v", err)
			}
			if typ == frameStdout {
				advBuf.Write(payload)
			}
		}

		var push bytes.Buffer
		push.WriteString(testPktLine(fmt.Sprintf("%s %s %s\x00report-status side-band-64k\n", zeroOID, c1, refOK)))
		push.WriteString("0000")
		push.Write(packBytes)
		if err := writeFrame(client, frameStdin, push.Bytes()); err != nil {
			t.Fatalf("write push payload: %v", err)
		}
		if err := writeFrame(client, frameStdinEOF, nil); err != nil {
			t.Fatalf("write stdin EOF: %v", err)
		}

		// Give git-receive-pack and its update hook time to run into backpressure.
		time.Sleep(300 * time.Millisecond)
		if _, err := os.Stat(hookDoneFile); err == nil {
			t.Fatal("upstream hook finished writing 4 MiB while client stopped reading (expected backpressure)")
		}

		// Resume reading from client: all progress and report-status must drain
		// cleanly and the push must succeed.
		var outBytes int
		var exitStatus uint32 = 99
		for {
			typ, payload, err := readFrame(client)
			if err != nil {
				break
			}
			if typ == frameStdout {
				outBytes += len(payload)
			}
			if typ == frameExit && len(payload) == 4 {
				exitStatus = uint32(payload[0])<<24 | uint32(payload[1])<<16 | uint32(payload[2])<<8 | uint32(payload[3])
			}
		}
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("HandleExec did not finish after client resumed reading")
		}
		if exitStatus != 0 {
			t.Fatalf("push exit status = %d, want 0", exitStatus)
		}
		if outBytes < 4*1024*1024 {
			t.Fatalf("client received %d stdout bytes, want >= %d", outBytes, 4*1024*1024)
		}
		if _, err := os.Stat(hookDoneFile); err != nil {
			t.Fatalf("expected hook to complete after client resumed reading: %v", err)
		}
		rec := lastPushLog(t, e.logBuf.String())
		if rec.Result != "ok" || rec.ExitStatus != 0 {
			t.Fatalf("push audit log = %+v, want ok/0", rec)
		}
	})
}
