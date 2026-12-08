//go:build unix

package gitgw

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

func pktLine(s string) string {
	return fmt.Sprintf("%04x%s", len(s)+4, s)
}

func runRawUploadPack(t *testing.T, h *Handler, sessionID, gitProtocol, stdinPayload string) (stdout, stderr []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	server, client := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.HandleExec(ctx, sshgw.GitExecRequest{
			SessionID:   sessionID,
			Command:     "git-upload-pack '" + concOwner + "/" + concRepo + ".git'",
			GitProtocol: gitProtocol,
			Channel:     &frameChannel{conn: server},
		})
	}()

	var outBuf, errBuf bytes.Buffer
	readDone := make(chan struct{})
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
			case frameStderr:
				errBuf.Write(payload)
			}
		}
	}()

	if stdinPayload != "" {
		if err := writeFrame(client, frameStdin, []byte(stdinPayload)); err != nil && err != io.EOF {
			t.Fatalf("write stdin frame: %v", err)
		}
	}
	_ = writeFrame(client, frameStdinEOF, nil)
	<-done
	_ = client.Close()
	<-readDone
	return outBuf.Bytes(), errBuf.Bytes()
}

// extractPackFromUploadPack extracts any PACK stream from a git-upload-pack
// stdout stream (handling both sideband channel 1 packets and unframed PACK
// bytes after a pkt-line NAK/ACK).
func extractPackFromUploadPack(raw []byte) []byte {
	var sidebandPack bytes.Buffer
	pos := 0
	for pos+4 <= len(raw) {
		if bytes.HasPrefix(raw[pos:], []byte("PACK")) {
			return raw[pos:]
		}
		n, err := strconv.ParseInt(string(raw[pos:pos+4]), 16, 32)
		if err != nil {
			break
		}
		pos += 4
		if n == 0 || n == 1 || n == 2 {
			continue
		}
		pktLen := int(n) - 4
		if pktLen < 0 || pos+pktLen > len(raw) {
			break
		}
		payload := raw[pos : pos+pktLen]
		pos += pktLen
		if len(payload) > 1 && payload[0] == 1 {
			sidebandPack.Write(payload[1:])
		}
	}
	if sidebandPack.Len() > 0 {
		return sidebandPack.Bytes()
	}
	if idx := bytes.Index(raw, []byte("PACK")); idx >= 0 {
		return raw[idx:]
	}
	return nil
}

// unpackUploadPackAndAssertAbsent unpacks any packfile contained in rawStdout
// into a fresh bare repository and asserts none of forbiddenOIDs exist in the
// unpacked object database or raw protocol text.
func unpackUploadPackAndAssertAbsent(t *testing.T, label string, rawStdout []byte, forbiddenOIDs ...string) {
	t.Helper()
	for _, oid := range forbiddenOIDs {
		if bytes.Contains(rawStdout, []byte(oid)) {
			t.Fatalf("%s: raw upload-pack output referenced forbidden OID %s", label, oid)
		}
	}
	packBytes := extractPackFromUploadPack(rawStdout)
	if len(packBytes) == 0 {
		return
	}
	unpackRepo := filepath.Join(t.TempDir(), "unpacked.git")
	concGitMust(t, "", "init", "--quiet", "--bare", unpackRepo)
	cmd := exec.CommandContext(t.Context(), "git", "-C", unpackRepo, "unpack-objects")
	cmd.Stdin = bytes.NewReader(packBytes)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s: unpack returned packfile: %v\n%s", label, err, string(out))
	}
	for _, oid := range forbiddenOIDs {
		if _, err := concGit(unpackRepo, nil, "cat-file", "-e", oid); err == nil {
			t.Fatalf("%s: unpacked packfile contained forbidden object %s", label, oid)
		}
	}
}

func assertObjectsUnreachable(t *testing.T, e *concEnv, h *Handler, env []string, mainOID, deletedRef string, forbiddenOIDs ...string) {
	t.Helper()

	// Trigger a refresh on the target handler first, then verify the mirror ODB
	// itself does not hold any forbidden object.
	_, _ = runRawUploadPack(t, h, "alice", "version=2", "0000")
	mp := h.mirrorPath(githubrepo.ID(concOwner + "/" + concRepo))
	for _, oid := range forbiddenOIDs {
		if _, err := concGit(mp, nil, "cat-file", "-e", oid); err == nil {
			t.Fatalf("mirror still holds unreachable object %s", oid)
		}
	}

	for _, proto := range []string{"0", "1", "2"} {
		t.Run("unreachable_proto_"+proto, func(t *testing.T) {
			probeDir := filepath.Join(t.TempDir(), "probe-v"+proto)
			concGitMust(t, "", "init", "--quiet", "-b", "main", probeDir)
			concGitMust(t, probeDir, "remote", "add", "origin", e.url())

			// (a) Fetch-by-ID for every forbidden object must fail.
			for _, oid := range forbiddenOIDs {
				if out, err := concGit(probeDir, env, "-c", "protocol.version="+proto, "fetch", "origin", oid); err == nil {
					t.Fatalf("proto %s fetched unreachable object %s by ID:\n%s", proto, oid, out)
				}
				if _, err := concGit(probeDir, nil, "cat-file", "-e", oid); err == nil {
					t.Fatalf("proto %s leaked unreachable object %s into client repo", proto, oid)
				}
			}

			// (b) Ref fetch / want-ref for deletedRef (if any) must fail.
			if deletedRef != "" {
				if out, err := concGit(probeDir, env, "-c", "protocol.version="+proto, "fetch", "origin", deletedRef); err == nil {
					t.Fatalf("proto %s fetched deleted ref %s:\n%s", proto, deletedRef, out)
				}
				if proto == "2" {
					wantRefPayload := pktLine("command=fetch\n") + "0001" +
						pktLine("want-ref "+deletedRef+"\n") +
						pktLine("done\n") + "0000" + "0000"
					wrOut, _ := runRawUploadPack(t, h, "alice", "version=2", wantRefPayload)
					unpackUploadPackAndAssertAbsent(t, "proto 2 want-ref "+deletedRef, wrOut, forbiddenOIDs...)
				}
			}

			// (c) Shallow/deepen negotiation supplying each forbidden OID must not
			// return any forbidden object even inside a compressed packfile.
			var gitProtoEnv string
			switch proto {
			case "1":
				gitProtoEnv = "version=1"
			case "2":
				gitProtoEnv = "version=2"
			}
			for _, targetOID := range forbiddenOIDs {
				var payload string
				if proto == "2" {
					payload = pktLine("command=fetch\n") + "0001" +
						pktLine("want "+mainOID+"\n") +
						pktLine("shallow "+targetOID+"\n") +
						pktLine("deepen 1\n") +
						pktLine("done\n") + "0000" + "0000"
				} else {
					payload = pktLine("want "+mainOID+"\n") +
						pktLine("shallow "+targetOID+"\n") +
						pktLine("deepen 1\n") +
						"0000" +
						pktLine("done\n")
				}
				shOut, _ := runRawUploadPack(t, h, "alice", gitProtoEnv, payload)
				unpackUploadPackAndAssertAbsent(t, "proto "+proto+" shallow/deepen "+targetOID, shOut, forbiddenOIDs...)
			}

			// Normal fetch of main still succeeds on this protocol.
			if out, err := concGit(probeDir, env, "-c", "protocol.version="+proto, "fetch", "origin", "refs/heads/main"); err != nil {
				t.Fatalf("proto %s normal fetch of main failed: %v\n%s", proto, err, out)
			}
		})
	}
}

func TestGitMirrorPartialCloneAndReachabilityAcrossProtocols(t *testing.T) {
	e := newConcEnv(t, "alice")
	// Use GIT_SSH_VARIANT=ssh so Git relays GIT_PROTOCOL=version=2 when requested.
	env := append(e.clientEnv("alice"), "GIT_SSH_VARIANT=ssh")

	// Commit a known file on main and a separate secret file on refs/heads/ephemeral.
	seedWork := filepath.Join(t.TempDir(), "seed-work")
	concGitMust(t, "", "clone", "--quiet", e.upRepo, seedWork)
	concGitMust(t, seedWork, "config", "user.name", "Owner")
	concGitMust(t, seedWork, "config", "user.email", "owner@example.com")
	if err := os.WriteFile(filepath.Join(seedWork, "seed.txt"), []byte("seed content\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	concGitMust(t, seedWork, "add", "seed.txt")
	concGitMust(t, seedWork, "commit", "-m", "add seed file")
	mainOID := strings.TrimSpace(concGitMust(t, seedWork, "rev-parse", "HEAD"))
	seedBlobOID := strings.TrimSpace(concGitMust(t, seedWork, "rev-parse", "HEAD:seed.txt"))
	concGitMust(t, seedWork, "push", "--quiet", e.upRepo, "HEAD:refs/heads/main")

	concGitMust(t, seedWork, "checkout", "-b", "ephemeral")
	if err := os.WriteFile(filepath.Join(seedWork, "secret.txt"), []byte("ephemeral-top-secret-payload-9f8e7d\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	concGitMust(t, seedWork, "add", "secret.txt")
	concGitMust(t, seedWork, "commit", "-m", "ephemeral secret commit")
	ephemeralCommit := strings.TrimSpace(concGitMust(t, seedWork, "rev-parse", "HEAD"))
	ephemeralBlob := strings.TrimSpace(concGitMust(t, seedWork, "rev-parse", "HEAD:secret.txt"))
	concGitMust(t, seedWork, "push", "--quiet", e.upRepo, "HEAD:refs/heads/ephemeral")

	// Confirm the mirror populates refs/heads/ephemeral before deletion.
	if ls, err := concGit("", env, "-c", "protocol.version=2", "ls-remote", e.url(), "refs/heads/ephemeral"); err != nil || !strings.Contains(ls, ephemeralCommit) {
		t.Fatalf("expected mirror to see ephemeral ref %s before deletion: err=%v out=%q", ephemeralCommit, err, ls)
	}

	// 1. Partial clone (--filter=blob:none --no-checkout) + lazy file read across protocols 0, 1, and 2.
	for _, proto := range []string{"0", "1", "2"} {
		t.Run("partial_clone_proto_"+proto, func(t *testing.T) {
			cloneDir := filepath.Join(t.TempDir(), "clone-v"+proto)
			out, err := concGit("", env, "-c", "protocol.version="+proto, "clone", "--filter=blob:none", "--no-checkout", e.url(), cloneDir)
			if err != nil {
				t.Fatalf("proto %s clone --filter=blob:none failed: %v\n%s", proto, err, out)
			}
			if proto == "2" {
				if promisor := strings.TrimSpace(concGitMust(t, cloneDir, "config", "--get", "remote.origin.promisor")); promisor != "true" {
					t.Fatalf("proto 2 partial clone did not set remote.origin.promisor=true (got %q)", promisor)
				}
				missing := concGitMust(t, cloneDir, "rev-list", "--objects", "--missing=print", "HEAD")
				if !strings.Contains(missing, "?"+seedBlobOID) {
					t.Fatalf("proto 2 partial clone unexpectedly materialized blob %s upfront:\n%s", seedBlobOID, missing)
				}
			} else {
				if !strings.Contains(out, "filtering not recognized by server, ignoring") {
					t.Fatalf("proto %s clone did not report clear v2-only filter fallback:\n%s", proto, out)
				}
			}
			got, err := concGit(cloneDir, env, "-c", "protocol.version="+proto, "show", "HEAD:seed.txt")
			if err != nil || got != "seed content\n" {
				t.Fatalf("proto %s show HEAD:seed.txt: err=%v out=%q", proto, err, got)
			}
		})
	}

	// Protocol v2 --filter=tree:0 + lazy checkout also works.
	treeDir := filepath.Join(t.TempDir(), "tree0")
	if out, err := concGit("", env, "-c", "protocol.version=2", "clone", "--filter=tree:0", "--no-checkout", e.url(), treeDir); err != nil {
		t.Fatalf("v2 clone --filter=tree:0 failed: %v\n%s", err, out)
	}
	if got, err := concGit(treeDir, env, "-c", "protocol.version=2", "show", "HEAD:seed.txt"); err != nil || got != "seed content\n" {
		t.Fatalf("v2 tree:0 lazy show HEAD:seed.txt: err=%v out=%q", err, got)
	}

	// Advertised v2 capabilities must NOT include object-info, and sparse:oid filter must be rejected.
	v2Banner, _ := runRawUploadPack(t, e.h, "alice", "version=2", "0000")
	if strings.Contains(string(v2Banner), "object-info") {
		t.Fatalf("protocol v2 advertised object-info capability:\n%s", string(v2Banner))
	}
	sparseDir := filepath.Join(t.TempDir(), "sparse-oid")
	if out, err := concGit("", env, "-c", "protocol.version=2", "clone", "--filter=sparse:oid="+seedBlobOID, "--no-checkout", e.url(), sparseDir); err == nil {
		t.Fatalf("disallowed sparse:oid filter unexpectedly succeeded:\n%s", out)
	}

	// 2. Repack the mirror so ephemeralCommit and ephemeralBlob live inside a
	// packfile (not loose), then delete refs/heads/ephemeral upstream; mirror
	// refresh must scrub packed unreachable objects so they are unextractable
	// via fetch-by-id, shallow/deepen, and want-ref on protocols 0, 1, and 2.
	mp := e.h.mirrorPath(githubrepo.ID(concOwner + "/" + concRepo))
	concGitMust(t, mp, "repack", "-a", "-d", "-q")
	concGitMust(t, e.upRepo, "update-ref", "-d", "refs/heads/ephemeral")
	assertObjectsUnreachable(t, e, e.h, env, mainOID, "refs/heads/ephemeral", ephemeralCommit, ephemeralBlob)
}

func TestGitMirrorReplacedAnnotatedTagPruned(t *testing.T) {
	e := newConcEnv(t, "alice")
	env := append(e.clientEnv("alice"), "GIT_SSH_VARIANT=ssh")

	work := filepath.Join(t.TempDir(), "work")
	concGitMust(t, "", "clone", "--quiet", e.upRepo, work)
	concGitMust(t, work, "config", "user.name", "Owner")
	concGitMust(t, work, "config", "user.email", "owner@example.com")
	mainOID := strings.TrimSpace(concGitMust(t, work, "rev-parse", "HEAD"))

	// Create annotated tag v1 pointing to main with a secret message, push, and mirror it.
	concGitMust(t, work, "tag", "-a", "v1", "-m", "secret annotated tag payload")
	oldTagOID := strings.TrimSpace(concGitMust(t, work, "rev-parse", "refs/tags/v1"))
	concGitMust(t, work, "push", "--quiet", e.upRepo, "refs/tags/v1:refs/tags/v1")

	if ls, err := concGit("", env, "-c", "protocol.version=2", "ls-remote", e.url(), "refs/tags/v1"); err != nil || !strings.Contains(ls, oldTagOID) {
		t.Fatalf("mirror did not fetch initial annotated tag %s: err=%v out=%q", oldTagOID, err, ls)
	}

	// Replace v1 upstream with a second annotated tag pointing to the EXACT SAME commit.
	concGitMust(t, work, "tag", "-f", "-a", "v1", "-m", "public replacement tag message")
	newTagOID := strings.TrimSpace(concGitMust(t, work, "rev-parse", "refs/tags/v1"))
	if newTagOID == oldTagOID {
		t.Fatal("replacement annotated tag unexpectedly had the same OID")
	}
	concGitMust(t, work, "push", "--force", "--quiet", e.upRepo, "refs/tags/v1:refs/tags/v1")

	// The replaced annotated tag object must be pruned and unextractable on 0/1/2,
	// while the replacement tag remains fetchable.
	assertObjectsUnreachable(t, e, e.h, env, mainOID, "", oldTagOID)
	if ls, err := concGit("", env, "-c", "protocol.version=2", "ls-remote", e.url(), "refs/tags/v1"); err != nil || !strings.Contains(ls, newTagOID) {
		t.Fatalf("mirror did not advertise replacement tag %s: err=%v out=%q", newTagOID, err, ls)
	}
}

func TestGitMirrorInterruptedRefreshPersistsDirtyMarkerAndPrunes(t *testing.T) {
	e := newConcEnv(t, "alice")
	env := append(e.clientEnv("alice"), "GIT_SSH_VARIANT=ssh")
	repoID := githubrepo.ID(concOwner + "/" + concRepo)

	// Seed an ephemeral branch and mirror it.
	work := filepath.Join(t.TempDir(), "work")
	concGitMust(t, "", "clone", "--quiet", e.upRepo, work)
	concGitMust(t, work, "config", "user.name", "Owner")
	concGitMust(t, work, "config", "user.email", "owner@example.com")
	mainOID := strings.TrimSpace(concGitMust(t, work, "rev-parse", "HEAD"))
	concGitMust(t, work, "checkout", "-b", "ephemeral")
	if err := os.WriteFile(filepath.Join(work, "interrupted.txt"), []byte("interrupted-refresh-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	concGitMust(t, work, "add", "interrupted.txt")
	concGitMust(t, work, "commit", "-m", "ephemeral commit")
	ephCommit := strings.TrimSpace(concGitMust(t, work, "rev-parse", "HEAD"))
	ephBlob := strings.TrimSpace(concGitMust(t, work, "rev-parse", "HEAD:interrupted.txt"))
	concGitMust(t, work, "push", "--quiet", e.upRepo, "HEAD:refs/heads/ephemeral")

	if ls, err := concGit("", env, "-c", "protocol.version=2", "ls-remote", e.url(), "refs/heads/ephemeral"); err != nil || !strings.Contains(ls, ephCommit) {
		t.Fatalf("mirror did not populate ephemeral ref: err=%v out=%q", err, ls)
	}

	// Simulate an interrupted refresh: delete the ref upstream, mark the mirror
	// dirty before mutating (as ensureAndRefreshMirrorLocked does), run the
	// upstream fetch so the ref disappears from the mirror, and stop BEFORE
	// pruning (as if canceled or crashed between fetch and prune).
	concGitMust(t, e.upRepo, "update-ref", "-d", "refs/heads/ephemeral")
	entry := e.h.repoEntry(repoID)
	mp := e.h.mirrorPath(repoID)
	entry.mu.Lock()
	if err := e.h.markMirrorDirtyLocked(repoID, entry); err != nil {
		entry.mu.Unlock()
		t.Fatalf("markMirrorDirtyLocked: %v", err)
	}
	if _, err := e.h.refreshDirFromUpstream(t.Context(), mp, concOwner, concRepo); err != nil {
		entry.mu.Unlock()
		t.Fatalf("refreshDirFromUpstream: %v", err)
	}
	entry.mu.Unlock()

	// Confirm the dirty marker is persisted on disk and the unreachable objects
	// are still present in the mirror before the next refresh.
	if _, err := os.Stat(e.h.dirtyMarkerPath(repoID)); err != nil {
		t.Fatalf("expected persistent dirty marker on disk: %v", err)
	}
	if _, err := concGit(mp, nil, "cat-file", "-e", ephCommit); err != nil {
		t.Fatalf("expected unpruned commit %s before recovery refresh: %v", ephCommit, err)
	}

	// Even though the next refresh sees identical before/after refs, the persisted
	// dirty marker must force pruning before serving any fetch, clear the marker,
	// and make both objects unextractable on protocols 0, 1, and 2.
	assertObjectsUnreachable(t, e, e.h, env, mainOID, "refs/heads/ephemeral", ephCommit, ephBlob)
	if _, err := os.Stat(e.h.dirtyMarkerPath(repoID)); !os.IsNotExist(err) {
		t.Fatalf("dirty marker was not cleared after successful prune: %v", err)
	}
}

func TestGitMirrorForcePushAndReceivePackPrune(t *testing.T) {
	e := newConcEnvWithPushPolicy(t, githubpolicy.PushPolicy{ForceOwnPrefix: true}, "alice")
	env := append(e.clientEnv("alice"), "GIT_SSH_VARIANT=ssh")
	repoID := githubrepo.ID(concOwner + "/" + concRepo)

	work := filepath.Join(t.TempDir(), "work")
	concGitMust(t, "", "clone", "--quiet", e.upRepo, work)
	concGitMust(t, work, "config", "user.name", "Alice")
	concGitMust(t, work, "config", "user.email", "alice@example.com")
	concGitMust(t, work, "remote", "set-url", "origin", e.url())
	mainOID := strings.TrimSpace(concGitMust(t, work, "rev-parse", "HEAD"))

	branch := concRef("alice", "force-prune")
	concGitMust(t, work, "checkout", "-b", "force-prune")
	if err := os.WriteFile(filepath.Join(work, "secret.txt"), []byte("replaced-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	concGitMust(t, work, "add", "secret.txt")
	concGitMust(t, work, "commit", "-m", "secret commit")
	oldCommit := strings.TrimSpace(concGitMust(t, work, "rev-parse", "HEAD"))
	oldBlob := strings.TrimSpace(concGitMust(t, work, "rev-parse", "HEAD:secret.txt"))
	if out, err := concGit(work, env, "push", "origin", "HEAD:"+branch); err != nil {
		t.Fatalf("initial push failed: %v\n%s", err, out)
	}

	// Repack the mirror (plus an extra packed unreachable blob) so oldCommit,
	// oldBlob, and packedExtraBlob all reside inside packfiles rather than loose
	// objects (`git prune` alone would not remove them). Force-pushing the branch
	// loses reachability and must scrub all packed unreachable objects before
	// clearing `.needs-prune`.
	mp := e.h.mirrorPath(repoID)
	packedExtraCmd := exec.CommandContext(t.Context(), "git", "-C", mp, "hash-object", "-w", "--stdin")
	packedExtraCmd.Stdin = strings.NewReader("packed-unreachable-secret-before-force-push\n")
	packedExtraOut, err := packedExtraCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("hash-object packed extra blob: %v\n%s", err, string(packedExtraOut))
	}
	packedExtraBlob := strings.TrimSpace(string(packedExtraOut))
	packExtraCmd := exec.CommandContext(t.Context(), "git", "-C", mp, "pack-objects", "-q", filepath.Join(mp, "objects", "pack", "extra-unreach"))
	packExtraCmd.Stdin = strings.NewReader(packedExtraBlob + "\n")
	if out, err := packExtraCmd.CombinedOutput(); err != nil {
		t.Fatalf("pack-objects extra blob: %v\n%s", err, string(out))
	}
	concGitMust(t, mp, "repack", "-d", "-q")
	concGitMust(t, mp, "prune-packed", "-q")
	if countLooseObjectsUpTo(filepath.Join(mp, "objects"), 1) != 0 {
		t.Fatal("expected zero loose objects in mirror after repack + prune-packed")
	}
	if _, err := concGit(mp, nil, "cat-file", "-e", packedExtraBlob); err != nil {
		t.Fatalf("expected packedExtraBlob %s to remain packed before force-push: %v", packedExtraBlob, err)
	}

	// Rewrite the branch without secret.txt and force-push it.
	concGitMust(t, work, "reset", "--hard", "HEAD~1")
	if err := os.WriteFile(filepath.Join(work, "clean.txt"), []byte("clean\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	concGitMust(t, work, "add", "clean.txt")
	concGitMust(t, work, "commit", "-m", "clean replacement")
	if out, err := concGit(work, env, "push", "--force", "origin", "HEAD:"+branch); err != nil {
		t.Fatalf("force push failed: %v\n%s", err, out)
	}

	// Replaced packed commit/blob (and packed unreachable extra blob) must be
	// scrubbed immediately by force-push full GC and unextractable on 0/1/2.
	assertObjectsUnreachable(t, e, e.h, env, mainOID, "", oldCommit, oldBlob, packedExtraBlob)

	// Routine non-forced fast-forward pushes run cheap `git prune --expire=now`
	// to clean up dangling loose objects and temporary/quarantine state (while
	// unreferenced packed objects from routine pushes are reclaimed lazily by
	// periodic or budget-path GC).
	danglingCmd := exec.CommandContext(t.Context(), "git", "-C", mp, "hash-object", "-w", "--stdin")
	danglingCmd.Stdin = strings.NewReader("dangling-loose-receive-pack-secret\n")
	danglingOut, err := danglingCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("hash-object dangling blob: %v\n%s", err, string(danglingOut))
	}
	danglingBlob := strings.TrimSpace(string(danglingOut))

	if err := os.WriteFile(filepath.Join(work, "clean2.txt"), []byte("clean2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	concGitMust(t, work, "add", "clean2.txt")
	concGitMust(t, work, "commit", "-m", "fast-forward commit")
	if out, err := concGit(work, env, "push", "origin", "HEAD:"+branch); err != nil {
		t.Fatalf("fast-forward push failed: %v\n%s", err, out)
	}
	if _, err := concGit(mp, nil, "cat-file", "-e", danglingBlob); err == nil {
		t.Fatalf("receive-pack did not prune unreferenced loose object %s before unlocking", danglingBlob)
	}
	if _, err := os.Stat(e.h.dirtyMarkerPath(repoID)); !os.IsNotExist(err) {
		t.Fatalf("dirty marker remained after clean receive-pack prune: %v", err)
	}
}

func TestGitMirrorRestartWithKeptPackPrunesUnreachableObjects(t *testing.T) {
	e := newConcEnv(t, "alice")
	env := append(e.clientEnv("alice"), "GIT_SSH_VARIANT=ssh")
	repoID := githubrepo.ID(concOwner + "/" + concRepo)

	// Seed an ephemeral branch and mirror it.
	work := filepath.Join(t.TempDir(), "work")
	concGitMust(t, "", "clone", "--quiet", e.upRepo, work)
	concGitMust(t, work, "config", "user.name", "Owner")
	concGitMust(t, work, "config", "user.email", "owner@example.com")
	mainOID := strings.TrimSpace(concGitMust(t, work, "rev-parse", "HEAD"))
	concGitMust(t, work, "checkout", "-b", "ephemeral")
	if err := os.WriteFile(filepath.Join(work, "kept.txt"), []byte("kept-pack-secret-payload\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	concGitMust(t, work, "add", "kept.txt")
	concGitMust(t, work, "commit", "-m", "kept pack commit")
	ephCommit := strings.TrimSpace(concGitMust(t, work, "rev-parse", "HEAD"))
	ephBlob := strings.TrimSpace(concGitMust(t, work, "rev-parse", "HEAD:kept.txt"))
	concGitMust(t, work, "push", "--quiet", e.upRepo, "HEAD:refs/heads/ephemeral")

	if ls, err := concGit("", env, "-c", "protocol.version=2", "ls-remote", e.url(), "refs/heads/ephemeral"); err != nil || !strings.Contains(ls, ephCommit) {
		t.Fatalf("initial ls-remote did not fetch ephemeral ref: err=%v out=%q", err, ls)
	}
	mp := e.h.mirrorPath(repoID)

	// Repack into a packfile and place a .keep lock beside every packfile (as
	// an interrupted git fetch-pack can leave behind on crash), then delete the
	// ref on both upstream and mirror so before/after refs match on restart.
	concGitMust(t, mp, "repack", "-a", "-d", "-q")
	packs, err := filepath.Glob(filepath.Join(mp, "objects", "pack", "*.pack"))
	if err != nil || len(packs) == 0 {
		t.Fatalf("expected mirror packfile, got %v (err=%v)", packs, err)
	}
	for _, pack := range packs {
		keep := strings.TrimSuffix(pack, ".pack") + ".keep"
		if err := os.WriteFile(keep, []byte("simulated crashed fetch-pack\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	concGitMust(t, e.upRepo, "update-ref", "-d", "refs/heads/ephemeral")
	concGitMust(t, mp, "update-ref", "-d", "refs/heads/ephemeral")

	// Also create a persistent dirty marker as an interrupted refresh would leave.
	if err := os.WriteFile(e.h.dirtyMarkerPath(repoID), nil, 0o600); err != nil {
		t.Fatal(err)
	}

	// Close the first handler (releasing the exclusive data-dir lock) and start
	// a fresh Handler on the exact same persistent DataDir (restart).
	dataDir := filepath.Dir(e.h.mirrorsDir)
	if err := e.h.Close(); err != nil {
		t.Fatalf("close first handler: %v", err)
	}
	restarted, err := New(Config{
		DataDir:      dataDir,
		SSHKeyPEM:    e.up.ownerPEM,
		UpstreamAddr: e.up.addr,
		HostKeys:     []string{e.up.hostKey},
		BinaryPath:   e.helperBin,
	}, e.auth, auditlog.New(io.Discard, 200))
	if err != nil {
		t.Fatalf("New restarted handler: %v", err)
	}
	t.Cleanup(func() { _ = restarted.Close() })

	// Point the bridge at the restarted handler so real git CLI fetches go through it.
	e.bridge.setHandler(restarted)
	defer func() { e.bridge.setHandler(e.h) }()

	// First fetch after restart must remove stale .keep files, prune the
	// unreachable commit and blob, clear the dirty marker, and deny extraction
	// via fetch-by-id, shallow/deepen, and want-ref on protocols 0, 1, and 2.
	assertObjectsUnreachable(t, e, restarted, env, mainOID, "refs/heads/ephemeral", ephCommit, ephBlob)
	keeps, _ := filepath.Glob(filepath.Join(mp, "objects", "pack", "*.keep"))
	if len(keeps) != 0 {
		t.Fatalf("stale .keep files survived restart prune: %v", keeps)
	}
	if _, err := os.Stat(restarted.dirtyMarkerPath(repoID)); !os.IsNotExist(err) {
		t.Fatalf("dirty marker survived restart prune: %v", err)
	}
}

func TestGitMirrorSymlinkedDataDirSupportsFetchAndPush(t *testing.T) {
	realDir := filepath.Join(t.TempDir(), "real-data")
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(t.TempDir(), "data-symlink")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatal(err)
	}

	auth := newConcAuth(t, "alice")
	e := newConcEnvWithAuthorizer(t, githubpolicy.PushPolicy{}, auth, func(cfg *Config) {
		cfg.DataDir = linkDir
	})
	e.auth = auth
	env := append(e.clientEnv("alice"), "GIT_SSH_VARIANT=ssh")

	cloneDir := filepath.Join(t.TempDir(), "clone")
	if out, err := concGit("", env, "-c", "protocol.version=2", "clone", e.url(), cloneDir); err != nil {
		t.Fatalf("clone via symlinked DataDir failed: %v\n%s", err, out)
	}
	concGitMust(t, cloneDir, "config", "user.name", "Alice")
	concGitMust(t, cloneDir, "config", "user.email", "alice@example.com")
	branch := concRef("alice", "symlink-push")
	concGitMust(t, cloneDir, "checkout", "-b", "symlink-push")
	if err := os.WriteFile(filepath.Join(cloneDir, "symlink.txt"), []byte("ok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	concGitMust(t, cloneDir, "add", "symlink.txt")
	concGitMust(t, cloneDir, "commit", "-m", "push through symlinked data dir")
	if out, err := concGit(cloneDir, env, "push", "origin", "HEAD:"+branch); err != nil {
		t.Fatalf("push via symlinked DataDir failed: %v\n%s", err, out)
	}
}

func TestGitMirrorRestartWithKeptPackInGlobMetaDataDir(t *testing.T) {
	// Directory name contains glob metacharacters ("cache[1]").
	metaDir := filepath.Join(t.TempDir(), "cache[1]")
	if err := os.MkdirAll(metaDir, 0o700); err != nil {
		t.Fatal(err)
	}

	auth := newConcAuth(t, "alice")
	e := newConcEnvWithAuthorizer(t, githubpolicy.PushPolicy{}, auth, func(cfg *Config) {
		cfg.DataDir = metaDir
	})
	e.auth = auth
	env := append(e.clientEnv("alice"), "GIT_SSH_VARIANT=ssh")
	repoID := githubrepo.ID(concOwner + "/" + concRepo)

	work := filepath.Join(t.TempDir(), "work")
	concGitMust(t, "", "clone", "--quiet", e.upRepo, work)
	concGitMust(t, work, "config", "user.name", "Owner")
	concGitMust(t, work, "config", "user.email", "owner@example.com")
	mainOID := strings.TrimSpace(concGitMust(t, work, "rev-parse", "HEAD"))
	concGitMust(t, work, "checkout", "-b", "ephemeral")
	if err := os.WriteFile(filepath.Join(work, "meta.txt"), []byte("glob-meta-kept-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	concGitMust(t, work, "add", "meta.txt")
	concGitMust(t, work, "commit", "-m", "glob meta commit")
	ephCommit := strings.TrimSpace(concGitMust(t, work, "rev-parse", "HEAD"))
	ephBlob := strings.TrimSpace(concGitMust(t, work, "rev-parse", "HEAD:meta.txt"))
	concGitMust(t, work, "push", "--quiet", e.upRepo, "HEAD:refs/heads/ephemeral")

	if ls, err := concGit("", env, "-c", "protocol.version=2", "ls-remote", e.url(), "refs/heads/ephemeral"); err != nil || !strings.Contains(ls, ephCommit) {
		t.Fatalf("initial ls-remote in cache[1] failed: err=%v out=%q", err, ls)
	}

	mp := e.h.mirrorPath(repoID)
	concGitMust(t, mp, "repack", "-a", "-d", "-q")
	packDir := filepath.Join(mp, "objects", "pack")
	packEntries, err := os.ReadDir(packDir)
	if err != nil {
		t.Fatal(err)
	}
	wroteKeep := false
	for _, entry := range packEntries {
		if strings.HasSuffix(entry.Name(), ".pack") {
			keep := filepath.Join(packDir, strings.TrimSuffix(entry.Name(), ".pack")+".keep")
			if err := os.WriteFile(keep, []byte("simulated crash in cache[1]\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			wroteKeep = true
		}
	}
	if !wroteKeep {
		t.Fatal("expected at least one packfile in mirror")
	}
	staleIncoming := filepath.Join(mp, "objects", "incoming-stale")
	if err := os.MkdirAll(staleIncoming, 0o700); err != nil {
		t.Fatal(err)
	}
	concGitMust(t, e.upRepo, "update-ref", "-d", "refs/heads/ephemeral")
	concGitMust(t, mp, "update-ref", "-d", "refs/heads/ephemeral")

	if err := e.h.Close(); err != nil {
		t.Fatalf("close first handler on cache[1]: %v", err)
	}
	restarted, err := New(Config{
		DataDir:      metaDir,
		SSHKeyPEM:    e.up.ownerPEM,
		UpstreamAddr: e.up.addr,
		HostKeys:     []string{e.up.hostKey},
		BinaryPath:   e.helperBin,
	}, e.auth, auditlog.New(io.Discard, 200))
	if err != nil {
		t.Fatalf("New restarted handler on cache[1]: %v", err)
	}
	t.Cleanup(func() { _ = restarted.Close() })
	e.bridge.setHandler(restarted)
	defer func() { e.bridge.setHandler(e.h) }()

	// Restart cleanup on cache[1] must remove .keep and incoming-stale, prune the
	// unreachable commit/blob, and deny extraction on protocols 0, 1, and 2.
	assertObjectsUnreachable(t, e, restarted, env, mainOID, "refs/heads/ephemeral", ephCommit, ephBlob)
	remainingKeeps, err := readDirMatching(packDir, func(name string) bool { return strings.HasSuffix(name, ".keep") })
	if err != nil || len(remainingKeeps) != 0 {
		t.Fatalf("cache[1] retained .keep markers: %v (err=%v)", remainingKeeps, err)
	}
	if _, err := os.Stat(staleIncoming); !os.IsNotExist(err) {
		t.Fatalf("cache[1] retained stale quarantine dir: %v", err)
	}

	// Verify fail-closed behavior if a .keep entry cannot be removed: a non-empty
	// directory ending in .keep causes os.Remove to fail, keeps .needs-prune, and
	// refuses fetches.
	stubbornKeep := filepath.Join(packDir, "stubborn.keep")
	if err := os.MkdirAll(filepath.Join(stubbornKeep, "nested"), 0o700); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(stubbornKeep) }()
	if err := os.WriteFile(restarted.dirtyMarkerPath(repoID), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := concGit("", env, "-c", "protocol.version=2", "ls-remote", e.url()); err == nil {
		t.Fatalf("fetch succeeded despite unremovable .keep marker:\n%s", out)
	}
	if _, err := os.Stat(restarted.dirtyMarkerPath(repoID)); err != nil {
		t.Fatalf("dirty marker was cleared despite failed prune: %v", err)
	}
}

func TestGitMirrorDataDirExclusiveLock(t *testing.T) {
	realDir := filepath.Join(t.TempDir(), "owned-real")
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(t.TempDir(), "owned-link")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatal(err)
	}

	auth := newConcAuth(t, "alice")
	e := newConcEnvWithAuthorizer(t, githubpolicy.PushPolicy{}, auth, func(cfg *Config) {
		cfg.DataDir = realDir
	})
	e.auth = auth

	// Opening a second handler on the same canonical data dir (via real path or
	// symlink) must fail immediately while the first handler is open.
	for _, dupPath := range []string{realDir, linkDir} {
		h2, err := New(Config{
			DataDir:      dupPath,
			SSHKeyPEM:    e.up.ownerPEM,
			UpstreamAddr: e.up.addr,
			HostKeys:     []string{e.up.hostKey},
			BinaryPath:   e.helperBin,
		}, e.auth, auditlog.New(io.Discard, 200))
		if !errors.Is(err, errDataDirLocked) || h2 != nil {
			if h2 != nil {
				_ = h2.Close()
			}
			t.Fatalf("New(%q) while locked: h=%v err=%v, want errDataDirLocked", dupPath, h2, err)
		}
	}

	// OS-level flock on .gateway.lock must also reject a second process while held.
	lockPath := filepath.Join(e.h.mirrorsDir, ".gateway.lock")
	if _, unlock, err := tryFlockExclusive(lockPath); !errors.Is(err, errDataDirLocked) {
		if unlock != nil {
			unlock()
		}
		t.Fatalf("tryFlockExclusive while handler holds data dir: err=%v, want errDataDirLocked", err)
	}

	// Closing the first handler releases the data-dir lock so a replacement starts cleanly.
	if err := e.h.Close(); err != nil {
		t.Fatalf("Close first handler: %v", err)
	}
	replacement, err := New(Config{
		DataDir:      linkDir,
		SSHKeyPEM:    e.up.ownerPEM,
		UpstreamAddr: e.up.addr,
		HostKeys:     []string{e.up.hostKey},
		BinaryPath:   e.helperBin,
	}, e.auth, auditlog.New(io.Discard, 200))
	if err != nil {
		t.Fatalf("New replacement handler after Close: %v", err)
	}
	t.Cleanup(func() { _ = replacement.Close() })
}

func TestGitMirrorConcurrentDifferentReposNoRace(t *testing.T) {
	e := newConcEnv(t, "alice")
	env := append(e.clientEnv("alice"), "GIT_SSH_VARIANT=ssh")

	repos := []string{concRepo, concRepo + "-a", concRepo + "-b", concRepo + "-c"}
	for _, r := range repos[1:] {
		upPath := filepath.Join(e.up.reposDir, concOwner, r+".git")
		concGitMust(t, "", "init", "--quiet", "--bare", "-b", "main", upPath)
		concGitMust(t, e.local, "push", "--quiet", upPath, e.mainOID+":refs/heads/main")
	}

	var wg sync.WaitGroup
	errs := make(chan error, len(repos)*2)
	for _, r := range repos {
		url := "git@gateway.invalid:" + concOwner + "/" + r + ".git"
		for range 2 {
			wg.Add(1)
			go func(u string) {
				defer wg.Done()
				if out, err := concGit("", env, "-c", "protocol.version=2", "ls-remote", u); err != nil {
					errs <- fmt.Errorf("ls-remote %s: %w\n%s", u, err, out)
				}
			}(url)
		}
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}

func TestGitMirrorCrashMidFetchAndPushRecoverOnRestart(t *testing.T) {
	e := newConcEnv(t, "alice")
	env := append(e.clientEnv("alice"), "GIT_SSH_VARIANT=ssh")
	repoID := githubrepo.ID(concOwner + "/" + concRepo)
	dataDir := filepath.Dir(e.h.mirrorsDir)

	// Seed an ephemeral branch and mirror it.
	work := filepath.Join(t.TempDir(), "work")
	concGitMust(t, "", "clone", "--quiet", e.upRepo, work)
	concGitMust(t, work, "config", "user.name", "Alice")
	concGitMust(t, work, "config", "user.email", "alice@example.com")
	concGitMust(t, work, "remote", "set-url", "origin", e.url())
	mainOID := strings.TrimSpace(concGitMust(t, work, "rev-parse", "HEAD"))
	concGitMust(t, work, "checkout", "-b", "ephemeral")
	if err := os.WriteFile(filepath.Join(work, "midcrash.txt"), []byte("mid-crash-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	concGitMust(t, work, "add", "midcrash.txt")
	concGitMust(t, work, "commit", "-m", "mid-crash commit")
	ephCommit := strings.TrimSpace(concGitMust(t, work, "rev-parse", "HEAD"))
	ephBlob := strings.TrimSpace(concGitMust(t, work, "rev-parse", "HEAD:midcrash.txt"))
	concGitMust(t, work, "push", "--quiet", e.upRepo, "HEAD:refs/heads/ephemeral")
	if ls, err := concGit("", env, "-c", "protocol.version=2", "ls-remote", e.url(), "refs/heads/ephemeral"); err != nil || !strings.Contains(ls, ephCommit) {
		t.Fatalf("seed mirror ls-remote: err=%v out=%q", err, ls)
	}

	// 1. Delete refs/heads/ephemeral upstream, gate upstream upload-pack so git
	// fetch is active mid-refresh, then cancel its context to kill the git child.
	concGitMust(t, e.upRepo, "update-ref", "-d", "refs/heads/ephemeral")
	gateFetch := e.up.setGate("git-upload-pack")
	fetchCtx, cancelFetch := context.WithCancel(t.Context())
	fetchDone := make(chan struct{})
	go func() {
		defer close(fetchDone)
		server, client := net.Pipe()
		defer client.Close()
		e.h.HandleExec(fetchCtx, sshgw.GitExecRequest{
			SessionID:   "alice",
			Command:     "git-upload-pack '" + concOwner + "/" + concRepo + ".git'",
			GitProtocol: "version=2",
			Channel:     &frameChannel{conn: server},
		})
	}()
	waitOrFatal(t, gateFetch.arrived, "gated fetch to enter upstream upload-pack")
	cancelFetch()
	gateFetch.open()
	waitOrFatal(t, fetchDone, "canceled fetch to return")

	// The on-disk dirty marker must survive the aborted refresh.
	if _, err := os.Stat(e.h.dirtyMarkerPath(repoID)); err != nil {
		t.Fatalf("dirty marker missing after mid-fetch cancellation: %v", err)
	}

	// Simulate restart: close old handler, start fresh handler on the same DataDir.
	if err := e.h.Close(); err != nil {
		t.Fatalf("close after mid-fetch cancel: %v", err)
	}
	restartConfig := Config{
		DataDir:      dataDir,
		SSHKeyPEM:    e.up.ownerPEM,
		UpstreamAddr: e.up.addr,
		HostKeys:     []string{e.up.hostKey},
		BinaryPath:   e.helperBin,
	}
	restart := func() *Handler {
		t.Helper()
		// Git descendants inherit the flock descriptor. A descendant can
		// still be exiting after Close has joined the process group leader.
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		retry := time.NewTicker(10 * time.Millisecond)
		defer retry.Stop()
		for {
			h, err := New(restartConfig, e.auth, auditlog.New(io.Discard, 200))
			if err == nil {
				return h
			}
			if !errors.Is(err, errDataDirLocked) {
				t.Fatalf("restart mirror handler: %v", err)
			}
			select {
			case <-ctx.Done():
				t.Fatalf("mirror lock still held after shutdown: %v", err)
			case <-retry.C:
			}
		}
	}
	restarted1 := restart()
	t.Cleanup(func() { _ = restarted1.Close() })
	e.bridge.setHandler(restarted1)
	assertObjectsUnreachable(t, e, restarted1, env, mainOID, "refs/heads/ephemeral", ephCommit, ephBlob)
	if _, err := os.Stat(restarted1.dirtyMarkerPath(repoID)); !os.IsNotExist(err) {
		t.Fatalf("dirty marker remained after restart recovery: %v", err)
	}

	// 2. Kill a push mid-receive-pack (while blocked in upstream receive-pack),
	// confirm dirty marker persists if handler closes abruptly, and verify a
	// fresh handler recovers cleanly on restart.
	concGitMust(t, work, "checkout", "main")
	branch := concRef("alice", "mid-push")
	concGitMust(t, work, "checkout", "-b", "mid-push")
	if err := os.WriteFile(filepath.Join(work, "push.txt"), []byte("push-work\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	concGitMust(t, work, "add", "push.txt")
	concGitMust(t, work, "commit", "-m", "mid-push commit")
	pushOID := strings.TrimSpace(concGitMust(t, work, "rev-parse", "HEAD"))

	gatePush := e.up.setGate("git-receive-pack")
	pushDone := make(chan struct{})
	go func() {
		defer close(pushDone)
		_, _ = concGit(work, env, "push", "origin", pushOID+":"+branch)
	}()
	waitOrFatal(t, gatePush.arrived, "gated push to reach upstream receive-pack")
	// Closing restarted1 cancels h.baseCtx so receive-pack is killed AND post-push
	// prune sees canceled baseCtx, leaving the on-disk dirty marker behind!
	closeDone := make(chan error, 1)
	go func() { closeDone <- restarted1.Close() }()
	waitOrFatal(t, restarted1.baseCtx.Done(), "mirror shutdown to start")
	gatePush.open()
	waitOrFatal(t, pushDone, "aborted push")
	if err := <-closeDone; err != nil {
		t.Fatalf("close restarted1 mid-push: %v", err)
	}
	if _, err := os.Stat(restarted1.dirtyMarkerPath(repoID)); err != nil {
		t.Fatalf("dirty marker missing after mid-push handler close: %v", err)
	}

	restarted2 := restart()
	t.Cleanup(func() { _ = restarted2.Close() })
	e.bridge.setHandler(restarted2)
	defer func() { e.bridge.setHandler(e.h) }()

	if out, err := concGit("", env, "-c", "protocol.version=2", "ls-remote", e.url()); err != nil || !strings.Contains(out, mainOID) {
		t.Fatalf("fetch after mid-push restart failed: err=%v out=%q", err, out)
	}
	if _, err := os.Stat(restarted2.dirtyMarkerPath(repoID)); !os.IsNotExist(err) {
		t.Fatalf("dirty marker remained after mid-push restart recovery: %v", err)
	}
}
