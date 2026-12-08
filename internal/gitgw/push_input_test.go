package gitgw

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
)

func TestCopyLimitedReceivePackInput(t *testing.T) {
	cmdLine := pktLine("0000000000000000000000000000000000000000 1111111111111111111111111111111111111111 refs/heads/agent/a/b\x00report-status side-band-64k\n")
	cmdLineWithPushOpts := pktLine("0000000000000000000000000000000000000000 1111111111111111111111111111111111111111 refs/heads/agent/a/b\x00report-status push-options\n")

	t.Run("exact_pack_limit_allowed", func(t *testing.T) {
		pack := bytes.Repeat([]byte("P"), 64)
		in := append([]byte(cmdLine+"0000"), pack...)
		var dst bytes.Buffer
		exceeded := copyLimitedReceivePackInput(&dst, bytes.NewReader(in), pushInputLimits{
			maxHeaderBytes: 4096,
			maxPackBytes:   64,
		})
		if exceeded {
			t.Fatal("pack at exact limit was rejected")
		}
		if !bytes.Equal(dst.Bytes(), in) {
			t.Fatalf("forwarded bytes mismatch: got %d, want %d", dst.Len(), len(in))
		}
	})

	t.Run("pack_exceeding_limit_by_one_byte_rejected", func(t *testing.T) {
		pack := bytes.Repeat([]byte("P"), 65)
		in := append([]byte(cmdLine+"0000"), pack...)
		var dst bytes.Buffer
		exceeded := copyLimitedReceivePackInput(&dst, bytes.NewReader(in), pushInputLimits{
			maxHeaderBytes: 4096,
			maxPackBytes:   64,
		})
		if !exceeded {
			t.Fatal("pack exceeding limit by 1 byte was not rejected")
		}
		if dst.Len() > len(cmdLine)+4+64 {
			t.Fatalf("forwarded %d bytes, exceeded header+maxPackBytes (%d)", dst.Len(), len(cmdLine)+4+64)
		}
	})

	t.Run("chunked_one_byte_reads_enforces_pack_limit", func(t *testing.T) {
		pack := bytes.Repeat([]byte("X"), 33)
		in := append([]byte(cmdLine+"0000"), pack...)
		var dst bytes.Buffer
		exceeded := copyLimitedReceivePackInput(&dst, iotest.OneByteReader(bytes.NewReader(in)), pushInputLimits{
			maxHeaderBytes: 4096,
			maxPackBytes:   32,
		})
		if !exceeded {
			t.Fatal("chunked pack exceeding limit was not rejected")
		}
	})

	t.Run("headers_over_max_header_bytes_rejected", func(t *testing.T) {
		header := cmdLine + "0000"
		pack := bytes.Repeat([]byte("P"), 64)
		in := append([]byte(header), pack...)

		// Exact header limit plus exact pack limit succeeds.
		var dst bytes.Buffer
		if copyLimitedReceivePackInput(&dst, bytes.NewReader(in), pushInputLimits{
			maxHeaderBytes: int64(len(header)),
			maxPackBytes:   int64(len(pack)),
		}) {
			t.Fatal("exact maxHeaderBytes + maxPackBytes was rejected")
		}
		if !bytes.Equal(dst.Bytes(), in) {
			t.Fatalf("forwarded bytes mismatch: got %d, want %d", dst.Len(), len(in))
		}

		// Overflowing on a 4-byte length prefix (flush pushes past maxHeaderBytes)
		// must be rejected even when maxPackBytes is much larger.
		dst.Reset()
		if !copyLimitedReceivePackInput(&dst, bytes.NewReader(in), pushInputLimits{
			maxHeaderBytes: int64(len(cmdLine)) + 2,
			maxPackBytes:   1 << 20,
		}) {
			t.Fatal("header overflowing maxHeaderBytes on length prefix was not rejected")
		}
		if dst.Len() > len(cmdLine)+2 {
			t.Fatalf("forwarded %d bytes, exceeded maxHeaderBytes (%d)", dst.Len(), len(cmdLine)+2)
		}

		// Overflowing on a pkt-line payload (multiple commands or shallow lines)
		// must be rejected against maxHeaderBytes, not maxHeaderBytes+maxPackBytes.
		shallow := pktLine("shallow 2222222222222222222222222222222222222222\n")
		manyHeaders := strings.Repeat(shallow, 3) + cmdLine + "0000"
		dst.Reset()
		maxHdr := int64(len(shallow)*2 + 10)
		if !copyLimitedReceivePackInput(&dst, bytes.NewReader([]byte(manyHeaders)), pushInputLimits{
			maxHeaderBytes: maxHdr,
			maxPackBytes:   1 << 20,
		}) {
			t.Fatal("multi-packet header exceeding maxHeaderBytes was not rejected")
		}
		if int64(dst.Len()) > maxHdr {
			t.Fatalf("forwarded %d bytes, exceeded maxHeaderBytes (%d)", dst.Len(), maxHdr)
		}
	})

	t.Run("delim_and_response_end_terminate_command_section", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			delim string
		}{
			{name: "flush_0000", delim: "0000"},
			{name: "delim_0001", delim: "0001"},
			{name: "response_end_0002", delim: "0002"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				pack := bytes.Repeat([]byte("P"), 32)
				in := append([]byte(cmdLine+tc.delim), pack...)
				var dst bytes.Buffer
				if copyLimitedReceivePackInput(&dst, bytes.NewReader(in), pushInputLimits{
					maxHeaderBytes: 4096,
					maxPackBytes:   32,
				}) {
					t.Fatalf("exact pack after %s was rejected", tc.delim)
				}
				if !bytes.Equal(dst.Bytes(), in) {
					t.Fatalf("forwarded bytes mismatch after %s: got %d, want %d", tc.delim, dst.Len(), len(in))
				}

				inOver := append(append([]byte(nil), in...), 'Z')
				dst.Reset()
				if !copyLimitedReceivePackInput(&dst, bytes.NewReader(inOver), pushInputLimits{
					maxHeaderBytes: 4096,
					maxPackBytes:   32,
				}) {
					t.Fatalf("oversized pack after %s was not rejected (fell back to header budget)", tc.delim)
				}
			})
		}

		// 0003 is invalid pkt-line framing and falls back to the combined limit.
		smallBad := append([]byte(cmdLine+"0003"), bytes.Repeat([]byte("A"), 16)...)
		var dst bytes.Buffer
		if copyLimitedReceivePackInput(&dst, bytes.NewReader(smallBad), pushInputLimits{
			maxHeaderBytes: 4096,
			maxPackBytes:   32,
		}) {
			t.Fatal("small 0003 malformed stream should pass through for git protocol error")
		}
		if !bytes.Equal(dst.Bytes(), smallBad) {
			t.Fatalf("forwarded bytes mismatch for small 0003: got %d, want %d", dst.Len(), len(smallBad))
		}
	})

	t.Run("push_options_capability_does_not_defer_pack_counting", func(t *testing.T) {
		// Mirror config enforces receive.advertisePushOptions=false, so git reads
		// the pack immediately after the first flush even if the client sends the
		// push-options capability.
		pack := bytes.Repeat([]byte("P"), 32)
		in := append([]byte(cmdLineWithPushOpts+"0000"), pack...)
		var dst bytes.Buffer
		if copyLimitedReceivePackInput(&dst, bytes.NewReader(in), pushInputLimits{
			maxHeaderBytes: 4096,
			maxPackBytes:   32,
		}) {
			t.Fatal("exact pack after push-options capability was rejected")
		}
		if !bytes.Equal(dst.Bytes(), in) {
			t.Fatalf("forwarded bytes mismatch: got %d, want %d", dst.Len(), len(in))
		}

		// Pack bytes immediately after the first flush must be rejected at
		// maxPackBytes rather than being consumed as a second pkt-line section.
		inOver := append(append([]byte(nil), in...), 'Z')
		dst.Reset()
		if !copyLimitedReceivePackInput(&dst, bytes.NewReader(inOver), pushInputLimits{
			maxHeaderBytes: 4096,
			maxPackBytes:   32,
		}) {
			t.Fatal("oversized pack after push-options capability was not rejected")
		}

		// Even pkt-line-framed data after the first flush is counted as pack bytes.
		fakeOpts := pktLine("ci.skip\n") + pktLine("merge_request.create\n") + "0000"
		inFakeOpts := append([]byte(cmdLineWithPushOpts+"0000"+fakeOpts), pack...)
		dst.Reset()
		if !copyLimitedReceivePackInput(&dst, bytes.NewReader(inFakeOpts), pushInputLimits{
			maxHeaderBytes: 4096,
			maxPackBytes:   32,
		}) {
			t.Fatal("bytes after first flush with push-options capability were not counted against maxPackBytes")
		}
	})

	t.Run("empty_flush_push_allowed", func(t *testing.T) {
		in := []byte("0000")
		var dst bytes.Buffer
		if copyLimitedReceivePackInput(&dst, bytes.NewReader(in), pushInputLimits{
			maxHeaderBytes: 4096,
			maxPackBytes:   32,
		}) {
			t.Fatal("empty flush push was rejected")
		}
		if !bytes.Equal(dst.Bytes(), in) {
			t.Fatalf("forwarded %q, want %q", dst.Bytes(), in)
		}
	})

	t.Run("malformed_pktline_falls_back_to_total_limit", func(t *testing.T) {
		in := []byte("zzzznot-a-pkt-line")
		var dst bytes.Buffer
		if copyLimitedReceivePackInput(&dst, bytes.NewReader(in), pushInputLimits{
			maxHeaderBytes: 64,
			maxPackBytes:   32,
		}) {
			t.Fatal("small malformed input should pass through to git for protocol error")
		}
		if !bytes.Equal(dst.Bytes(), in) {
			t.Fatalf("forwarded %q, want %q", dst.Bytes(), in)
		}

		huge := append([]byte("zzzz"), bytes.Repeat([]byte("A"), 100)...)
		dst.Reset()
		if !copyLimitedReceivePackInput(&dst, bytes.NewReader(huge), pushInputLimits{
			maxHeaderBytes: 64,
			maxPackBytes:   32,
		}) {
			t.Fatal("oversized malformed input should trip total limit")
		}
		if dst.Len() > 64+32 {
			t.Fatalf("forwarded %d bytes, exceeded totalLimit (%d)", dst.Len(), 64+32)
		}
	})
}

func TestCopyLimitedReceivePackInputMatchesGitReceivePack(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not in PATH")
	}

	work := filepath.Join(t.TempDir(), "work")
	runGit := func(dir string, stdin []byte, args ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "git", args...)
		if dir != "" {
			cmd.Dir = dir
		}
		cmd.Env = append(os.Environ(),
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_CONFIG_GLOBAL=/dev/null",
			"GIT_AUTHOR_NAME=Tester",
			"GIT_AUTHOR_EMAIL=tester@example.com",
			"GIT_COMMITTER_NAME=Tester",
			"GIT_COMMITTER_EMAIL=tester@example.com",
		)
		if stdin != nil {
			cmd.Stdin = bytes.NewReader(stdin)
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
		return out
	}

	runGit("", nil, "init", "--quiet", "-b", "main", work)
	if err := os.WriteFile(filepath.Join(work, "payload.bin"), randomIncompressibleBlob(t, 2048), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(work, nil, "add", "payload.bin")
	runGit(work, nil, "commit", "--quiet", "-m", "seed")
	oid := strings.TrimSpace(string(runGit(work, nil, "rev-parse", "HEAD")))
	objs := runGit(work, nil, "rev-list", "--objects", "--all")
	pack := runGit(work, objs, "pack-objects", "--quiet", "--stdout")
	if len(pack) < 512 {
		t.Fatalf("unexpectedly small test pack: %d bytes", len(pack))
	}

	runReceivePack := func(t *testing.T, input []byte) (refCreated bool, out []byte, exitErr error) {
		t.Helper()
		bare := filepath.Join(t.TempDir(), "bare.git")
		runGit("", nil, "init", "--quiet", "--bare", bare)
		cmd := exec.CommandContext(t.Context(), "git",
			"-c", "receive.advertisePushOptions=false",
			"receive-pack", bare,
		)
		cmd.Env = append(os.Environ(),
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_CONFIG_GLOBAL=/dev/null",
		)
		cmd.Stdin = bytes.NewReader(input)
		out, exitErr = cmd.CombinedOutput()
		check := exec.CommandContext(t.Context(), "git", "-C", bare, "rev-parse", "--verify", "--quiet", "refs/heads/t1")
		refCreated = check.Run() == nil
		return refCreated, out, exitErr
	}

	zeroOID := strings.Repeat("0", 40)
	cmdLine := pktLine(zeroOID + " " + oid + " refs/heads/t1\x00report-status\n")
	cmdLinePushOpts := pktLine(zeroOID + " " + oid + " refs/heads/t1\x00report-status push-options\n")

	// 0000 (flush), 0001 (delim), and 0002 (response-end) all terminate the
	// command section in real git-receive-pack, and copyLimitedReceivePackInput
	// enforces maxPackBytes immediately after each.
	for _, delim := range []string{"0000", "0001", "0002"} {
		t.Run("real_git_accepts_"+delim, func(t *testing.T) {
			stream := append([]byte(cmdLine+delim), pack...)
			refCreated, out, err := runReceivePack(t, stream)
			if err != nil || !refCreated {
				t.Fatalf("real git receive-pack did not accept %s terminator: err=%v refCreated=%v\n%s", delim, err, refCreated, string(out))
			}

			var dst bytes.Buffer
			if copyLimitedReceivePackInput(&dst, bytes.NewReader(stream), pushInputLimits{
				maxHeaderBytes: 1 << 20,
				maxPackBytes:   int64(len(pack)),
			}) {
				t.Fatalf("copyLimitedReceivePackInput rejected pack at exact limit after %s", delim)
			}
			dst.Reset()
			if !copyLimitedReceivePackInput(&dst, bytes.NewReader(stream), pushInputLimits{
				maxHeaderBytes: 1 << 20,
				maxPackBytes:   int64(len(pack)) - 1,
			}) {
				t.Fatalf("copyLimitedReceivePackInput failed to reject pack 1 byte over limit after %s", delim)
			}
		})
	}

	// 0003 is rejected by real git-receive-pack as a bad line length.
	t.Run("real_git_rejects_0003", func(t *testing.T) {
		stream := append([]byte(cmdLine+"0003"), pack...)
		refCreated, out, err := runReceivePack(t, stream)
		if err == nil || refCreated {
			t.Fatalf("real git receive-pack unexpectedly accepted 0003: err=%v refCreated=%v\n%s", err, refCreated, string(out))
		}
	})

	// With receive.advertisePushOptions=false, real git-receive-pack ignores the
	// client's push-options capability and reads the pack immediately after the
	// first flush.
	t.Run("real_git_ignores_push_options_when_unadvertised", func(t *testing.T) {
		streamImmediatePack := append([]byte(cmdLinePushOpts+"0000"), pack...)
		refCreated, out, err := runReceivePack(t, streamImmediatePack)
		if err != nil || !refCreated {
			t.Fatalf("real git receive-pack did not accept pack immediately after flush with push-options cap: err=%v refCreated=%v\n%s", err, refCreated, string(out))
		}

		// Gateway must also start counting pack bytes right after that first flush.
		var dst bytes.Buffer
		if !copyLimitedReceivePackInput(&dst, bytes.NewReader(streamImmediatePack), pushInputLimits{
			maxHeaderBytes: 1 << 20,
			maxPackBytes:   int64(len(pack)) - 1,
		}) {
			t.Fatal("copyLimitedReceivePackInput failed to enforce maxPackBytes immediately after first flush with push-options cap")
		}

		// Sending a push-options section before the pack fails in real git.
		streamWithOptsSection := append([]byte(cmdLinePushOpts+"0000"+pktLine("opt=1\n")+"0000"), pack...)
		refCreated, out, _ = runReceivePack(t, streamWithOptsSection)
		if refCreated {
			t.Fatalf("real git receive-pack unexpectedly accepted push-options section when advertisePushOptions=false:\n%s", string(out))
		}
	})
}

// Packets of 65521-65523 bytes are valid for git (payload below 65520) and
// must count against maxHeaderBytes; 65524 bytes is malformed and goes to the
// combined-bound fallback.
func TestCopyLimitedReceivePackInputLongestPacket(t *testing.T) {
	packet := func(total int) []byte {
		return append([]byte(fmt.Sprintf("%04x", total)), bytes.Repeat([]byte{'a'}, total-4)...)
	}
	limits := pushInputLimits{maxHeaderBytes: 65000, maxPackBytes: 1 << 20}
	for _, total := range []int{65521, 65522, 65523} {
		var dst bytes.Buffer
		if !copyLimitedReceivePackInput(&dst, bytes.NewReader(packet(total)), limits) {
			t.Errorf("%d-byte packet over maxHeaderBytes was not rejected", total)
		}
	}
	var dst bytes.Buffer
	if copyLimitedReceivePackInput(&dst, bytes.NewReader(packet(65524)), limits) {
		t.Error("65524-byte packet should go to the combined-bound fallback, not the header limit")
	}
}
