package gitgw

import (
	"bytes"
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

	t.Run("push_options_section_not_counted_as_pack", func(t *testing.T) {
		opts := pktLine("ci.skip\n") + pktLine("merge_request.create\n") + "0000"
		pack := bytes.Repeat([]byte("P"), 32)
		in := append([]byte(cmdLineWithPushOpts+"0000"+opts), pack...)
		var dst bytes.Buffer
		exceeded := copyLimitedReceivePackInput(&dst, bytes.NewReader(in), pushInputLimits{
			maxHeaderBytes: 4096,
			maxPackBytes:   32,
		})
		if exceeded {
			t.Fatal("push-options bytes were mistakenly counted against pack limit")
		}
		if !bytes.Equal(dst.Bytes(), in) {
			t.Fatalf("forwarded bytes mismatch: got %d, want %d", dst.Len(), len(in))
		}

		// One extra byte in pack after push-options IS rejected.
		inOver := append(append([]byte(nil), in...), 'Z')
		dst.Reset()
		if !copyLimitedReceivePackInput(&dst, bytes.NewReader(inOver), pushInputLimits{
			maxHeaderBytes: 4096,
			maxPackBytes:   32,
		}) {
			t.Fatal("pack exceeding limit after push-options was not rejected")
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
	})
}
