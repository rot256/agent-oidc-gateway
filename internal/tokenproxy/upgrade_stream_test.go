package tokenproxy

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

func testMaskedFrame(payload string) string {
	frame := []byte{0x82, 0x80 | byte(len(payload)), 0x12, 0x34, 0x56, 0x78}
	for i := range len(payload) {
		frame = append(frame, payload[i]^frame[2+i%4])
	}
	return string(frame)
}

func readTestMaskedFrame(r io.Reader) ([]byte, error) {
	var hdr [6]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	if hdr[0] != 0x82 || hdr[1] < 128 || hdr[1] >= 254 {
		return nil, errors.New("unexpected test frame")
	}
	payload := make([]byte, hdr[1]&127)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, err
	}
	for i := range payload {
		payload[i] ^= hdr[2+i%4]
	}
	return payload, nil
}

func readTestBinaryFrame(r io.Reader) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	if hdr[0] != 0x82 || hdr[1] > 125 {
		return nil, errors.New("unexpected test frame")
	}
	payload := make([]byte, hdr[1])
	_, err := io.ReadFull(r, payload)
	return payload, err
}

func readTestWebSocketMessage(t *testing.T, src io.Reader) string {
	t.Helper()
	var message strings.Builder
	for first := true; ; first = false {
		op, final, size, err := readWebSocketFrameHeader(src)
		if err != nil {
			t.Fatal(err)
		}
		if (first && op != 2) || (!first && op != 0) {
			t.Fatalf("unexpected opcode %d", op)
		}
		if _, err := io.CopyN(&message, src, int64(size)); err != nil {
			t.Fatal(err)
		}
		if final {
			return message.String()
		}
	}
}

func TestWebSocketUpgradeRejectsEncodedFrames(t *testing.T) {
	for name, frame := range map[string]string{
		"masked":         testMaskedFrame("test-secret-boundary"),
		"extension bits": "\xc2\x14test-secret-boundary",
	} {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			redactor := newSecretRedactor("test-secret-boundary")
			_, err := copyWebSocketUpgrade(&out, iotest.OneByteReader(strings.NewReader(frame)), redactor, func() {})
			if !errors.Is(err, errWebSocketFrame) || out.Len() != 0 {
				t.Fatalf("invalid frame was not refused: wrote %d bytes, err %v", out.Len(), err)
			}
		})
	}
}

func TestWebSocketUpgradeRedactsAcrossReadsAndContinuations(t *testing.T) {
	const secret = "test-secret-boundary"
	prefix := strings.Repeat("x", 32<<10-4)
	var in, out bytes.Buffer
	_, _ = writeWebSocketFrame(&in, 2, false, []byte(prefix+"test-secret-"))
	_, _ = writeWebSocketFrame(&in, 0, true, []byte("boundary:tail"))
	hits := 0
	_, err := copyWebSocketUpgrade(&out, iotest.HalfReader(&in), newSecretRedactor(secret), func() { hits++ })
	if err != nil || hits != 1 {
		t.Fatalf("copy: %v, hits %d", err, hits)
	}
	if got := readTestWebSocketMessage(t, &out); got != prefix+"[REDACTED]:tail" {
		t.Fatal("redaction across reads or continuation frames failed")
	}
}

func TestWebSocketWirePayloadLengths(t *testing.T) {
	for _, tc := range []struct {
		name           string
		header         string
		size           int
		wantHeader     string
		wantTailHeader string
	}{
		{"125", "\x82\x7d", 125, "\x82\x7d", ""},
		{"126", "\x82\x7e\x00\x7e", 126, "\x82\x7e\x00\x7e", ""},
		{"65535", "\x82\x7e\xff\xff", 65535, "\x02\x7e\x80\x00", "\x80\x7e\x7f\xff"},
		{"65536", "\x82\x7f\x00\x00\x00\x00\x00\x01\x00\x00", 65536, "\x02\x7e\x80\x00", "\x80\x7e\x80\x00"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			payload := strings.Repeat("|", tc.size)
			_, err := copyWebSocketUpgrade(&out, strings.NewReader(tc.header+payload), newSecretRedactor("secret"), func() { t.Error("unexpected hit") })
			want := tc.wantHeader + payload
			if tc.wantTailHeader != "" {
				want = tc.wantHeader + payload[:32768] + tc.wantTailHeader + payload[32768:]
			}
			if err != nil || out.String() != want {
				t.Fatalf("wire mismatch, output length = %d, want %d, err = %v", out.Len(), len(want), err)
			}
		})
	}
}

func TestWebSocketWireControlFrames(t *testing.T) {
	// Continuation payloads form "safe:test-secret-boundary:tail", even
	// though a ping and a pong intervene, then a close carries a reason.
	const in = "\x02\x11safe:test-secret-" +
		"\x89\x01p\x8a\x01q" +
		"\x80\x0dboundary:tail" +
		"\x88\x05\x03\xe8bye"
	const want = "\x02\x05safe:" +
		"\x89\x01p\x8a\x01q" +
		"\x80\x0f[REDACTED]:tail" +
		"\x88\x05\x03\xe8bye"
	var out bytes.Buffer
	hits := 0
	_, err := copyWebSocketUpgrade(&out, iotest.OneByteReader(strings.NewReader(in)), newSecretRedactor("test-secret-boundary"), func() { hits++ })
	if err != nil || out.String() != want || hits != 1 {
		t.Fatalf("wire = %q, err = %v, hits = %d", out.String(), err, hits)
	}
}

func TestWebSocketWireRejectsInvalidLengthsAndClose(t *testing.T) {
	for name, wire := range map[string]string{
		"nonminimal 126":          "\x82\x7e\x00\x7d",
		"nonminimal 127":          "\x82\x7f\x00\x00\x00\x00\x00\x00\xff\xff",
		"close one byte":          "\x88\x01\x03",
		"close client-only code":  "\x88\x02\x03\xf2", // 1010
		"close reserved code":     "\x88\x02\x03\xed", // 1005
		"close code out of range": "\x88\x02\x13\x88", // 5000
		"close invalid UTF-8":     "\x88\x03\x03\xe8\xff",
	} {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			_, err := copyWebSocketUpgrade(&out, strings.NewReader(wire), newSecretRedactor("secret"), func() { t.Error("unexpected hit") })
			if !errors.Is(err, errWebSocketFrame) || out.Len() != 0 {
				t.Fatalf("invalid frame forwarded %d bytes, err = %v", out.Len(), err)
			}
		})
	}
}
