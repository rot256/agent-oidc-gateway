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

func TestOpaqueUpgradeHoldsBackSplitSecret(t *testing.T) {
	var out bytes.Buffer
	redactor := newSecretRedactor("test-secret-boundary")
	_, err := copyOpaqueUpgrade(&out, iotest.OneByteReader(strings.NewReader("before:test-secret-boundary:after")), redactor, func() {})
	if !errors.Is(err, errUpgradeSecret) || out.String() != "before:" {
		t.Fatalf("opaque stream = %q, err %v", out.String(), err)
	}
}
