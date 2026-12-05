package tokenproxy

import (
	"encoding/binary"
	"errors"
	"io"
)

// For opaque upgrades a substitution could corrupt protocol framing. Stop
// forwarding on a match instead. Earlier bytes have already passed the
// scrubber's prefix holdback and cannot end in a partial match.
func copyOpaqueUpgrade(dst io.Writer, src io.Reader, redactor *secretRedactor, onHit func()) (int64, error) {
	stream := newStreamRedactor(redactor)
	defer stream.Clear()
	buf := make([]byte, 32<<10)
	var written int64
	for {
		n, err := src.Read(buf)
		out, hit := stream.Process(buf[:n])
		if hit {
			onHit()
			return written, errUpgradeSecret
		}
		if err == io.EOF {
			tail, hit := stream.Flush()
			if hit {
				onHit()
				return written, errUpgradeSecret
			}
			out = append(out, tail...)
		}
		if len(out) > 0 {
			m, writeErr := dst.Write(out)
			written += int64(m)
			if writeErr != nil {
				return written, writeErr
			}
		}
		if err == io.EOF {
			return written, nil
		}
		if err != nil {
			return written, err
		}
	}
}

var (
	errUpgradeSecret  = errors.New("secret detected in upstream upgrade stream")
	errWebSocketFrame = errors.New("invalid or unsupported upstream WebSocket frame")
)

// copyWebSocketUpgrade redacts data messages across continuation frames and
// transport reads. It writes unmasked frames with corrected lengths, using
// continuations to relay large frames without buffering an entire message.
func copyWebSocketUpgrade(dst io.Writer, src io.Reader, redactor *secretRedactor, onHit func()) (int64, error) {
	stream := newStreamRedactor(redactor)
	defer stream.Clear()

	buf := make([]byte, 32<<10)
	var written int64
	var fragmented bool
	var nextOpcode byte
	writeFrame := func(op byte, final bool, payload []byte) error {
		n, err := writeWebSocketFrame(dst, op, final, payload)
		written += n
		return err
	}

	for {
		op, final, size, err := readWebSocketFrameHeader(src)
		if err == io.EOF && !fragmented {
			return written, nil
		}
		if err != nil {
			return written, err
		}
		switch op {
		case 8, 9, 10: // close, ping, pong
			if !final || size > 125 {
				return written, errWebSocketFrame
			}
			payload := buf[:size]
			if _, err := io.ReadFull(src, payload); err != nil {
				return written, err
			}
			if _, _, hit := redactor.findEarliestMatch(payload); hit {
				onHit()
				return written, errUpgradeSecret
			}
			if err := writeFrame(op, true, payload); err != nil {
				return written, err
			}
			if op == 8 {
				return written, nil
			}
			continue
		case 0: // continuation
			if !fragmented {
				return written, errWebSocketFrame
			}
		case 1, 2: // text, binary
			if fragmented {
				return written, errWebSocketFrame
			}
			nextOpcode = op
		default:
			return written, errWebSocketFrame
		}
		fragmented = !final
		for {
			chunk := buf[:min(size, uint64(len(buf)))]
			if _, err := io.ReadFull(src, chunk); err != nil {
				return written, err
			}
			size -= uint64(len(chunk))
			out, hit := stream.Process(chunk)
			endMessage := final && size == 0
			if endMessage {
				tail, tailHit := stream.Flush()
				out = append(out, tail...)
				hit = hit || tailHit
			}
			if hit {
				onHit()
			}
			if len(out) > 0 || endMessage {
				if err := writeFrame(nextOpcode, endMessage, out); err != nil {
					return written, err
				}
				nextOpcode = 0
			}
			if size == 0 {
				break
			}
		}
	}
}

func readWebSocketFrameHeader(src io.Reader) (op byte, final bool, size uint64, err error) {
	var hdr [8]byte
	if _, err := io.ReadFull(src, hdr[:2]); err != nil {
		return 0, false, 0, err
	}
	if hdr[0]&0x70 != 0 || hdr[1]&0x80 != 0 { // reserved bits or masked server frame
		return 0, false, 0, errWebSocketFrame
	}
	op, final, size = hdr[0]&0xf, hdr[0]&0x80 != 0, uint64(hdr[1])
	switch size {
	case 126:
		_, err = io.ReadFull(src, hdr[:2])
		size = uint64(binary.BigEndian.Uint16(hdr[:2]))
	case 127:
		_, err = io.ReadFull(src, hdr[:])
		size = binary.BigEndian.Uint64(hdr[:])
		if size>>63 != 0 {
			return 0, false, 0, errWebSocketFrame
		}
	}
	// Once a frame header has started, EOF is a truncation.
	if err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return op, final, size, err
}

func writeWebSocketFrame(dst io.Writer, op byte, final bool, payload []byte) (int64, error) {
	size := len(payload)
	var hdr [10]byte
	hdr[0] = op
	if final {
		hdr[0] |= 0x80
	}
	hlen := 2
	switch {
	case size < 126:
		hdr[1] = byte(size)
	case size <= 65535:
		hdr[1] = 126
		binary.BigEndian.PutUint16(hdr[2:], uint16(size))
		hlen = 4
	default:
		hdr[1] = 127
		binary.BigEndian.PutUint64(hdr[2:], uint64(size))
		hlen = 10
	}
	n, err := dst.Write(hdr[:hlen])
	if err != nil {
		return int64(n), err
	}
	m, err := dst.Write(payload)
	return int64(n + m), err
}
