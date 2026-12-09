package gitgw

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
)

// maxPktLineLen is the longest pkt-line git accepts: git rejects a packet whose
// payload reaches LARGE_PACKET_MAX (65520 bytes), so with the 4-byte length
// prefix the longest valid packet is 65523 bytes.
const maxPktLineLen = 65523

// maxPushCommandBytes is the fixed cap on the receive-pack command list and
// push options accumulated in memory before deciding whether to forward a push.
const maxPushCommandBytes = 64 << 20

// pushCommandByteLimit is maxPushCommandBytes in production; tests override it
// to test boundary and oversized behavior without 64 MiB fixtures.
var pushCommandByteLimit = maxPushCommandBytes

// PushReasonCommandListTooLarge is the audit reason recorded when a push's
// receive-pack command list plus push options exceeds maxPushCommandBytes.
const PushReasonCommandListTooLarge = "push_command_list_too_large"

func parsePktLineLen(b []byte) (int, bool) {
	if len(b) != 4 {
		return 0, false
	}
	n := 0
	for _, c := range b {
		n <<= 4
		switch {
		case '0' <= c && c <= '9':
			n |= int(c - '0')
		case 'a' <= c && c <= 'f':
			n |= int(c-'a') + 10
		case 'A' <= c && c <= 'F':
			n |= int(c-'A') + 10
		default:
			return 0, false
		}
	}
	return n, true
}

var (
	// ErrPushMalformedPktLine indicates invalid git pkt-line framing in a push.
	ErrPushMalformedPktLine = errors.New("malformed git pkt-line in push")
	// ErrPushUnsupportedSection indicates an unrecognized or unsupported push
	// protocol section (such as push-cert or a non-flush special packet).
	ErrPushUnsupportedSection = errors.New("unsupported push protocol section")
	// ErrPushMalformedCommand indicates a syntactically invalid ref update command.
	ErrPushMalformedCommand = errors.New("malformed ref update command")
	// ErrPushDuplicateRef indicates the same ref appeared more than once in one push.
	ErrPushDuplicateRef = errors.New("duplicate ref in push")
	// ErrPushCommandListTooLarge indicates the receive-pack command list and
	// push options exceed the gateway's 64 MiB buffering cap.
	ErrPushCommandListTooLarge = errors.New("push command list exceeds size limit")
)

type pushCapabilities struct {
	ReportStatus   bool
	ReportStatusV2 bool
	SideBand64k    bool
	PushOptions    bool
	Atomic         bool
	Quiet          bool
}

func (c pushCapabilities) supportsReportStatus() bool {
	return c.ReportStatus || c.ReportStatusV2
}

type pushCommandList struct {
	Shallow  []string
	Updates  []RefUpdate
	Caps     pushCapabilities
	RawBytes []byte
}

// parsePushCommands reads the client's receive-pack command section (optional
// shallow lines, ref update lines with capabilities on the first line, flush)
// and optional push-options section (when negotiated, up to its flush) from r.
// It reads exact pkt-line byte counts without reading ahead into the packfile,
// and captures the unmodified raw bytes for forwarding when policy allows.
//
// The command list and push options must be held in memory before deciding
// whether to forward the push, so their combined size is capped at
// maxPushCommandBytes (64 MiB) and individual packets are bounded by git's
// pkt-line protocol maximum (maxPktLineLen). Pack data continues streaming
// unbounded after this section; GitHub's own ref count, command-list, and pack
// size limits still apply.
func parsePushCommands(r io.Reader) (*pushCommandList, error) {
	return parsePushCommandsWithLimit(r, pushCommandByteLimit)
}

func parsePushCommandsWithLimit(r io.Reader, limit int) (*pushCommandList, error) {
	if limit <= 0 {
		limit = maxPushCommandBytes
	}
	var (
		raw        bytes.Buffer
		oidLen     int
		shallow    []string
		updates    []RefUpdate
		caps       pushCapabilities
		seenRefs   = make(map[string]struct{})
		lenBuf     [4]byte
		payloadBuf []byte
	)

	readPacket := func(allowInitialEOF bool) (payload []byte, isFlush bool, initialEOF bool, err error) {
		rem := limit - raw.Len()
		if rem < 4 {
			// Even a 4-byte flush cannot fit within limit. Probe at most rem+1
			// bytes so truncated <=limit inputs still report malformed pkt-line
			// while oversized inputs fail immediately without reading past limit+1.
			probe := lenBuf[:rem+1]
			n, rerr := io.ReadFull(r, probe)
			if rerr != nil {
				if allowInitialEOF && errors.Is(rerr, io.EOF) && n == 0 && raw.Len() == 0 {
					return nil, false, true, nil
				}
				return nil, false, false, fmt.Errorf("%w: unexpected EOF reading packet length", ErrPushMalformedPktLine)
			}
			return nil, false, false, fmt.Errorf("%w: exceeds %d bytes", ErrPushCommandListTooLarge, limit)
		}
		n, rerr := io.ReadFull(r, lenBuf[:])
		if rerr != nil {
			if allowInitialEOF && errors.Is(rerr, io.EOF) && n == 0 && raw.Len() == 0 {
				return nil, false, true, nil
			}
			return nil, false, false, fmt.Errorf("%w: unexpected EOF reading packet length", ErrPushMalformedPktLine)
		}
		pktLen, ok := parsePktLineLen(lenBuf[:])
		if !ok || pktLen == 3 || pktLen > maxPktLineLen {
			return nil, false, false, fmt.Errorf("%w: invalid packet length %q", ErrPushMalformedPktLine, string(lenBuf[:]))
		}
		if pktLen == 1 || pktLen == 2 {
			return nil, false, false, fmt.Errorf("%w: unexpected packet %04x", ErrPushUnsupportedSection, pktLen)
		}
		if pktLen == 0 {
			raw.Write(lenBuf[:])
			return nil, true, false, nil
		}
		if raw.Len()+pktLen > limit {
			return nil, false, false, fmt.Errorf("%w: exceeds %d bytes", ErrPushCommandListTooLarge, limit)
		}
		if cap(payloadBuf) < pktLen-4 {
			payloadBuf = make([]byte, pktLen-4)
		}
		payload = payloadBuf[:pktLen-4]
		if _, perr := io.ReadFull(r, payload); perr != nil {
			return nil, false, false, fmt.Errorf("%w: truncated packet payload", ErrPushMalformedPktLine)
		}
		raw.Write(lenBuf[:])
		raw.Write(payload)
		return payload, false, false, nil
	}

	for {
		payload, isFlush, initialEOF, err := readPacket(true)
		if err != nil {
			return nil, err
		}
		if initialEOF {
			return &pushCommandList{}, nil
		}
		if isFlush {
			break
		}

		line := bytes.TrimSuffix(payload, []byte{'\n'})
		if len(line) == 0 {
			return nil, fmt.Errorf("%w: empty command packet", ErrPushMalformedCommand)
		}

		if bytes.Equal(line, []byte("push-cert")) ||
			bytes.HasPrefix(line, []byte("push-cert\x00")) ||
			bytes.HasPrefix(line, []byte("push-cert ")) {
			return nil, fmt.Errorf("%w: push certificates are not supported", ErrPushUnsupportedSection)
		}

		if rest, isShallow := bytes.CutPrefix(line, []byte("shallow ")); isShallow {
			if len(updates) > 0 {
				return nil, fmt.Errorf("%w: shallow line after ref update", ErrPushUnsupportedSection)
			}
			oid := string(rest)
			if !isHexOID(oid) {
				return nil, fmt.Errorf("%w: invalid shallow object ID", ErrPushMalformedCommand)
			}
			if oidLen == 0 {
				oidLen = len(oid)
			} else if len(oid) != oidLen {
				return nil, fmt.Errorf("%w: mixed object ID lengths", ErrPushMalformedCommand)
			}
			shallow = append(shallow, oid)
			continue
		}

		var cmdPart []byte
		if len(updates) == 0 {
			var capsPart []byte
			var hasNul bool
			cmdPart, capsPart, hasNul = bytes.Cut(line, []byte{0})
			if hasNul {
				if bytes.IndexByte(capsPart, 0) >= 0 {
					return nil, fmt.Errorf("%w: multiple NUL bytes in capabilities", ErrPushMalformedCommand)
				}
				var capErr error
				caps, capErr = parsePushCapabilities(string(capsPart))
				if capErr != nil {
					return nil, capErr
				}
			}
		} else {
			if bytes.IndexByte(line, 0) >= 0 {
				return nil, fmt.Errorf("%w: unexpected NUL byte in ref update", ErrPushMalformedCommand)
			}
			cmdPart = line
		}

		fields := strings.Split(string(cmdPart), " ")
		if len(fields) == 0 || !isHexOID(fields[0]) {
			return nil, fmt.Errorf("%w: unrecognized command line", ErrPushUnsupportedSection)
		}
		if len(fields) != 3 {
			return nil, fmt.Errorf("%w: expected old-oid new-oid ref", ErrPushMalformedCommand)
		}
		oldOID, newOID, ref := fields[0], fields[1], fields[2]
		if !isHexOID(newOID) || len(oldOID) != len(newOID) {
			return nil, fmt.Errorf("%w: invalid object ID in ref update", ErrPushMalformedCommand)
		}
		if oidLen == 0 {
			oidLen = len(oldOID)
		} else if len(oldOID) != oidLen {
			return nil, fmt.Errorf("%w: mixed object ID lengths", ErrPushMalformedCommand)
		}
		if ref == "" {
			return nil, fmt.Errorf("%w: empty ref name", ErrPushMalformedCommand)
		}
		if _, dup := seenRefs[ref]; dup {
			return nil, fmt.Errorf("%w: %q", ErrPushDuplicateRef, ref)
		}
		seenRefs[ref] = struct{}{}
		updates = append(updates, RefUpdate{
			OldOID: oldOID,
			NewOID: newOID,
			Ref:    ref,
		})
	}

	// Validate push-options framing and NUL-byte rules without allocating
	// per-option strings; raw bytes are already buffered in raw for forwarding.
	if caps.PushOptions && len(updates) > 0 {
		for {
			payload, isFlush, _, err := readPacket(false)
			if err != nil {
				return nil, err
			}
			if isFlush {
				break
			}
			opt := bytes.TrimSuffix(payload, []byte{'\n'})
			if bytes.IndexByte(opt, 0) >= 0 {
				return nil, fmt.Errorf("%w: NUL byte in push option", ErrPushMalformedCommand)
			}
		}
	}

	return &pushCommandList{
		Shallow:  shallow,
		Updates:  updates,
		Caps:     caps,
		RawBytes: raw.Bytes(),
	}, nil
}

// parsePushCapabilities parses the space-separated capability list after the
// NUL byte on the first receive-pack command line using git's token rules:
// tokens are delimited strictly by ASCII space (' '), and each capability name
// matches both bare `name` and `name=value` forms (matching git's
// parse_feature_request). Unrecognized capabilities fail closed so any unknown
// framing extension is never misframed.
func parsePushCapabilities(raw string) (pushCapabilities, error) {
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x20 || raw[i] == 0x7f {
			return pushCapabilities{}, fmt.Errorf("%w: control character in capability list", ErrPushMalformedCommand)
		}
	}
	var caps pushCapabilities
	for tok := range strings.SplitSeq(raw, " ") {
		if tok == "" {
			continue
		}
		name, _, _ := strings.Cut(tok, "=")
		if name == "" {
			return pushCapabilities{}, fmt.Errorf("%w: empty capability name", ErrPushMalformedCommand)
		}
		switch name {
		case "report-status":
			caps.ReportStatus = true
		case "report-status-v2":
			caps.ReportStatusV2 = true
		case "side-band-64k":
			caps.SideBand64k = true
		case "push-options":
			caps.PushOptions = true
		case "atomic":
			caps.Atomic = true
		case "quiet":
			caps.Quiet = true
		case "side-band", "agent", "object-format", "session-id", "ofs-delta", "delete-refs", "no-thin", "no-progress":
			// Known receive-pack capabilities that do not alter command/pack or
			// report-status framing (receive-pack only enables side-band framing
			// for side-band-64k).
		default:
			return pushCapabilities{}, fmt.Errorf("%w: unsupported capability %q", ErrPushUnsupportedSection, name)
		}
	}
	return caps, nil
}

// ValidateTagRef enforces that ref is a valid `refs/tags/<tag>` ref name
// and returns the tag name without the `refs/tags/` prefix.
func ValidateTagRef(ref string) (string, error) {
	tag, ok := strings.CutPrefix(ref, "refs/tags/")
	if !ok {
		return "", fmt.Errorf("ref %q is not a tag under refs/tags/", ref)
	}
	if err := validateBranchSuffix(tag); err != nil {
		return "", fmt.Errorf("invalid tag name in %q: %w", ref, err)
	}
	return tag, nil
}

type pushRefDecision struct {
	Ref     string
	Allowed bool
	Reason  string
	Message string
}

// evaluatePushUpdates checks each ref update using only fields present in the
// receive-pack command list (ref namespace, ref name syntax, own/foreign agent
// prefix, deletes, and tags). Deletes and tags are always refused; per-branch
// grant authorization runs next.
func evaluatePushUpdates(updates []RefUpdate, branchPrefix agentpki.BranchPrefix) (branches []string, decisions []pushRefDecision, firstReason string, allAllowed bool) {
	decisions = make([]pushRefDecision, len(updates))
	allAllowed = true

	deny := func(i int, ref, reason, msg string) {
		decisions[i] = pushRefDecision{
			Ref:     ref,
			Allowed: false,
			Reason:  reason,
			Message: msg,
		}
		if allAllowed {
			firstReason = reason
			allAllowed = false
		}
	}

	for i, u := range updates {
		switch {
		case strings.HasPrefix(u.Ref, "refs/heads/"):
			branch, err := ValidateBranchRef(u.Ref)
			if err != nil {
				deny(i, u.Ref, "disallowed_ref", "gateway: "+err.Error())
				continue
			}
			if branchPrefix.OwnsBranch(branch) {
				if err := ValidateAgentBranchRef(branchPrefix, u.Ref); err != nil {
					deny(i, u.Ref, "disallowed_ref", "gateway: "+err.Error())
					continue
				}
			} else if branchPrefix.IsForeignAgentBranch(branch) {
				deny(i, u.Ref, "disallowed_ref", fmt.Sprintf("gateway: ref %q is outside allowed prefix %q", u.Ref, branchPrefix.RefsPrefix()))
				continue
			}
			if IsZeroOID(u.NewOID) {
				deny(i, u.Ref, "delete_denied", "gateway: branch deletion is not allowed")
				continue
			}
			decisions[i] = pushRefDecision{Ref: u.Ref, Allowed: true}
			branches = append(branches, branch)

		case strings.HasPrefix(u.Ref, "refs/tags/"):
			if _, err := ValidateTagRef(u.Ref); err != nil {
				deny(i, u.Ref, "disallowed_ref", "gateway: "+err.Error())
				continue
			}
			if IsZeroOID(u.NewOID) {
				deny(i, u.Ref, "delete_denied", "gateway: tag deletion is not allowed")
			} else if !IsZeroOID(u.OldOID) {
				deny(i, u.Ref, "tag_update_denied", "gateway: updating existing tags is not allowed")
			} else {
				deny(i, u.Ref, "tag_denied", "gateway: pushing tags is not allowed")
			}

		default:
			deny(i, u.Ref, "disallowed_ref", fmt.Sprintf("gateway: ref %q is not under refs/heads/ or refs/tags/", u.Ref))
		}
	}

	return branches, decisions, firstReason, allAllowed
}

const (
	maxSideBandPktLen = 65520
	maxSideBandChunk  = maxSideBandPktLen - 5 // 65520 - 4 (length) - 1 (band byte)
)

func hex4(dst []byte, n int) {
	const digits = "0123456789abcdef"
	dst[0] = digits[(n>>12)&0xf]
	dst[1] = digits[(n>>8)&0xf]
	dst[2] = digits[(n>>4)&0xf]
	dst[3] = digits[n&0xf]
}

// sideBandWriter streams bytes into Git side-band-64k channel-1 pkt-lines,
// buffering at most maxSideBandChunk (65515) bytes at a time.
type sideBandWriter struct {
	w   io.Writer
	buf [maxSideBandPktLen]byte
	n   int // buffered payload bytes in buf[5 : 5+n]
}

func (s *sideBandWriter) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		copied := copy(s.buf[5+s.n:maxSideBandPktLen], p)
		s.n += copied
		total += copied
		p = p[copied:]
		if s.n == maxSideBandChunk {
			if err := s.flush(); err != nil {
				return total, err
			}
		}
	}
	return total, nil
}

func (s *sideBandWriter) flush() error {
	if s.n == 0 {
		return nil
	}
	pktLen := 5 + s.n
	hex4(s.buf[:4], pktLen)
	s.buf[4] = 1 // side-band channel 1: pack/status data
	_, err := s.w.Write(s.buf[:pktLen])
	s.n = 0
	return err
}

// writeReportStatus writes a receive-pack report-status / report-status-v2
// refusal (`unpack ok` followed by `ng <ref> <message>` lines and flush),
// framed on side-band channel 1 when the client negotiated side-band-64k.
// Refusal pkt-lines are emitted incrementally with fixed O(1) buffer space.
func writeReportStatus(w io.Writer, caps pushCapabilities, decisions []pushRefDecision) error {
	var (
		out io.Writer = w
		sb  *sideBandWriter
	)
	if caps.SideBand64k {
		sb = &sideBandWriter{w: w}
		out = sb
	}

	var pktBuf [maxPktLineLen]byte
	writeLine := func(ref, msg string) error {
		n := 4
		appendBytes := func(s string) {
			avail := maxPktLineLen - 1 - n // reserve 1 byte for trailing '\n'
			if avail <= 0 {
				return
			}
			if len(s) > avail {
				s = s[:avail]
			}
			n += copy(pktBuf[n:], s)
		}
		appendBytes("ng ")
		appendBytes(ref)
		appendBytes(" ")
		avail := maxPktLineLen - 1 - n
		if len(msg) > avail {
			msg = msg[:avail]
		}
		for i := range len(msg) {
			c := msg[i]
			if c == '\r' || c == '\n' || c == 0 {
				c = ' '
			}
			pktBuf[n] = c
			n++
		}
		pktBuf[n] = '\n'
		n++
		hex4(pktBuf[:4], n)
		_, err := out.Write(pktBuf[:n])
		return err
	}

	if _, err := io.WriteString(out, "000eunpack ok\n"); err != nil {
		return err
	}
	for _, d := range decisions {
		msg := d.Message
		if d.Allowed || msg == "" {
			msg = "gateway: push rejected because another ref was denied"
		}
		if err := writeLine(d.Ref, msg); err != nil {
			return err
		}
	}
	if _, err := io.WriteString(out, "0000"); err != nil {
		return err
	}
	if sb != nil {
		if err := sb.flush(); err != nil {
			return err
		}
		_, err := io.WriteString(w, "0000")
		return err
	}
	return nil
}
