package gitgw

import (
	"bytes"
	"errors"
	"fmt"
	"hash/maphash"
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
	Caps         pushCapabilities
	RawBytes     []byte
	shallowCount int
	updateCount  int
}

func (p *pushCommandList) UpdateCount() int {
	if p == nil {
		return 0
	}
	return p.updateCount
}

func (p *pushCommandList) ShallowCount() int {
	if p == nil {
		return 0
	}
	return p.shallowCount
}

// ForEachUpdate lazily parses each ref update from p.RawBytes without copying
// command strings. The slices passed to fn alias p.RawBytes.
func (p *pushCommandList) ForEachUpdate(fn func(i int, oldOID, newOID, ref []byte) bool) {
	if p == nil || p.updateCount == 0 {
		return
	}
	buf := p.RawBytes
	idx := 0
	for len(buf) >= 4 {
		pktLen, ok := parsePktLineLen(buf[:4])
		if !ok || pktLen == 0 || pktLen < 4 || pktLen > len(buf) {
			return
		}
		payload := buf[4:pktLen]
		buf = buf[pktLen:]

		line := bytes.TrimSuffix(payload, []byte{'\n'})
		if bytes.HasPrefix(line, []byte("shallow ")) {
			continue
		}
		cmdPart := line
		if idx == 0 {
			cmdPart, _, _ = bytes.Cut(line, []byte{0})
		}
		sp1 := bytes.IndexByte(cmdPart, ' ')
		if sp1 < 0 {
			return
		}
		rest := cmdPart[sp1+1:]
		sp2 := bytes.IndexByte(rest, ' ')
		if sp2 < 0 {
			return
		}
		oldOID := cmdPart[:sp1]
		newOID := rest[:sp2]
		ref := rest[sp2+1:]
		if !fn(idx, oldOID, newOID, ref) {
			return
		}
		idx++
	}
}

// ForEachShallow lazily parses each shallow OID from p.RawBytes without copying
// strings. The slice passed to fn aliases p.RawBytes.
func (p *pushCommandList) ForEachShallow(fn func(oid []byte) bool) {
	if p == nil || p.shallowCount == 0 {
		return
	}
	buf := p.RawBytes
	for len(buf) >= 4 {
		pktLen, ok := parsePktLineLen(buf[:4])
		if !ok || pktLen == 0 || pktLen < 4 || pktLen > len(buf) {
			return
		}
		payload := buf[4:pktLen]
		buf = buf[pktLen:]

		line := bytes.TrimSuffix(payload, []byte{'\n'})
		rest, isShallow := bytes.CutPrefix(line, []byte("shallow "))
		if !isShallow {
			return
		}
		if !fn(rest) {
			return
		}
	}
}

// Updates materializes the ref updates from p.RawBytes.
func (p *pushCommandList) Updates() []RefUpdate {
	if p == nil || p.updateCount == 0 {
		return nil
	}
	out := make([]RefUpdate, 0, p.updateCount)
	p.ForEachUpdate(func(_ int, oldOID, newOID, ref []byte) bool {
		out = append(out, RefUpdate{
			OldOID: string(oldOID),
			NewOID: string(newOID),
			Ref:    string(ref),
		})
		return true
	})
	return out
}

// Shallow materializes the shallow OIDs from p.RawBytes.
func (p *pushCommandList) Shallow() []string {
	if p == nil || p.shallowCount == 0 {
		return nil
	}
	out := make([]string, 0, p.shallowCount)
	p.ForEachShallow(func(oid []byte) bool {
		out = append(out, string(oid))
		return true
	})
	return out
}

func isHexOIDBytes(b []byte) bool {
	if len(b) != 40 && len(b) != 64 {
		return false
	}
	for _, c := range b {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func isZeroOIDBytes(b []byte) bool {
	if len(b) != 40 && len(b) != 64 {
		return false
	}
	for _, c := range b {
		if c != '0' {
			return false
		}
	}
	return true
}

// parsePushCommands reads the client's receive-pack command section (optional
// shallow lines, ref update lines with capabilities on the first line, flush)
// and optional push-options section (when negotiated, up to its flush) from r.
// It reads exact pkt-line byte counts without reading ahead into the packfile,
// and captures only the unmodified raw bytes so retained memory matches the
// wire size while commands are parsed lazily from RawBytes.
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
	type refSpan struct {
		start uint32
		end   uint32
	}
	var (
		raw          []byte
		oidLen       int
		shallowCount int
		updateCount  int
		caps         pushCapabilities
		hasher       maphash.Hash
		seenRefs     = make(map[uint64]refSpan)
		collisions   map[uint64][]refSpan
		lenBuf       [4]byte
	)

	growRaw := func(need int) {
		target := len(raw) + need
		if cap(raw) >= target {
			return
		}
		newCap := max(cap(raw)+cap(raw)/4, 256)
		if newCap < target {
			newCap = target
		}
		if newCap > limit {
			newCap = limit
		}
		next := make([]byte, len(raw), newCap)
		copy(next, raw)
		raw = next
	}

	readPacket := func(allowInitialEOF bool) (payloadStart, payloadEnd int, isFlush, initialEOF bool, err error) {
		rem := limit - len(raw)
		if rem < 4 {
			// Even a 4-byte flush cannot fit within limit. Probe at most rem+1
			// bytes so truncated <=limit inputs still report malformed pkt-line
			// while oversized inputs fail immediately without reading past limit+1.
			probe := lenBuf[:rem+1]
			n, rerr := io.ReadFull(r, probe)
			if rerr != nil {
				if allowInitialEOF && errors.Is(rerr, io.EOF) && n == 0 && len(raw) == 0 {
					return 0, 0, false, true, nil
				}
				return 0, 0, false, false, fmt.Errorf("%w: unexpected EOF reading packet length", ErrPushMalformedPktLine)
			}
			return 0, 0, false, false, fmt.Errorf("%w: exceeds %d bytes", ErrPushCommandListTooLarge, limit)
		}
		n, rerr := io.ReadFull(r, lenBuf[:])
		if rerr != nil {
			if allowInitialEOF && errors.Is(rerr, io.EOF) && n == 0 && len(raw) == 0 {
				return 0, 0, false, true, nil
			}
			return 0, 0, false, false, fmt.Errorf("%w: unexpected EOF reading packet length", ErrPushMalformedPktLine)
		}
		pktLen, ok := parsePktLineLen(lenBuf[:])
		if !ok || pktLen == 3 || pktLen > maxPktLineLen {
			return 0, 0, false, false, fmt.Errorf("%w: invalid packet length %q", ErrPushMalformedPktLine, string(lenBuf[:]))
		}
		if pktLen == 1 || pktLen == 2 {
			return 0, 0, false, false, fmt.Errorf("%w: unexpected packet %04x", ErrPushUnsupportedSection, pktLen)
		}
		if pktLen == 0 {
			growRaw(4)
			raw = append(raw, lenBuf[:]...)
			return 0, 0, true, false, nil
		}
		if len(raw)+pktLen > limit {
			return 0, 0, false, false, fmt.Errorf("%w: exceeds %d bytes", ErrPushCommandListTooLarge, limit)
		}
		growRaw(pktLen)
		pktStart := len(raw)
		raw = append(raw, lenBuf[:]...)
		payloadStart = len(raw)
		payloadEnd = pktStart + pktLen
		raw = raw[:payloadEnd]
		if _, perr := io.ReadFull(r, raw[payloadStart:payloadEnd]); perr != nil {
			raw = raw[:pktStart]
			return 0, 0, false, false, fmt.Errorf("%w: truncated packet payload", ErrPushMalformedPktLine)
		}
		return payloadStart, payloadEnd, false, false, nil
	}

	for {
		payloadStart, payloadEnd, isFlush, initialEOF, err := readPacket(true)
		if err != nil {
			return nil, err
		}
		if initialEOF {
			return &pushCommandList{}, nil
		}
		if isFlush {
			break
		}

		payload := raw[payloadStart:payloadEnd]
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
			if updateCount > 0 {
				return nil, fmt.Errorf("%w: shallow line after ref update", ErrPushUnsupportedSection)
			}
			if !isHexOIDBytes(rest) {
				return nil, fmt.Errorf("%w: invalid shallow object ID", ErrPushMalformedCommand)
			}
			if oidLen == 0 {
				oidLen = len(rest)
			} else if len(rest) != oidLen {
				return nil, fmt.Errorf("%w: mixed object ID lengths", ErrPushMalformedCommand)
			}
			shallowCount++
			continue
		}

		var cmdPart []byte
		if updateCount == 0 {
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

		sp1 := bytes.IndexByte(cmdPart, ' ')
		if sp1 < 0 {
			if !isHexOIDBytes(cmdPart) {
				return nil, fmt.Errorf("%w: unrecognized command line", ErrPushUnsupportedSection)
			}
			return nil, fmt.Errorf("%w: expected old-oid new-oid ref", ErrPushMalformedCommand)
		}
		oldOID := cmdPart[:sp1]
		if !isHexOIDBytes(oldOID) {
			return nil, fmt.Errorf("%w: unrecognized command line", ErrPushUnsupportedSection)
		}
		rest := cmdPart[sp1+1:]
		sp2 := bytes.IndexByte(rest, ' ')
		if sp2 < 0 {
			return nil, fmt.Errorf("%w: expected old-oid new-oid ref", ErrPushMalformedCommand)
		}
		newOID := rest[:sp2]
		ref := rest[sp2+1:]
		if bytes.IndexByte(ref, ' ') >= 0 {
			return nil, fmt.Errorf("%w: expected old-oid new-oid ref", ErrPushMalformedCommand)
		}
		if !isHexOIDBytes(newOID) || len(oldOID) != len(newOID) {
			return nil, fmt.Errorf("%w: invalid object ID in ref update", ErrPushMalformedCommand)
		}
		if oidLen == 0 {
			oidLen = len(oldOID)
		} else if len(oldOID) != oidLen {
			return nil, fmt.Errorf("%w: mixed object ID lengths", ErrPushMalformedCommand)
		}
		if len(ref) == 0 {
			return nil, fmt.Errorf("%w: empty ref name", ErrPushMalformedCommand)
		}

		refStart := uint32(payloadStart + sp1 + 1 + sp2 + 1)
		refEnd := refStart + uint32(len(ref))
		hasher.Reset()
		_, _ = hasher.Write(ref)
		h := hasher.Sum64()
		if existing, found := seenRefs[h]; found {
			if bytes.Equal(raw[existing.start:existing.end], ref) {
				return nil, fmt.Errorf("%w: %q", ErrPushDuplicateRef, string(ref))
			}
			for _, extra := range collisions[h] {
				if bytes.Equal(raw[extra.start:extra.end], ref) {
					return nil, fmt.Errorf("%w: %q", ErrPushDuplicateRef, string(ref))
				}
			}
			if collisions == nil {
				collisions = make(map[uint64][]refSpan)
			}
			collisions[h] = append(collisions[h], refSpan{start: refStart, end: refEnd})
		} else {
			seenRefs[h] = refSpan{start: refStart, end: refEnd}
		}
		updateCount++
	}

	// Validate push-options framing and NUL-byte rules without allocating
	// per-option strings; raw bytes are already buffered in raw for forwarding.
	if caps.PushOptions && updateCount > 0 {
		for {
			payloadStart, payloadEnd, isFlush, _, err := readPacket(false)
			if err != nil {
				return nil, err
			}
			if isFlush {
				break
			}
			opt := bytes.TrimSuffix(raw[payloadStart:payloadEnd], []byte{'\n'})
			if bytes.IndexByte(opt, 0) >= 0 {
				return nil, fmt.Errorf("%w: NUL byte in push option", ErrPushMalformedCommand)
			}
		}
	}

	return &pushCommandList{
		Caps:         caps,
		RawBytes:     raw,
		shallowCount: shallowCount,
		updateCount:  updateCount,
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

// evaluatePushCommandList checks each ref update lazily from cmds.RawBytes
// without materializing a full []RefUpdate copy on the allowed path.
func evaluatePushCommandList(cmds *pushCommandList, branchPrefix agentpki.BranchPrefix) (branches []string, decisions []pushRefDecision, firstReason string, allAllowed bool) {
	allAllowed = true
	deny := func(i int, ref, reason, msg string) {
		if decisions == nil {
			decisions = make([]pushRefDecision, cmds.UpdateCount())
			cmds.ForEachUpdate(func(j int, _, _, prevRef []byte) bool {
				if j >= i {
					return false
				}
				decisions[j] = pushRefDecision{Ref: string(prevRef), Allowed: true}
				return true
			})
		}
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

	cmds.ForEachUpdate(func(i int, oldOID, newOID, refBytes []byte) bool {
		ref := string(refBytes)
		switch {
		case bytes.HasPrefix(refBytes, []byte("refs/heads/")):
			branch, err := ValidateBranchRef(ref)
			if err != nil {
				deny(i, ref, "disallowed_ref", "gateway: "+err.Error())
				return true
			}
			if branchPrefix.OwnsBranch(branch) {
				if err := ValidateAgentBranchRef(branchPrefix, ref); err != nil {
					deny(i, ref, "disallowed_ref", "gateway: "+err.Error())
					return true
				}
			} else if branchPrefix.IsForeignAgentBranch(branch) {
				deny(i, ref, "disallowed_ref", fmt.Sprintf("gateway: ref %q is outside allowed prefix %q", ref, branchPrefix.RefsPrefix()))
				return true
			}
			if isZeroOIDBytes(newOID) {
				deny(i, ref, "delete_denied", "gateway: branch deletion is not allowed")
				return true
			}
			if decisions != nil {
				decisions[i] = pushRefDecision{Ref: ref, Allowed: true}
			}
			branches = append(branches, branch)

		case bytes.HasPrefix(refBytes, []byte("refs/tags/")):
			if _, err := ValidateTagRef(ref); err != nil {
				deny(i, ref, "disallowed_ref", "gateway: "+err.Error())
				return true
			}
			if isZeroOIDBytes(newOID) {
				deny(i, ref, "delete_denied", "gateway: tag deletion is not allowed")
			} else if !isZeroOIDBytes(oldOID) {
				deny(i, ref, "tag_update_denied", "gateway: updating existing tags is not allowed")
			} else {
				deny(i, ref, "tag_denied", "gateway: pushing tags is not allowed")
			}

		default:
			deny(i, ref, "disallowed_ref", fmt.Sprintf("gateway: ref %q is not under refs/heads/ or refs/tags/", ref))
		}
		return true
	})

	return branches, decisions, firstReason, allAllowed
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
