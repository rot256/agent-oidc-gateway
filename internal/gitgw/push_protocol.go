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
	// ErrPushHeaderTooLarge indicates the receive-pack command list and push
	// options exceeded maxPreReceiveBytes.
	ErrPushHeaderTooLarge = errors.New("push command list exceeds size limit")
	// ErrPushTooManyRefs indicates a single push updated more than maxPreReceiveLines refs.
	ErrPushTooManyRefs = errors.New("too many ref updates in single push")
	// ErrPushMalformedPktLine indicates invalid git pkt-line framing in a push.
	ErrPushMalformedPktLine = errors.New("malformed git pkt-line in push")
	// ErrPushUnsupportedSection indicates an unrecognized or unsupported push
	// protocol section (such as push-cert or a non-flush special packet).
	ErrPushUnsupportedSection = errors.New("unsupported push protocol section")
	// ErrPushMalformedCommand indicates a syntactically invalid ref update command.
	ErrPushMalformedCommand = errors.New("malformed ref update command")
	// ErrPushDuplicateRef indicates the same ref appeared more than once in one push.
	ErrPushDuplicateRef = errors.New("duplicate ref in push")
)

type pushCapabilities struct {
	ReportStatus   bool
	ReportStatusV2 bool
	SideBand64k    bool
	SideBand       bool
	PushOptions    bool
	Atomic         bool
	Quiet          bool
}

func (c pushCapabilities) supportsReportStatus() bool {
	return c.ReportStatus || c.ReportStatusV2
}

type pushCommandList struct {
	Shallow     []string
	Updates     []RefUpdate
	PushOptions []string
	Caps        pushCapabilities
	RawBytes    []byte
}

// parsePushCommands reads the client's receive-pack command section (optional
// shallow lines, ref update lines with capabilities on the first line, flush)
// and optional push-options section (when negotiated, up to its flush) from r.
// It reads exact pkt-line byte counts without reading ahead into the packfile,
// and captures the unmodified raw bytes for forwarding when policy allows.
func parsePushCommands(r io.Reader, maxBytes int) (*pushCommandList, error) {
	if maxBytes <= 0 {
		return nil, ErrPushHeaderTooLarge
	}

	var (
		raw        bytes.Buffer
		totalBytes int
		oidLen     int
		shallow    []string
		updates    []RefUpdate
		caps       pushCapabilities
		seenRefs   = make(map[string]struct{})
		lenBuf     [4]byte
	)

	readPacket := func(allowInitialEOF bool) (payload []byte, isFlush bool, initialEOF bool, err error) {
		if totalBytes+4 > maxBytes {
			return nil, false, false, ErrPushHeaderTooLarge
		}
		n, rerr := io.ReadFull(r, lenBuf[:])
		if rerr != nil {
			if allowInitialEOF && errors.Is(rerr, io.EOF) && n == 0 && totalBytes == 0 {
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
			totalBytes += 4
			return nil, true, false, nil
		}
		if totalBytes+pktLen > maxBytes {
			return nil, false, false, ErrPushHeaderTooLarge
		}
		payload = make([]byte, pktLen-4)
		if _, perr := io.ReadFull(r, payload); perr != nil {
			return nil, false, false, fmt.Errorf("%w: truncated packet payload", ErrPushMalformedPktLine)
		}
		raw.Write(lenBuf[:])
		raw.Write(payload)
		totalBytes += pktLen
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

		if len(updates) >= maxPreReceiveLines {
			return nil, ErrPushTooManyRefs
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

	var pushOpts []string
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
			pushOpts = append(pushOpts, string(opt))
		}
	}

	return &pushCommandList{
		Shallow:     shallow,
		Updates:     updates,
		PushOptions: pushOpts,
		Caps:        caps,
		RawBytes:    raw.Bytes(),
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
		case "side-band":
			caps.SideBand = true
		case "push-options":
			caps.PushOptions = true
		case "atomic":
			caps.Atomic = true
		case "quiet":
			caps.Quiet = true
		case "agent", "object-format", "session-id", "ofs-delta", "delete-refs", "no-thin", "no-progress":
			// Known receive-pack capabilities that do not alter command/pack framing.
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

type pushPolicyRules struct {
	BranchPrefix      agentpki.BranchPrefix
	AllowBranchDelete bool
	AllowTagCreate    bool
	AllowTagUpdate    bool
	AllowTagDelete    bool
}

type pushRefDecision struct {
	Ref     string
	Allowed bool
	Reason  string
	Message string
}

// evaluatePushUpdates checks each ref update using only fields present in the
// receive-pack command list (ref namespace, ref name syntax, own/foreign agent
// prefix, delete, and tag rules). Per-branch grant authorization runs next.
func evaluatePushUpdates(updates []RefUpdate, rules pushPolicyRules) (branches []string, decisions []pushRefDecision, firstReason string, allAllowed bool) {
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
			if rules.BranchPrefix.OwnsBranch(branch) {
				if err := ValidateAgentBranchRef(rules.BranchPrefix, u.Ref); err != nil {
					deny(i, u.Ref, "disallowed_ref", "gateway: "+err.Error())
					continue
				}
			} else if rules.BranchPrefix.IsForeignAgentBranch(branch) {
				deny(i, u.Ref, "disallowed_ref", fmt.Sprintf("gateway: ref %q is outside allowed prefix %q", u.Ref, rules.BranchPrefix.RefsPrefix()))
				continue
			}
			if IsZeroOID(u.NewOID) && !rules.AllowBranchDelete {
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
				if !rules.AllowTagDelete {
					deny(i, u.Ref, "delete_denied", "gateway: tag deletion is not allowed")
					continue
				}
			} else if !IsZeroOID(u.OldOID) {
				if !rules.AllowTagUpdate {
					deny(i, u.Ref, "tag_update_denied", "gateway: updating existing tags is not allowed")
					continue
				}
			} else if !rules.AllowTagCreate {
				deny(i, u.Ref, "tag_denied", "gateway: pushing tags is not allowed")
				continue
			}
			decisions[i] = pushRefDecision{Ref: u.Ref, Allowed: true}

		default:
			deny(i, u.Ref, "disallowed_ref", fmt.Sprintf("gateway: ref %q is not under refs/heads/ or refs/tags/", u.Ref))
		}
	}

	return branches, decisions, firstReason, allAllowed
}

func appendPktLine(dst []byte, payload string) []byte {
	return append(fmt.Appendf(dst, "%04x", len(payload)+4), payload...)
}

func sanitizeStatusMessage(msg string) string {
	var b strings.Builder
	b.Grow(len(msg))
	for i := 0; i < len(msg); i++ {
		c := msg[i]
		if c == '\r' || c == '\n' || c == 0 {
			b.WriteByte(' ')
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// writeReportStatus writes a receive-pack report-status / report-status-v2
// refusal (`unpack ok` followed by `ng <ref> <message>` lines and flush),
// framed on side-band channel 1 when the client negotiated side-band.
func writeReportStatus(w io.Writer, caps pushCapabilities, decisions []pushRefDecision) error {
	var inner []byte
	inner = appendPktLine(inner, "unpack ok\n")
	for _, d := range decisions {
		msg := d.Message
		if d.Allowed || msg == "" {
			msg = "gateway: push rejected because another ref was denied"
		}
		line := "ng " + d.Ref + " " + sanitizeStatusMessage(msg) + "\n"
		if len(line)+4 > maxPktLineLen {
			line = line[:maxPktLineLen-4-1] + "\n"
		}
		inner = appendPktLine(inner, line)
	}
	inner = append(inner, "0000"...)

	if !caps.SideBand64k && !caps.SideBand {
		_, err := w.Write(inner)
		return err
	}

	maxChunk := 65515 // 65520 - 4 (length) - 1 (band byte)
	if !caps.SideBand64k {
		maxChunk = 995 // 1000 - 4 - 1
	}
	for len(inner) > 0 {
		chunk := inner
		if len(chunk) > maxChunk {
			chunk = inner[:maxChunk]
		}
		inner = inner[len(chunk):]
		pkt := make([]byte, 0, 5+len(chunk))
		pkt = fmt.Appendf(pkt, "%04x", 5+len(chunk))
		pkt = append(pkt, 1) // side-band channel 1: pack/status data
		pkt = append(pkt, chunk...)
		if _, err := w.Write(pkt); err != nil {
			return err
		}
	}
	_, err := io.WriteString(w, "0000")
	return err
}
