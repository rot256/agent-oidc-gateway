package gitgw

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"sync/atomic"
	"unicode"
	"unicode/utf8"

	"github.com/rot256/agent-oidc-gateway/internal/logscrub"
)

const (
	// Audit-log bounds for a single git_op or git_op_refs entry. These cap
	// only per-entry size written to logs and retained in the in-memory ring
	// buffer; pushes exceeding maxLoggedRefs emit git_op_refs continuation
	// entries so every ref, refusal, and upstream status is recorded, and
	// relayed git traffic is never limited.
	maxLoggedRefs      = 20
	maxLoggedRefLen    = 300
	maxLoggedReasonLen = 256
	loggedRefHashBytes = 16 // 128-bit SHA-256 prefix (32 lowercase hex chars)
)

var fallbackOpSeq atomic.Uint64

func newOpID() string {
	id, err := randomHex(8)
	if err != nil {
		return fmt.Sprintf("op-%016x", fallbackOpSeq.Add(1))
	}
	return id
}

const hexDigits = "0123456789abcdef"

// nextEscapedLogUnit returns the logged representation of the next rune or
// invalid byte starting at s[i], its serialized byte length in slog's JSON
// string encoding (where '"' and '\' expand to 2 bytes), and the number of
// input bytes consumed from s.
//
// Printable ASCII (except '\') and valid printable UTF-8 runes pass through
// unchanged. Literal '\' is escaped as "\\" and ASCII control bytes, DEL,
// invalid UTF-8 bytes, and non-printable Unicode runes (including C1 controls,
// U+2028/U+2029, and format/bidi controls) are rendered as \xNN per raw byte so
// each formatted ref (<= maxLoggedRefLen) and reason (<= maxLoggedReasonLen) is
// single-line, printable, valid UTF-8, and bounded in serialized JSON size.
// Secret redaction runs before escaping and composition, so auditlog passes the
// composed elements through unchanged without expanding them past those bounds.
func nextEscapedLogUnit(s string, i int) (unit string, jsonLen int, consumed int) {
	b := s[i]
	if b < utf8.RuneSelf {
		switch {
		case b == '\\':
			return `\\`, 4, 1
		case b == '"':
			return `"`, 2, 1
		case b >= 0x20 && b <= 0x7e:
			return s[i : i+1], 1, 1
		default:
			var esc [4]byte
			esc[0] = '\\'
			esc[1] = 'x'
			esc[2] = hexDigits[b>>4]
			esc[3] = hexDigits[b&0x0f]
			return string(esc[:]), 5, 1
		}
	}
	r, size := utf8.DecodeRuneInString(s[i:])
	if r == utf8.RuneError && size == 1 {
		var esc [4]byte
		esc[0] = '\\'
		esc[1] = 'x'
		esc[2] = hexDigits[b>>4]
		esc[3] = hexDigits[b&0x0f]
		return string(esc[:]), 5, 1
	}
	if !unicode.IsPrint(r) {
		var esc [4 * utf8.UTFMax]byte
		n := 0
		for k := 0; k < size; k++ {
			c := s[i+k]
			esc[n] = '\\'
			esc[n+1] = 'x'
			esc[n+2] = hexDigits[c>>4]
			esc[n+3] = hexDigits[c&0x0f]
			n += 4
		}
		return string(esc[:n]), size * 5, size
	}
	return s[i : i+size], size, size
}

func truncateEscapedLogString(s string, maxLen int, withHash bool) string {
	if maxLen <= 0 {
		return ""
	}
	// Fast path for ordinary clean strings that fit within maxLen JSON bytes.
	if len(s) <= maxLen {
		clean := true
		jsonTotal := 0
		for i := 0; i < len(s); {
			b := s[i]
			if b < utf8.RuneSelf {
				if b == '\\' || b < 0x20 || b == 0x7f {
					clean = false
					break
				}
				if b == '"' {
					jsonTotal += 2
				} else {
					jsonTotal++
				}
				i++
				continue
			}
			r, size := utf8.DecodeRuneInString(s[i:])
			if (r == utf8.RuneError && size == 1) || !unicode.IsPrint(r) {
				clean = false
				break
			}
			jsonTotal += size
			i += size
		}
		if clean && jsonTotal <= maxLen {
			return s
		}
	}

	// Prefix the truncation marker with a single backslash so it cannot be
	// forged by literal input (nextEscapedLogUnit doubles literal backslashes
	// and uses \xNN for non-printable bytes). Account for the extra JSON escape
	// byte emitted for '\'.
	const ellipsis = `\...`
	suffixJSONLen := len(ellipsis) + 1
	if withHash {
		suffixJSONLen += 1 + loggedRefHashBytes*2
	}
	if maxLen <= suffixJSONLen {
		suffix := ellipsis
		if withHash {
			suffix = ellipsis + "#" + loggedRefHash(s)
		}
		if maxLen <= 1 {
			return ""
		}
		return suffix[:maxLen-1]
	}
	prefixLimit := maxLen - suffixJSONLen

	var b strings.Builder
	b.Grow(min(len(s), maxLen))
	totalJSON := 0
	prefixCut := 0
	truncated := false

	for i := 0; i < len(s); {
		unit, uJSON, consumed := nextEscapedLogUnit(s, i)
		if totalJSON+uJSON > maxLen {
			truncated = true
			break
		}
		b.WriteString(unit)
		totalJSON += uJSON
		if totalJSON <= prefixLimit {
			prefixCut = b.Len()
		}
		i += consumed
	}

	if !truncated {
		return b.String()
	}

	out := b.String()[:prefixCut]
	if withHash {
		return out + ellipsis + "#" + loggedRefHash(s)
	}
	return out + ellipsis
}

func loggedRefHash(rawRef string) string {
	sum := sha256.Sum256([]byte(rawRef))
	return hex.EncodeToString(sum[:loggedRefHashBytes])
}

func stripCRLF(s string) string {
	return strings.NewReplacer("\r", "", "\n", "").Replace(s)
}

func stripRefLayoutControls(s string) string {
	return strings.NewReplacer("\r", "", "\n", "", "\t", "").Replace(s)
}

// refContainsSecret checks rawRef (before escaping) using logscrub's whole-value
// secret detector. Because valid git refs never contain CR/LF/TAB, any ref that
// does is also checked with those controls removed so newline- or tab-split
// tokens are redacted whole.
func refContainsSecret(rawRef string) bool {
	if logscrub.ContainsSecret(rawRef) {
		return true
	}
	if strings.ContainsAny(rawRef, "\r\n\t") {
		return logscrub.ContainsSecret(stripRefLayoutControls(rawRef))
	}
	return false
}

func reasonContainsSecret(rawReason string) bool {
	if logscrub.ContainsSecret(rawReason) {
		return true
	}
	if strings.ContainsAny(rawReason, "\r\n") {
		return logscrub.ContainsSecret(stripCRLF(rawReason))
	}
	return false
}

func truncateLogString(s string, maxLen int) string {
	return truncateEscapedLogString(s, maxLen, false)
}

// capRawReason bounds an unescaped upstream reason buffered inside
// reportStatusParser while preserving at least one unit past maxLen so
// truncateLogString still observes truncation without double-escaping.
func capRawReason(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	cut := maxLen + 1
	for cut < len(s) && !utf8.RuneStart(s[cut]) {
		cut++
	}
	return s[:cut]
}

// redactedRefPrefix and redactedReasonMarker start with a single backslash so
// literal values named "[REDACTED]..." or "\[REDACTED]..." cannot forge a
// redacted entry (escaping leaves the former unprefixed and doubles the
// backslash in the latter).
const (
	redactedRefPrefix    = `\[REDACTED]#`
	redactedReasonMarker = `\[REDACTED]`
)

func formatLoggedRef(ref string) string {
	if refContainsSecret(ref) {
		return redactedRefPrefix + loggedRefHash(ref)
	}
	out := truncateEscapedLogString(ref, maxLoggedRefLen, true)
	if logscrub.ContainsSecret(out) {
		return redactedRefPrefix + loggedRefHash(ref)
	}
	return out
}

func formatLoggedReason(reason string) string {
	if reasonContainsSecret(reason) {
		return redactedReasonMarker
	}
	out := truncateLogString(reason, maxLoggedReasonLen)
	if logscrub.ContainsSecret(out) {
		return redactedReasonMarker
	}
	return out
}

func formatLoggedRefUpdate(u RefUpdate) string {
	return formatLoggedRef(u.Ref) + ":" + shortOID(u.OldOID) + "->" + shortOID(u.NewOID)
}

func formatLoggedRefUpdates(updates []RefUpdate) []string {
	if len(updates) == 0 {
		return nil
	}
	out := make([]string, len(updates))
	for i, u := range updates {
		out[i] = formatLoggedRefUpdate(u)
	}
	return out
}

func formatLoggedRefusedRefs(decisions []pushRefDecision) []string {
	var out []string
	for _, d := range decisions {
		if d.Allowed {
			continue
		}
		entry := formatLoggedRef(d.Ref)
		if d.Reason != "" {
			entry += ": " + formatLoggedReason(d.Reason)
		}
		out = append(out, entry)
	}
	return out
}

func auditChunkCount(lengths ...int) int {
	maxLen := 0
	for _, n := range lengths {
		if n > maxLen {
			maxLen = n
		}
	}
	if maxLen == 0 {
		return 0
	}
	return (maxLen + maxLoggedRefs - 1) / maxLoggedRefs
}

func auditChunkSlice(items []string, chunkIdx int) []string {
	start := chunkIdx * maxLoggedRefs
	if start >= len(items) {
		return nil
	}
	return items[start:min(start+maxLoggedRefs, len(items))]
}

type pushAuditEntry struct {
	Client           string
	SessionID        string
	GrantID          string
	Repo             string
	Updates          []RefUpdate
	Decisions        []pushRefDecision
	Result           string
	Reason           string
	ExitStatus       int
	Unpack           string
	RefStatusOKCount int
	RefStatus        []string
	Warn             bool
}

func (h *Handler) logPushAudit(entry pushAuditEntry) {
	refs := formatLoggedRefUpdates(entry.Updates)
	refused := formatLoggedRefusedRefs(entry.Decisions)
	refStatuses := entry.RefStatus

	totalChunks := auditChunkCount(len(refs), len(refused), len(refStatuses))
	var opID string
	if totalChunks > 1 {
		opID = newOpID()
	}

	fields := []any{
		"session", entry.SessionID,
		"grant", entry.GrantID,
		"repo", entry.Repo,
		"direction", DirectionPush,
	}
	if totalChunks > 1 {
		fields = append(fields,
			"op_id", opID,
			"chunk", 1,
			"chunks", totalChunks,
		)
	}
	if len(entry.Updates) > 0 {
		fields = append(fields, "ref_count", len(entry.Updates))
	}
	if chunkRefs := auditChunkSlice(refs, 0); len(chunkRefs) > 0 {
		fields = append(fields, "refs", chunkRefs)
	}
	if chunkRefused := auditChunkSlice(refused, 0); len(chunkRefused) > 0 {
		fields = append(fields, "refused_refs", chunkRefused)
	}
	fields = append(fields,
		"result", entry.Result,
		"exit_status", entry.ExitStatus,
	)
	if entry.Reason != "" {
		fields = append(fields, "reason", entry.Reason)
	}
	if entry.Unpack != "" {
		fields = append(fields, "unpack", entry.Unpack)
	}
	if entry.RefStatusOKCount > 0 || len(refStatuses) > 0 {
		fields = append(fields, "ref_status_ok_count", entry.RefStatusOKCount)
	}
	if chunkStatuses := auditChunkSlice(refStatuses, 0); len(chunkStatuses) > 0 {
		fields = append(fields, "ref_status", chunkStatuses)
	}
	if entry.Warn {
		h.logWarn(entry.Client, "git_op", fields...)
	} else {
		h.logInfo(entry.Client, "git_op", fields...)
	}

	for chunkIdx := 1; chunkIdx < totalChunks; chunkIdx++ {
		cont := []any{
			"session", entry.SessionID,
			"grant", entry.GrantID,
			"repo", entry.Repo,
			"direction", DirectionPush,
			"op_id", opID,
			"chunk", chunkIdx + 1,
			"chunks", totalChunks,
		}
		if chunkRefs := auditChunkSlice(refs, chunkIdx); len(chunkRefs) > 0 {
			cont = append(cont, "refs", chunkRefs)
		}
		if chunkRefused := auditChunkSlice(refused, chunkIdx); len(chunkRefused) > 0 {
			cont = append(cont, "refused_refs", chunkRefused)
		}
		if chunkStatuses := auditChunkSlice(refStatuses, chunkIdx); len(chunkStatuses) > 0 {
			cont = append(cont, "ref_status", chunkStatuses)
		}
		if entry.Warn {
			h.logWarn(entry.Client, "git_op_refs", cont...)
		} else {
			h.logInfo(entry.Client, "git_op_refs", cont...)
		}
	}
}

type refPushStatus struct {
	Ref            string
	OK             bool
	Reason         string
	ReasonRedacted bool
}

type reportStatusSummary struct {
	UnpackSeen           bool
	UnpackOK             bool
	UnpackReason         string
	UnpackReasonRedacted bool
	Refs                 []refPushStatus
	Complete             bool
	Malformed            bool
	SideBandErrSeen      bool
}

// reportStatusParser passively parses git-receive-pack's report-status or
// report-status-v2 output (plain pkt-lines or side-band channel 1) as bytes
// stream to the agent. It buffers at most one inner pkt-line (bounded by git's
// maxPktLineLen protocol maximum; GitHub's own ref count and line limits apply),
// never mutates input slices, and never returns a write error so it cannot
// alter or interrupt the relayed byte stream.
type reportStatusParser struct {
	caps     pushCapabilities
	sideBand bool
	maxRefs  int

	// Outer side-band pkt-line framing state (used only when sideBand is true).
	outerLenBuf   [4]byte
	outerLenPos   int
	outerRem      int
	outerNeedBand bool
	outerBand     byte
	outerDone     bool

	// Inner report-status pkt-line framing state.
	innerLenBuf [4]byte
	innerLenPos int
	innerRem    int
	lineBuf     []byte
	innerDone   bool

	// Parsed summary state.
	unpackSeen           bool
	unpackOK             bool
	unpackReason         string
	unpackReasonRedacted bool
	refs                 []refPushStatus
	malformed            bool
	sideBandErrSeen      bool
}

func newReportStatusParser(caps pushCapabilities, maxRefs int) *reportStatusParser {
	return &reportStatusParser{
		caps:     caps,
		sideBand: caps.SideBand64k,
		maxRefs:  maxRefs,
	}
}

// Write implements io.Writer. It inspects p in place and always returns len(p), nil.
func (s *reportStatusParser) Write(p []byte) (int, error) {
	origLen := len(p)
	if s.malformed {
		return origLen, nil
	}
	if !s.sideBand {
		s.feedInner(p)
		return origLen, nil
	}
	if s.outerDone {
		return origLen, nil
	}

	for len(p) > 0 && !s.malformed && !s.outerDone {
		if s.outerRem == 0 {
			n := copy(s.outerLenBuf[s.outerLenPos:], p)
			s.outerLenPos += n
			p = p[n:]
			if s.outerLenPos < 4 {
				break
			}
			s.outerLenPos = 0
			pktLen, ok := parsePktLineLen(s.outerLenBuf[:])
			if !ok || pktLen == 1 || pktLen == 2 || pktLen == 3 || pktLen == 4 || pktLen > maxPktLineLen {
				s.malformed = true
				break
			}
			if pktLen == 0 {
				s.outerDone = true
				break
			}
			s.outerRem = pktLen - 4
			s.outerNeedBand = true
			continue
		}

		if s.outerNeedBand {
			s.outerBand = p[0]
			p = p[1:]
			s.outerRem--
			s.outerNeedBand = false
			if s.outerBand < 1 || s.outerBand > 3 {
				s.malformed = true
				break
			}
			if s.outerBand == 3 {
				s.sideBandErrSeen = true
			}
			continue
		}

		n := min(len(p), s.outerRem)
		chunk := p[:n]
		p = p[n:]
		s.outerRem -= n
		if s.outerBand == 1 {
			s.feedInner(chunk)
		}
	}
	return origLen, nil
}

func (s *reportStatusParser) feedInner(p []byte) {
	for len(p) > 0 && !s.malformed && !s.innerDone {
		if s.innerRem == 0 {
			n := copy(s.innerLenBuf[s.innerLenPos:], p)
			s.innerLenPos += n
			p = p[n:]
			if s.innerLenPos < 4 {
				break
			}
			s.innerLenPos = 0
			pktLen, ok := parsePktLineLen(s.innerLenBuf[:])
			if !ok || pktLen == 1 || pktLen == 2 || pktLen == 3 || pktLen == 4 || pktLen > maxPktLineLen {
				s.malformed = true
				break
			}
			if pktLen == 0 {
				s.innerDone = true
				break
			}
			s.innerRem = pktLen - 4
			s.lineBuf = s.lineBuf[:0]
			continue
		}

		n := min(len(p), s.innerRem)
		chunk := p[:n]
		p = p[n:]
		s.innerRem -= n
		s.lineBuf = append(s.lineBuf, chunk...)

		if s.innerRem == 0 {
			s.handleLine(s.lineBuf)
			s.lineBuf = s.lineBuf[:0]
		}
	}
}

func (s *reportStatusParser) handleLine(raw []byte) {
	line := string(bytes.TrimSuffix(raw, []byte{'\n'}))
	if !s.unpackSeen {
		rest, ok := strings.CutPrefix(line, "unpack ")
		if !ok {
			s.malformed = true
			return
		}
		s.unpackSeen = true
		if rest == "ok" {
			s.unpackOK = true
		} else {
			s.unpackOK = false
			if reasonContainsSecret(rest) {
				s.unpackReasonRedacted = true
			} else {
				s.unpackReason = capRawReason(strings.TrimSpace(sanitizeStatusMessage(rest)), maxLoggedReasonLen)
			}
		}
		return
	}

	if rest, ok := strings.CutPrefix(line, "ok "); ok {
		if rest == "" || len(s.refs) >= s.maxRefs {
			s.malformed = true
			return
		}
		s.refs = append(s.refs, refPushStatus{Ref: rest, OK: true})
		return
	}

	if rest, ok := strings.CutPrefix(line, "ng "); ok {
		ref, reason, _ := strings.Cut(rest, " ")
		if ref == "" || len(s.refs) >= s.maxRefs {
			s.malformed = true
			return
		}
		var (
			loggedReason   string
			reasonRedacted bool
		)
		if reasonContainsSecret(reason) {
			reasonRedacted = true
		} else {
			loggedReason = capRawReason(strings.TrimSpace(sanitizeStatusMessage(reason)), maxLoggedReasonLen)
		}
		s.refs = append(s.refs, refPushStatus{
			Ref:            ref,
			OK:             false,
			Reason:         loggedReason,
			ReasonRedacted: reasonRedacted,
		})
		return
	}

	if s.caps.ReportStatusV2 && len(s.refs) > 0 && (line == "option" || strings.HasPrefix(line, "option ")) {
		return
	}

	s.malformed = true
}

func (s *reportStatusParser) Summary() reportStatusSummary {
	complete := s.innerDone && !s.malformed && s.innerRem == 0 && s.innerLenPos == 0
	if s.sideBand {
		complete = complete && s.outerDone && s.outerRem == 0 && s.outerLenPos == 0
	}
	return reportStatusSummary{
		UnpackSeen:           s.unpackSeen,
		UnpackOK:             s.unpackOK,
		UnpackReason:         s.unpackReason,
		UnpackReasonRedacted: s.unpackReasonRedacted,
		Refs:                 s.refs,
		Complete:             complete,
		Malformed:            s.malformed,
		SideBandErrSeen:      s.sideBandErrSeen,
	}
}

type pushAuditOutcome struct {
	Result           string
	Reason           string
	Unpack           string
	RefStatusOKCount int
	RefStatus        []string
}

func classifyPushOutcome(
	grantEnded bool,
	exitCode uint32,
	updates []RefUpdate,
	status *reportStatusSummary,
) pushAuditOutcome {
	var out pushAuditOutcome

	if status != nil {
		if status.UnpackSeen {
			if status.UnpackOK {
				out.Unpack = "ok"
			} else if status.UnpackReasonRedacted {
				out.Unpack = redactedReasonMarker
			} else if status.UnpackReason != "" {
				out.Unpack = formatLoggedReason(status.UnpackReason)
			} else {
				out.Unpack = "failed"
			}
		}

		var (
			anyNG        bool
			duplicate    bool
			okCount      int
			okEntries    []string
			nonOKEntries []string
			inOrder      []string
		)
		seen := make(map[string]bool, len(status.Refs))
		for _, rs := range status.Refs {
			if _, dup := seen[rs.Ref]; dup {
				duplicate = true
			}
			loggedRef := formatLoggedRef(rs.Ref)
			if rs.OK {
				if _, exists := seen[rs.Ref]; !exists {
					seen[rs.Ref] = true
				}
				okCount++
				entry := "ok " + loggedRef
				okEntries = append(okEntries, entry)
				if len(inOrder) < maxLoggedRefs {
					inOrder = append(inOrder, entry)
				}
			} else {
				anyNG = true
				seen[rs.Ref] = false
				entry := "ng " + loggedRef
				if rs.ReasonRedacted {
					entry += " " + redactedReasonMarker
				} else if rs.Reason != "" {
					candidate := entry + " " + formatLoggedReason(rs.Reason)
					if logscrub.ContainsSecret(candidate) {
						candidate = entry + " " + redactedReasonMarker
					}
					entry = candidate
				}
				nonOKEntries = append(nonOKEntries, entry)
				if len(inOrder) < maxLoggedRefs {
					inOrder = append(inOrder, entry)
				}
			}
		}

		anyMissing := false
		if status.UnpackOK {
			for _, u := range updates {
				if ok, found := seen[u.Ref]; !found {
					anyMissing = true
					entry := "missing " + formatLoggedRef(u.Ref)
					nonOKEntries = append(nonOKEntries, entry)
					if len(inOrder) < maxLoggedRefs {
						inOrder = append(inOrder, entry)
					}
				} else if !ok {
					anyNG = true
				}
			}
		}

		out.RefStatusOKCount = okCount
		totalStatuses := len(okEntries) + len(nonOKEntries)
		if totalStatuses <= maxLoggedRefs {
			out.RefStatus = inOrder
		} else {
			out.RefStatus = make([]string, 0, totalStatuses)
			out.RefStatus = append(out.RefStatus, nonOKEntries...)
			out.RefStatus = append(out.RefStatus, okEntries...)
		}

		if grantEnded {
			out.Result = "denied"
			out.Reason = "grant_ended"
			return out
		}
		if status.UnpackSeen && !status.UnpackOK {
			out.Result = "rejected_upstream"
			out.Reason = "unpack_failed"
			return out
		}
		if anyNG {
			out.Result = "rejected_upstream"
			out.Reason = "ref_rejected"
			return out
		}
		if status.SideBandErrSeen {
			out.Result = "error"
			out.Reason = "sideband_error"
			return out
		}
		if exitCode != 0 {
			out.Result = "error"
			return out
		}
		if status.Malformed || duplicate {
			out.Result = "error"
			out.Reason = "malformed_report_status"
			return out
		}
		if !status.Complete || !status.UnpackSeen || !status.UnpackOK || anyMissing {
			out.Result = "error"
			out.Reason = "incomplete_report_status"
			return out
		}
		out.Result = "ok"
		return out
	}

	if grantEnded {
		out.Result = "denied"
		out.Reason = "grant_ended"
		return out
	}
	if exitCode != 0 {
		out.Result = "error"
		return out
	}
	out.Result = "unreported"
	return out
}
