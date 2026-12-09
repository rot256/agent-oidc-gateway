package gitgw

import (
	"bytes"
	"strings"
)

type refPushStatus struct {
	Ref    string
	OK     bool
	Reason string
}

type reportStatusSummary struct {
	UnpackSeen      bool
	UnpackOK        bool
	UnpackReason    string
	Refs            []refPushStatus
	Complete        bool
	Malformed       bool
	SideBandErrSeen bool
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
	unpackSeen      bool
	unpackOK        bool
	unpackReason    string
	refs            []refPushStatus
	malformed       bool
	sideBandErrSeen bool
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
			s.unpackReason = strings.TrimSpace(sanitizeStatusMessage(rest))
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
		s.refs = append(s.refs, refPushStatus{
			Ref:    ref,
			OK:     false,
			Reason: strings.TrimSpace(sanitizeStatusMessage(reason)),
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
		UnpackSeen:      s.unpackSeen,
		UnpackOK:        s.unpackOK,
		UnpackReason:    s.unpackReason,
		Refs:            s.refs,
		Complete:        complete,
		Malformed:       s.malformed,
		SideBandErrSeen: s.sideBandErrSeen,
	}
}

type pushAuditOutcome struct {
	Result    string
	Reason    string
	Unpack    string
	RefStatus []string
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
			} else if status.UnpackReason != "" {
				out.Unpack = status.UnpackReason
			} else {
				out.Unpack = "failed"
			}
		}

		var (
			anyNG     bool
			duplicate bool
		)
		seen := make(map[string]bool, len(status.Refs))
		for _, rs := range status.Refs {
			if _, dup := seen[rs.Ref]; dup {
				duplicate = true
			}
			if rs.OK {
				if _, exists := seen[rs.Ref]; !exists {
					seen[rs.Ref] = true
				}
				out.RefStatus = append(out.RefStatus, "ok "+rs.Ref)
			} else {
				anyNG = true
				seen[rs.Ref] = false
				if rs.Reason != "" {
					out.RefStatus = append(out.RefStatus, "ng "+rs.Ref+" "+rs.Reason)
				} else {
					out.RefStatus = append(out.RefStatus, "ng "+rs.Ref)
				}
			}
		}

		anyMissing := false
		if status.UnpackOK {
			for _, u := range updates {
				if ok, found := seen[u.Ref]; !found {
					anyMissing = true
					out.RefStatus = append(out.RefStatus, "missing "+u.Ref)
				} else if !ok {
					anyNG = true
				}
			}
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
