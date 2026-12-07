package github

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/logscrub"
)

const maxFailedJobLogs = 10

type workflowJob struct {
	ID         int64  `json:"id"`
	RunID      int64  `json:"run_id"`
	Name       string `json:"name"`
	Conclusion string `json:"conclusion"`
}

// CILog reads one job log or the logs of failed jobs in a run. Every download
// contributes to the same compressed, expanded and excerpt budgets.
func (s *Service) CILog(ctx context.Context, in CILogInput) (*CILogResult, error) {
	if err := s.checkReady(); err != nil {
		return nil, err
	}
	owner, repo, err := ValidateRepo(in.Repo)
	if err != nil {
		return nil, err
	}
	if (in.RunID > 0) == (in.JobID > 0) || in.RunID < 0 || in.JobID < 0 {
		return nil, ErrInvalidInput
	}
	const tool = "ci_log"
	ctx = context.WithValue(ctx, toolRepositoryKey{}, new(int64))
	pair := grants.Pair{Permission: "github:read", Target: grants.Target{Kind: grants.TargetRepo, Owner: owner, Repo: repo}}
	auth, err := s.authorizePair(ctx, in.Identity, tool, pair)
	if err != nil {
		return nil, err
	}
	if err := credservice.AdmitAgentOperation(ctx, auth); err != nil {
		return nil, err
	}
	base := append(repositoryPath(auth.RepoID), "actions")
	jobs := []workflowJob{{ID: in.JobID}}
	result := &CILogResult{RunID: in.RunID, JobID: in.JobID}
	if in.RunID > 0 {
		jobs, result.Truncated, err = s.failedJobs(ctx, auth, owner, repo, base, in.RunID)
		if err != nil {
			return nil, err
		}
	}
	if len(jobs) == 0 {
		return result, nil
	}

	// Bound simultaneous downloads and decompression. Wait under both the
	// request and grant contexts and verify the exact grant on dispatch.
	slotCtx, cancel, err := contextForAuth(ctx, auth)
	if err != nil {
		return nil, err
	}
	defer cancel()
	select {
	case s.logSlots <- struct{}{}:
		defer func() { <-s.logSlots }()
	case <-slotCtx.Done():
		if isAuthEnded(auth) {
			return nil, credservice.ErrAccessDenied
		}
		return nil, ErrUpstream
	}

	reauth := func() (*credservice.AuthorizationResult, error) {
		current, err := s.authorizeForTool(credservice.WithoutGrantActivity(ctx), in.Identity, pair)
		if err != nil {
			return nil, err
		}
		if current.GrantID != auth.GrantID || current.Ctx != auth.Ctx || current.SessionID != auth.SessionID {
			return nil, credservice.ErrAccessDenied
		}
		return current, nil
	}
	compressed, expanded := s.maxCompressedLogBytes, s.maxExpandedLogBytes
	var keyOpen bool
	for _, job := range jobs {
		var token string
		segments := append(base, "jobs", strconv.FormatInt(job.ID, 10), "logs")
		raw, err := s.fetchLogBytes(ctx, auth, reauth, tool, segments, compressed, &token)
		if err != nil {
			return nil, err
		}
		compressed -= int64(len(raw))
		banner := ""
		if len(jobs) == 1 {
			result.JobName = scrubLogField(job.Name, token)
		} else {
			banner = "\n=== " + job.Name + " ===\n"
		}
		var used int64
		var truncated bool
		result.Excerpt, used, truncated, err = extractLogExcerptWithState(result.Excerpt, banner, raw, expanded, s.maxLogExcerptBytes, token, &keyOpen)
		if err != nil {
			return nil, err
		}
		expanded -= used
		result.Truncated = result.Truncated || truncated
	}
	if isAuthEnded(auth) {
		return nil, credservice.ErrAccessDenied
	}
	return result, nil
}

func (s *Service) failedJobs(ctx context.Context, auth *credservice.AuthorizationResult, owner, repo string, base []string, runID int64) ([]workflowJob, bool, error) {
	segments := append(base, "runs", strconv.FormatInt(runID, 10), "jobs")
	jobs := make([]workflowJob, 0, maxFailedJobLogs)
	seen := make(map[int64]bool)
	for page := 1; page <= maxCollectionPages; page++ {
		q := url.Values{"filter": {"latest"}, "per_page": {strconv.Itoa(collectionPageSize)}, "page": {strconv.Itoa(page)}}
		var payload struct {
			Jobs []workflowJob `json:"jobs"`
		}
		var more bool
		_, err := s.doJSONPage(ctx, auth, "ci_log", owner, repo, http.MethodGet, segments, q, nil, &payload, &more)
		if err != nil {
			return nil, false, err
		}
		if payload.Jobs == nil || len(payload.Jobs) > collectionPageSize || more && len(payload.Jobs) == 0 {
			return nil, false, ErrUpstream
		}
		for _, job := range payload.Jobs {
			if job.ID <= 0 || job.RunID != runID || job.Name == "" || seen[job.ID] {
				return nil, false, ErrUpstream
			}
			seen[job.ID] = true
			switch job.Conclusion {
			case "failure", "startup_failure", "timed_out", "action_required":
				if len(jobs) == maxFailedJobLogs {
					return jobs, true, nil
				}
				jobs = append(jobs, job)
			}
		}
		if !more {
			return jobs, false, nil
		}
	}
	return jobs, true, nil
}

// boundedZipDirectory checks the actual central-directory records before
// archive/zip allocates its index. The gateway's byte and entry limits fit
// single-disk ZIP, so ZIP64 and split archives are refused.
func boundedZipDirectory(raw []byte) error {
	const endSize = 22
	if len(raw) < endSize {
		return ErrUpstream
	}
	end := bytes.LastIndex(raw[max(0, len(raw)-endSize-65535):], []byte("PK\x05\x06"))
	if end < 0 {
		return ErrUpstream
	}
	end += max(0, len(raw)-endSize-65535)
	eocd := raw[end:]
	if len(eocd) < endSize || len(eocd) != endSize+int(binary.LittleEndian.Uint16(eocd[20:])) ||
		binary.LittleEndian.Uint32(eocd[4:]) != 0 {
		return ErrUpstream
	}
	count := int(binary.LittleEndian.Uint16(eocd[10:]))
	if count > maxZipEntries || int(binary.LittleEndian.Uint16(eocd[8:])) != count {
		return fmt.Errorf("%w: ci log archive exceeds entry limit", ErrUpstream)
	}
	offset := int64(binary.LittleEndian.Uint32(eocd[16:]))
	size := int64(binary.LittleEndian.Uint32(eocd[12:]))
	if offset+size != int64(end) {
		return ErrUpstream
	}
	dir := raw[offset:end]
	for range count {
		if len(dir) < 46 || !bytes.HasPrefix(dir, []byte("PK\x01\x02")) {
			return ErrUpstream
		}
		recordLen := 46 + int(binary.LittleEndian.Uint16(dir[28:])) +
			int(binary.LittleEndian.Uint16(dir[30:])) + int(binary.LittleEndian.Uint16(dir[32:]))
		if recordLen > len(dir) {
			return ErrUpstream
		}
		dir = dir[recordLen:]
	}
	if len(dir) != 0 {
		return ErrUpstream
	}
	return nil
}

func extractLogExcerpt(raw []byte, maxExpanded int64, maxExcerpt int, token string) (string, int64, bool, error) {
	var keyOpen bool
	return extractLogExcerptWithState("", "", raw, maxExpanded, maxExcerpt, token, &keyOpen)
}

func extractLogExcerptWithState(excerpt, banner string, raw []byte, maxExpanded int64, maxExcerpt int, token string, keyOpen *bool) (string, int64, bool, error) {
	appendWithBanner := func(cur, chunk string) (string, bool) {
		if chunk == "" {
			return cur, false
		}
		var truncated bool
		if banner != "" {
			var bannerCut bool
			cur, bannerCut = appendLogChunk(cur, banner, token, maxExcerpt, keyOpen)
			truncated = truncated || bannerCut
			banner = ""
		}
		var cut bool
		cur, cut = appendLogChunk(cur, chunk, token, maxExcerpt, keyOpen)
		return cur, truncated || cut
	}

	if !bytes.HasPrefix(raw, []byte("PK\x03\x04")) && !bytes.HasPrefix(raw, []byte("PK\x05\x06")) {
		if int64(len(raw)) > maxExpanded {
			return "", 0, false, fmt.Errorf("%w: ci log exceeds expanded size limit", ErrUpstream)
		}
		out, truncated := appendWithBanner(excerpt, string(raw))
		return out, int64(len(raw)), truncated, nil
	}

	if err := boundedZipDirectory(raw); err != nil {
		return "", 0, false, err
	}
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return "", 0, false, fmt.Errorf("%w: invalid zip archive", ErrUpstream)
	}

	var used int64
	var truncated bool
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		remaining := maxExpanded - used
		if f.UncompressedSize64 > uint64(remaining) {
			return "", 0, false, fmt.Errorf("%w: ci log exceeds expanded size limit", ErrUpstream)
		}
		rc, err := f.Open()
		if err != nil {
			return "", 0, false, fmt.Errorf("%w: open zip entry", ErrUpstream)
		}
		b, err := io.ReadAll(io.LimitReader(rc, remaining+1))
		_ = rc.Close()
		if int64(len(b)) > remaining {
			return "", 0, false, fmt.Errorf("%w: ci log exceeds expanded size limit", ErrUpstream)
		}
		if err != nil {
			return "", 0, false, fmt.Errorf("%w: read zip entry", ErrUpstream)
		}
		used += int64(len(b))
		var cut bool
		excerpt, cut = appendWithBanner(excerpt, string(b))
		truncated = truncated || cut
	}
	return excerpt, used, truncated, nil
}

func scrubLogField(s, token string) string {
	s = logscrub.RedactPrivateKey(s)
	return scrubLogTokensOnly(s, token)
}

func scrubLogTokensOnly(s, token string) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	if token != "" {
		s = strings.ReplaceAll(s, token, "[REDACTED]")
	}
	return logscrub.Scrub(s)
}

func appendLogChunk(excerpt, rawChunk, token string, maxExcerpt int, keyOpen *bool) (string, bool) {
	if *keyOpen || rawChunk == "" {
		return excerpt, false
	}
	if start := logscrub.FindPrivateKeyStart(excerpt + rawChunk); start >= 0 {
		*keyOpen = true
		var combined string
		if start <= len(excerpt) {
			combined = excerpt[:start]
		} else {
			combined = excerpt + scrubLogTokensOnly(rawChunk[:start-len(excerpt)], token)
		}
		return truncateTail(combined+"[REDACTED PRIVATE KEY]", maxExcerpt)
	}
	clean := scrubLogTokensOnly(rawChunk, token)
	return truncateTail(excerpt+clean, maxExcerpt)
}

func truncateTail(s string, maxBytes int) (string, bool) {
	if len(s) <= maxBytes {
		return s, false
	}
	tail := s[len(s)-maxBytes:]
	for len(tail) > 0 && !utf8.RuneStart(tail[0]) {
		tail = tail[1:]
	}
	if i := strings.IndexByte(tail, '\n'); i >= 0 && i < len(tail)-1 {
		tail = tail[i+1:]
	}
	return tail, true
}
