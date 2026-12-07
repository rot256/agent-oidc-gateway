package github

import (
	"archive/zip"
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	api "github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/logscrub"
)

const maxFailedJobLogs = 10

type inProgressLogError struct {
	kind string
	id   int64
}

func (e *inProgressLogError) Error() string {
	return fmt.Sprintf("%s %d is still in progress; logs will be available when it is complete", e.kind, e.id)
}

type workflowJob struct {
	ID         int64  `json:"id"`
	RunID      int64  `json:"run_id"`
	Name       string `json:"name"`
	Conclusion string `json:"conclusion"`
}

// CILog reads one job log or the logs of failed jobs in a run. Every download
// contributes to the same compressed, expanded and excerpt budgets.
func (s *Service) CILog(ctx context.Context, in CILogInput) (*CILogResult, error) {
	if in.StepLogs {
		return s.ciStepLog(ctx, in)
	}
	if err := s.checkReady(); err != nil {
		return nil, err
	}
	owner, repo, err := ValidateRepo(in.Repo)
	if err != nil {
		return nil, err
	}
	if (in.RunID > 0) == (in.JobID > 0) || in.RunID < 0 || in.JobID < 0 || in.Attempt != 0 || in.FailedOnly {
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

func (s *Service) ciStepLog(ctx context.Context, in CILogInput) (*CILogResult, error) {
	if (in.RunID > 0) == (in.JobID > 0) || in.RunID < 0 || in.JobID < 0 ||
		in.Attempt < 0 || in.Attempt > 2147483647 {
		return nil, ErrInvalidInput
	}
	const tool = "ci_log"
	ctx = context.WithValue(ctx, toolRepositoryKey{}, new(int64))
	r, err := s.authorizeRepositoryRead(ctx, in.Identity, tool, in.Repo, 0)
	if err != nil {
		return nil, err
	}
	if err := credservice.AdmitAgentOperation(ctx, r.auth); err != nil {
		return nil, err
	}
	pair := grants.Pair{
		Permission: "github:read",
		Target:     grants.Target{Kind: grants.TargetRepo, Owner: r.owner, Repo: r.repo},
	}

	action := append(repositoryPath(r.auth.RepoID), "actions")
	runID := in.RunID
	effectiveAttempt := in.Attempt
	var selectedJob *api.CIJob
	if in.JobID > 0 {
		job, jobRunID, jobAttempt, err := r.singleJob(action, in.JobID)
		if err != nil {
			return nil, err
		}
		if in.Attempt != 0 && in.Attempt != jobAttempt {
			return nil, &APIError{StatusCode: http.StatusNotFound, Message: "job does not belong to run attempt"}
		}
		selectedJob = &job
		runID = jobRunID
		effectiveAttempt = jobAttempt
	}

	base := slices.Concat(action, []string{"runs", strconv.FormatInt(runID, 10)})
	runPath := base
	if effectiveAttempt != 0 {
		runPath = slices.Concat(base, []string{"attempts", strconv.Itoa(effectiveAttempt)})
	}
	var rawRun ghWorkflowRun
	if _, err := s.doJSON(ctx, r.auth, tool, r.owner, r.repo, http.MethodGet, runPath, url.Values{"exclude_pull_requests": {"true"}}, nil, &rawRun); err != nil {
		if isGitHubNotFound(err) {
			return nil, credservice.ErrAccessDenied
		}
		return nil, err
	}
	if !matchesRunRepo(rawRun.Repository, r.auth.RepoID, in.Repo) || !matchesRunRepo(rawRun.HeadRepository, r.auth.RepoID, in.Repo) {
		return nil, credservice.ErrAccessDenied
	}
	if rawRun.ID != runID || !validNumber(rawRun.Attempt) || effectiveAttempt != 0 && rawRun.Attempt != effectiveAttempt || rawRun.Status == "" {
		return nil, ErrUpstream
	}

	if selectedJob != nil && selectedJob.Status != "completed" {
		return nil, &inProgressLogError{kind: "job", id: selectedJob.ID}
	}
	if rawRun.Status != "completed" {
		return nil, &inProgressLogError{kind: "run", id: runID}
	}

	var jobs []api.CIJob
	if selectedJob != nil {
		jobs = []api.CIJob{*selectedJob}
	} else {
		jobsPath := slices.Concat(base, []string{"attempts", strconv.Itoa(rawRun.Attempt), "jobs"})
		jobs, err = r.runJobs(jobsPath, runID, rawRun.Attempt)
		if err != nil {
			return nil, err
		}
	}

	slotCtx, cancel, err := contextForAuth(ctx, r.auth)
	if err != nil {
		return nil, err
	}
	defer cancel()
	select {
	case s.logSlots <- struct{}{}:
		defer func() { <-s.logSlots }()
	case <-slotCtx.Done():
		if isAuthEnded(r.auth) {
			return nil, credservice.ErrAccessDenied
		}
		return nil, ErrUpstream
	}

	reauth := func() (*credservice.AuthorizationResult, error) {
		current, err := s.authorizeForTool(credservice.WithoutGrantActivity(ctx), in.Identity, pair)
		if err != nil {
			return nil, err
		}
		if current.GrantID != r.auth.GrantID || current.Ctx != r.auth.Ctx || current.SessionID != r.auth.SessionID {
			return nil, credservice.ErrAccessDenied
		}
		return current, nil
	}

	// Always fetch the immutable archive for rawRun.Attempt so a concurrent
	// rerun cannot mix job metadata from one attempt with logs from another.
	logSegments := slices.Concat(base, []string{"attempts", strconv.Itoa(rawRun.Attempt), "logs"})
	var token string
	rawZip, err := s.fetchLogBytes(ctx, r.auth, reauth, tool, logSegments, s.maxCompressedLogBytes, &token)
	if err != nil {
		return nil, err
	}

	excerpt, truncated, err := extractStepLogExcerpt(rawZip, jobs, in.FailedOnly, s.maxExpandedLogBytes, s.maxStepLogExcerptBytes, token)
	if err != nil {
		return nil, err
	}
	if isAuthEnded(r.auth) {
		return nil, credservice.ErrAccessDenied
	}

	res := &CILogResult{
		RunID:     runID,
		JobID:     in.JobID,
		Excerpt:   excerpt,
		Truncated: truncated,
	}
	if len(jobs) == 1 {
		res.JobName = scrubLogField(jobs[0].Name, token)
	}
	return res, nil
}

func isFailedStepConclusion(c *string) bool {
	if c == nil {
		return false
	}
	switch *c {
	case "action_required", "failure", "startup_failure", "timed_out":
		return true
	default:
		return false
	}
}

func normalizeStepZipEntryPath(name string) string {
	return strings.TrimPrefix(strings.TrimPrefix(name, "./"), "/")
}

func stepLogFilenameRegexp(jobName string, stepNumber int) *regexp.Regexp {
	sanitized := strings.ReplaceAll(jobName, "/", "")
	return regexp.MustCompile(fmt.Sprintf(`^%s/%d_[^/]*\.txt$`, regexp.QuoteMeta(sanitized), stepNumber))
}

func tailUTF8Window(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	tail := s[len(s)-maxBytes:]
	for len(tail) > 0 && !utf8.RuneStart(tail[0]) {
		tail = tail[1:]
	}
	return tail
}

// stepLogTailBuffer retains only a bounded tail window of formatted
// `<job>\t<step>\t<line>\n` bytes (at most ~2 * maxExcerpt bytes in memory)
// while tracking total bytes written so peak memory never scales with line
// count or repeated job/step prefixes.
type stepLogTailBuffer struct {
	buf        []byte
	keepBytes  int
	maxCap     int
	totalBytes int64
	forcedCut  bool
}

func newStepLogTailBuffer(maxExcerpt int) stepLogTailBuffer {
	keep := max(maxExcerpt, 1) + 4
	maxCap := max(2*keep, 4096)
	return stepLogTailBuffer{
		keepBytes: keep,
		maxCap:    maxCap,
	}
}

func (tb *stepLogTailBuffer) appendLine(prefix, line []byte) {
	need := len(prefix) + len(line) + 1
	tb.totalBytes += int64(need)
	if need >= tb.keepBytes {
		if cap(tb.buf) < tb.keepBytes {
			tb.buf = make([]byte, 0, min(tb.maxCap, max(tb.keepBytes, 256)))
		}
		tb.buf = tb.buf[:0]
		skip := need - tb.keepBytes
		if skip < len(prefix) {
			tb.buf = append(tb.buf, prefix[skip:]...)
			tb.buf = append(tb.buf, line...)
		} else {
			lineSkip := skip - len(prefix)
			if lineSkip < len(line) {
				tb.buf = append(tb.buf, line[lineSkip:]...)
			}
		}
		tb.buf = append(tb.buf, '\n')
		return
	}

	if len(tb.buf)+need > tb.maxCap {
		keep := min(len(tb.buf), tb.keepBytes)
		copy(tb.buf, tb.buf[len(tb.buf)-keep:])
		tb.buf = tb.buf[:keep]
	} else if cap(tb.buf) == 0 {
		tb.buf = make([]byte, 0, min(tb.maxCap, max(need*2, 1024)))
	}
	tb.buf = append(tb.buf, prefix...)
	tb.buf = append(tb.buf, line...)
	tb.buf = append(tb.buf, '\n')
}

func (tb *stepLogTailBuffer) dropTrailingScannedLines(tailFromStart string) {
	lines := 0
	sc := bufio.NewScanner(strings.NewReader(tailFromStart))
	sc.Buffer(make([]byte, 0, len(tailFromStart)+64), len(tailFromStart)+64)
	for sc.Scan() {
		lines++
	}
	if lines <= 0 || len(tb.buf) == 0 {
		return
	}
	b := bytes.TrimSuffix(tb.buf, []byte{'\n'})
	removed := len(tb.buf) - len(b)
	for range lines {
		if idx := bytes.LastIndexByte(b, '\n'); idx >= 0 {
			removed += len(b) - idx
			b = b[:idx]
		} else {
			if tb.totalBytes > int64(len(tb.buf)) {
				tb.forcedCut = true
			}
			tb.totalBytes = 0
			tb.buf = tb.buf[:0]
			return
		}
	}
	if len(b) == 0 {
		if tb.totalBytes > int64(len(tb.buf)) {
			tb.forcedCut = true
		}
		tb.totalBytes = 0
		tb.buf = tb.buf[:0]
		return
	}
	b = append(b, '\n')
	removed--
	if removed > 0 {
		tb.totalBytes = max(int64(len(b)), tb.totalBytes-int64(removed))
	}
	tb.buf = b
}

func (tb *stepLogTailBuffer) finish(maxExcerpt int, token string) (string, bool) {
	s := scrubLogField(string(tb.buf), token)
	truncated := tb.forcedCut || tb.totalBytes > int64(maxExcerpt) || len(s) > maxExcerpt
	if len(s) > maxExcerpt {
		out, _ := truncateTail(s, maxExcerpt)
		return out, true
	}
	if truncated {
		// Align to a UTF-8 and line boundary if the buffer compacted past the head.
		if tb.totalBytes > int64(len(tb.buf)) {
			for len(s) > 0 && !utf8.RuneStart(s[0]) {
				s = s[1:]
			}
			if i := strings.IndexByte(s, '\n'); i >= 0 && i < len(s)-1 {
				s = s[i+1:]
			}
		}
		return s, true
	}
	return s, false
}

func extractStepLogExcerpt(rawZip []byte, jobs []api.CIJob, failedOnly bool, maxExpanded int64, maxExcerpt int, token string) (string, bool, error) {
	if err := boundedZipDirectory(rawZip); err != nil {
		return "", false, err
	}
	zr, err := zip.NewReader(bytes.NewReader(rawZip), int64(len(rawZip)))
	if err != nil {
		return "", false, fmt.Errorf("%w: invalid zip archive", ErrUpstream)
	}

	var (
		used        int64
		tb          = newStepLogTailBuffer(maxExcerpt)
		keyOpen     bool
		prevRawTail string
	)

	for _, job := range jobs {
		steps := slices.Clone(job.Steps)
		slices.SortStableFunc(steps, func(a, b api.CIStep) int {
			return cmp.Compare(a.Number, b.Number)
		})
		for _, step := range steps {
			if failedOnly && !isFailedStepConclusion(step.Conclusion) {
				continue
			}
			re := stepLogFilenameRegexp(job.Name, step.Number)
			var matched *zip.File
			for _, f := range zr.File {
				if !f.FileInfo().IsDir() && re.MatchString(normalizeStepZipEntryPath(f.Name)) {
					matched = f
					break
				}
			}
			if matched == nil {
				continue
			}

			remaining := maxExpanded - used
			if matched.UncompressedSize64 > uint64(remaining) {
				return "", false, fmt.Errorf("%w: ci log exceeds expanded size limit", ErrUpstream)
			}
			rc, err := matched.Open()
			if err != nil {
				return "", false, fmt.Errorf("%w: open zip entry", ErrUpstream)
			}
			b, err := io.ReadAll(io.LimitReader(rc, remaining+1))
			_ = rc.Close()
			if int64(len(b)) > remaining {
				return "", false, fmt.Errorf("%w: ci log exceeds expanded size limit", ErrUpstream)
			}
			if err != nil {
				return "", false, fmt.Errorf("%w: read zip entry", ErrUpstream)
			}
			used += int64(len(b))

			if keyOpen {
				continue
			}

			if logscrub.FindPrivateKeyStart(job.Name) >= 0 || logscrub.FindPrivateKeyStart(step.Name) >= 0 {
				prefix := []byte(scrubLogField(job.Name, token) + "\t" + scrubLogField(step.Name, token) + "\t")
				tb.appendLine(prefix, []byte("[REDACTED PRIVATE KEY]"))
				keyOpen = true
				continue
			}

			rawStep := string(b)
			hitKeyInRaw := false
			combinedRaw := prevRawTail + rawStep
			if start := logscrub.FindPrivateKeyStart(combinedRaw); start >= 0 {
				hitKeyInRaw = true
				if start < len(prevRawTail) {
					tb.dropTrailingScannedLines(prevRawTail[start:])
					rawStep = "[REDACTED PRIVATE KEY]\n"
				} else {
					rawStep = rawStep[:start-len(prevRawTail)] + "[REDACTED PRIVATE KEY]\n"
				}
			} else {
				prevRawTail = tailUTF8Window(combinedRaw, 512)
			}

			cleanStep := scrubLogTokensOnly(rawStep, token)
			prefix := []byte(scrubLogTokensOnly(job.Name, token) + "\t" + scrubLogTokensOnly(step.Name, token) + "\t")
			scanner := bufio.NewScanner(strings.NewReader(cleanStep))
			scanner.Buffer(make([]byte, 0, min(len(cleanStep)+1024, 64*1024)), len(cleanStep)+1024)
			for scanner.Scan() {
				tb.appendLine(prefix, scanner.Bytes())
			}
			if err := scanner.Err(); err != nil {
				return "", false, fmt.Errorf("%w: scan zip entry", ErrUpstream)
			}

			if hitKeyInRaw {
				keyOpen = true
			}
		}
	}

	excerpt, truncated := tb.finish(maxExcerpt, token)
	return excerpt, truncated, nil
}
