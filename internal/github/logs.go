package github

import (
	"archive/zip"
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/ghtext"
	api "github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
)

const maxFailedJobLogs = 10

type inProgressLogError struct {
	kind string
	code errcode.Code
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
func (s *Service) CILog(ctx context.Context, in CILogInput) (*api.CILogResult, error) {
	ctx, endOperation := credservice.WithOperation(ctx)
	defer endOperation()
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
	pair := grants.Pair{Permission: githubpolicy.PermActionsRead, Target: grants.Target{Kind: grants.TargetRepo, Owner: owner, Repo: repo}}
	auth, err := s.authorizePair(ctx, in.Identity, tool, pair)
	if err != nil {
		return nil, err
	}
	if err := credservice.AdmitAgentOperation(ctx, auth); err != nil {
		return nil, err
	}
	base := append(repositoryPath(auth.RepoID), "actions")
	jobs := []workflowJob{{ID: in.JobID}}
	result := &api.CILogResult{RunID: in.RunID, JobID: in.JobID}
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
		current, err := s.authorizeForTool(credservice.WithoutGrantActivity(ctx), in.Identity, pair, agentTarget)
		if err != nil {
			return nil, err
		}
		if current.SessionID != auth.SessionID || isAuthEnded(auth) {
			return nil, credservice.ErrAccessDenied
		}
		if err := credservice.CheckAgentOperation(ctx, auth); err != nil {
			return nil, err
		}
		if current.GrantID == auth.GrantID && current.Ctx == auth.Ctx {
			return current, nil
		}
		return auth, nil
	}
	compressed, expanded := s.maxCompressedLogBytes, s.maxExpandedLogBytes
	for _, job := range jobs {
		segments := append(base, "jobs", strconv.FormatInt(job.ID, 10), "logs")
		raw, err := s.fetchLogBytes(ctx, auth, reauth, tool, segments, compressed)
		if err != nil {
			return nil, err
		}
		compressed -= int64(len(raw))
		banner := ""
		if len(jobs) == 1 {
			result.JobName = strings.ToValidUTF8(job.Name, "\uFFFD")
		} else {
			banner = "\n=== " + job.Name + " ===\n"
		}
		var used int64
		var truncated bool
		result.Excerpt, used, truncated, err = extractLogExcerptWithState(result.Excerpt, banner, raw, expanded, s.maxLogExcerptBytes)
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
			if job.ID <= 0 || job.RunID != runID || job.Name == "" {
				return nil, false, ErrUpstream
			}
			// Offset paging repeats a job when the list shifts while the
			// pages are read; each job is considered once.
			if seen[job.ID] {
				continue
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

func extractLogExcerpt(raw []byte, maxExpanded int64, maxExcerpt int) (string, int64, bool, error) {
	return extractLogExcerptWithState("", "", raw, maxExpanded, maxExcerpt)
}

func extractLogExcerptWithState(excerpt, banner string, raw []byte, maxExpanded int64, maxExcerpt int) (string, int64, bool, error) {
	appendWithBanner := func(cur, chunk string) (string, bool) {
		if chunk == "" {
			return cur, false
		}
		var truncated bool
		if banner != "" {
			var bannerCut bool
			cur, bannerCut = appendLogChunk(cur, banner, maxExcerpt)
			truncated = truncated || bannerCut
			banner = ""
		}
		var cut bool
		cur, cut = appendLogChunk(cur, chunk, maxExcerpt)
		return cur, truncated || cut
	}

	if !bytes.HasPrefix(raw, []byte("PK\x03\x04")) && !bytes.HasPrefix(raw, []byte("PK\x05\x06")) {
		if int64(len(raw)) > maxExpanded {
			return "", 0, false, fmt.Errorf("%w: expanded size", errLogTooLarge)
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
			return "", 0, false, fmt.Errorf("%w: expanded size", errLogTooLarge)
		}
		rc, err := f.Open()
		if err != nil {
			return "", 0, false, fmt.Errorf("%w: open zip entry", ErrUpstream)
		}
		b, err := io.ReadAll(io.LimitReader(rc, remaining+1))
		_ = rc.Close()
		if int64(len(b)) > remaining {
			return "", 0, false, fmt.Errorf("%w: expanded size", errLogTooLarge)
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

func appendLogChunk(excerpt, rawChunk string, maxExcerpt int) (string, bool) {
	if rawChunk == "" {
		return excerpt, false
	}
	clean := strings.ToValidUTF8(rawChunk, "\uFFFD")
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

func (s *Service) ciStepLog(ctx context.Context, in CILogInput) (*api.CILogResult, error) {
	if (in.RunID > 0) == (in.JobID > 0) || in.RunID < 0 || in.JobID < 0 ||
		in.Attempt < 0 || in.Attempt > 2147483647 {
		return nil, ErrInvalidInput
	}
	const tool = "ci_log"
	ctx = context.WithValue(ctx, toolRepositoryKey{}, new(int64))
	r, err := s.authorizeRepositoryRead(ctx, in.Identity, githubpolicy.PermActionsRead, tool, in.Repo, 0)
	if err != nil {
		return nil, err
	}
	if err := credservice.AdmitAgentOperation(ctx, r.auth); err != nil {
		return nil, err
	}
	pair := grants.Pair{
		Permission: githubpolicy.PermActionsRead,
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
		return nil, &inProgressLogError{kind: "job", code: errcode.JobInProgress, id: selectedJob.ID}
	}
	if rawRun.Status != "completed" {
		return nil, &inProgressLogError{kind: "run", code: errcode.RunInProgress, id: runID}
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
		current, err := s.authorizeForTool(credservice.WithoutGrantActivity(ctx), in.Identity, pair, agentTarget)
		if err != nil {
			return nil, err
		}
		if current.SessionID != r.auth.SessionID || isAuthEnded(r.auth) {
			return nil, credservice.ErrAccessDenied
		}
		if err := credservice.CheckAgentOperation(ctx, r.auth); err != nil {
			return nil, err
		}
		if current.GrantID == r.auth.GrantID && current.Ctx == r.auth.Ctx {
			return current, nil
		}
		return r.auth, nil
	}

	// Always fetch the immutable archive for rawRun.Attempt so a concurrent
	// rerun cannot mix job metadata from one attempt with logs from another.
	logSegments := slices.Concat(base, []string{"attempts", strconv.Itoa(rawRun.Attempt), "logs"})
	rawZip, err := s.fetchLogBytes(ctx, r.auth, reauth, tool, logSegments, s.maxCompressedLogBytes)
	if err != nil {
		return nil, err
	}

	// Jobs the archive has no file for are read from the job log API, as
	// gh does, within what is left of the compressed budget.
	compressedLeft := s.maxCompressedLogBytes - int64(len(rawZip))
	fetchJobLog := func(jobID int64) ([]byte, error) {
		raw, err := s.fetchLogBytes(ctx, r.auth, reauth, tool, slices.Concat(action, []string{"jobs", strconv.FormatInt(jobID, 10), "logs"}), compressedLeft)
		if err != nil {
			return nil, err
		}
		compressedLeft -= int64(len(raw))
		return raw, nil
	}
	// gh reads job and step names through its sanitizing API transport,
	// then looks for the archive files named after them and prints them.
	logJobs := make([]api.CIJob, len(jobs))
	for i, job := range jobs {
		job.Name = ghtext.APIString(job.Name)
		job.Steps = slices.Clone(job.Steps)
		for j := range job.Steps {
			job.Steps[j].Name = ghtext.APIString(job.Steps[j].Name)
		}
		logJobs[i] = job
	}
	excerpt, truncated, stop, err := extractStepLogExcerpt(rawZip, logJobs, in.FailedOnly, s.maxExpandedLogBytes, s.maxStepLogExcerptBytes, fetchJobLog)
	if err != nil {
		return nil, err
	}
	if isAuthEnded(r.auth) {
		return nil, credservice.ErrAccessDenied
	}

	res := &api.CILogResult{
		RunID:     runID,
		JobID:     in.JobID,
		Excerpt:   excerpt,
		Truncated: truncated,
		Stop:      stop,
	}
	if len(jobs) == 1 {
		res.JobName = strings.ToValidUTF8(jobs[0].Name, "\uFFFD")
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

// maxAPIJobLogs is gh's limit on jobs whose logs it fetches one by one
// because the run's log archive has no file for them (cli/cli v2.107.0
// pkg/cmd/run/view/logs.go maxAPILogFetchers).
const maxAPIJobLogs = 25

// unknownStepName labels lines of a whole-job log, as gh does.
const unknownStepName = "UNKNOWN STEP"

// errTooManyJobLogs is gh's errTooManyAPILogFetchers: more than
// maxAPIJobLogs jobs would need their own log download.
var errTooManyJobLogs = errors.New("too many API requests needed to fetch logs")

// jobLogFileName is the name GitHub's log archive gives a job, as gh 2.107.0
// derives it (getJobNameForLogFilename): without "/" and ":", truncated to
// 90 UTF-16 code units and trimmed.
func jobLogFileName(name string) string {
	name = strings.ReplaceAll(name, "/", "")
	name = strings.ReplaceAll(name, ":", "")
	return truncateAsUTF16(name, 90)
}

// truncateAsUTF16 truncates like the C# server that names the archive
// entries: by UTF-16 code units, possibly splitting a surrogate pair.
func truncateAsUTF16(s string, maxUnits int) string {
	units := utf16.Encode([]rune(s))
	if len(units) > maxUnits {
		s = string(utf16.Decode(units[:maxUnits]))
	}
	return strings.TrimSpace(s)
}

// jobLogFilenameRegexp matches a whole-job log, "<ordinal>_<job>.txt", at
// the top of the archive. Every archive has one per job; archives of runs
// that ended more than about an hour ago have nothing else.
func jobLogFilenameRegexp(jobName string) *regexp.Regexp {
	return regexp.MustCompile(fmt.Sprintf(`^\d+_%s\.txt$`, regexp.QuoteMeta(jobLogFileName(jobName))))
}

// legacyJobLogFilenameRegexp matches the older service's whole-job log name,
// "-<id>_<job>.txt".
func legacyJobLogFilenameRegexp(jobName string) *regexp.Regexp {
	return regexp.MustCompile(fmt.Sprintf(`^-\d+_%s\.txt$`, regexp.QuoteMeta(jobLogFileName(jobName))))
}

// stepLogFilenameRegexp matches one step's log, "<job>/<number>_<step>.txt".
// GitHub keeps these only for about an hour after the run ends.
func stepLogFilenameRegexp(jobName string, stepNumber int) *regexp.Regexp {
	return regexp.MustCompile(fmt.Sprintf(`^%s\/%d_.*\.txt$`, regexp.QuoteMeta(jobLogFileName(jobName)), stepNumber))
}

func matchZipFile(zr *zip.Reader, re *regexp.Regexp) *zip.File {
	for _, f := range zr.File {
		if re.MatchString(f.Name) {
			return f
		}
	}
	return nil
}

// logSegment is one piece of `gh run view --log` output: a step's log, a
// whole job's log from the archive, or (file == nil) a whole job's log
// downloaded on its own.
type logSegment struct {
	jobName, stepName string
	jobID             int64
	file              *zip.File
}

// planLogSegments chooses the logs to print exactly as gh 2.107.0's
// getZipLogMap and populateLogSegments do. Skipped jobs, and with failedOnly
// jobs that did not fail, print nothing. A job with any step log in the
// archive prints its step logs (failed steps only with failedOnly); a job
// without prints its whole log under the step name "UNKNOWN STEP", from the
// archive or, when the archive has no file for it, from the job log API.
func planLogSegments(zr *zip.Reader, jobs []api.CIJob, failedOnly bool) ([]logSegment, error) {
	var segments []logSegment
	apiJobs := 0
	for _, job := range jobs {
		if job.Conclusion != nil && *job.Conclusion == "skipped" {
			continue
		}
		if failedOnly && !isFailedStepConclusion(job.Conclusion) {
			continue
		}
		stepFiles := make(map[int]*zip.File)
		for _, step := range job.Steps {
			if f := matchZipFile(zr, stepLogFilenameRegexp(job.Name, step.Number)); f != nil {
				stepFiles[step.Number] = f
			}
		}
		if len(stepFiles) > 0 {
			steps := slices.Clone(job.Steps)
			slices.SortStableFunc(steps, func(a, b api.CIStep) int {
				return cmp.Compare(a.Number, b.Number)
			})
			for _, step := range steps {
				if failedOnly && !isFailedStepConclusion(step.Conclusion) {
					continue
				}
				if f := stepFiles[step.Number]; f != nil {
					segments = append(segments, logSegment{jobName: job.Name, stepName: step.Name, jobID: job.ID, file: f})
				}
			}
			continue
		}
		segment := logSegment{jobName: job.Name, stepName: unknownStepName, jobID: job.ID}
		segment.file = matchZipFile(zr, jobLogFilenameRegexp(job.Name))
		if segment.file == nil {
			segment.file = matchZipFile(zr, legacyJobLogFilenameRegexp(job.Name))
		}
		if segment.file == nil {
			apiJobs++
		}
		segments = append(segments, segment)
		if apiJobs > maxAPIJobLogs {
			return nil, errTooManyJobLogs
		}
	}
	return segments, nil
}

// jobLogStop reports how a failed job log download ends the output, as gh's
// apiLogFetcher does: a 404, from GitHub's API or from the log storage it
// redirects to, is "log not found"; any other failure to get the log from
// GitHub is the gateway error for it. Failures that are not GitHub's (the
// grant ended, the operation was cancelled or ran out of time, the log
// exceeds the gateway's size limit) fail the request with nothing printed.
func jobLogStop(jobID int64, err error) (*api.CILogStop, bool) {
	var apiErr *APIError
	switch {
	case errors.Is(err, errLogDownloadInterrupted):
		// Checked first: it is wrapped in ErrUpstream.
		return nil, false
	case errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound, errors.Is(err, errLogStorageNotFound):
		return &api.CILogStop{Reason: api.CILogStopLogNotFound, JobID: jobID}, true
	case errors.As(err, &apiErr), errors.Is(err, ErrUpstream), errors.Is(err, errLogStorage), errors.Is(err, errLogStorageMissing), errors.Is(err, errLogsExpired), errors.Is(err, ErrRedirectBlocked):
		p := githubProblem(err, "", "", "")
		return &api.CILogStop{Reason: api.CILogStopGatewayError, JobID: jobID, Status: p.Status, Code: p.Code.String(),
			RetryAfter: int((p.RetryAfter + time.Second - 1) / time.Second)}, true
	default:
		return nil, false
	}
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

func (tb *stepLogTailBuffer) finish(maxExcerpt int) (string, bool) {
	s := strings.ToValidUTF8(string(tb.buf), "\uFFFD")
	truncated := tb.totalBytes > int64(maxExcerpt) || len(s) > maxExcerpt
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

// extractStepLogExcerpt formats the logs gh 2.107.0 prints for `gh run view
// --log` (or --log-failed) as "<job>\t<step>\t<line>" lines, exactly as gh
// prints them, with job and step names as gh reads them (ghtext.APIString),
// keeping the last maxExcerpt bytes. fetchJobLog downloads the log of a job
// the archive has no file for; every log read counts against maxExpanded.
// Like gh, it stops at a log it cannot print in full: the excerpt then ends
// with what gh prints before failing, and stop names gh's error.
func extractStepLogExcerpt(rawZip []byte, jobs []api.CIJob, failedOnly bool, maxExpanded int64, maxExcerpt int, fetchJobLog func(jobID int64) ([]byte, error)) (string, bool, *api.CILogStop, error) {
	if err := boundedZipDirectory(rawZip); err != nil {
		return "", false, nil, err
	}
	zr, err := zip.NewReader(bytes.NewReader(rawZip), int64(len(rawZip)))
	if err != nil {
		return "", false, nil, fmt.Errorf("%w: invalid zip archive", ErrUpstream)
	}
	segments, err := planLogSegments(zr, jobs, failedOnly)
	if err != nil {
		return "", false, nil, err
	}

	var (
		used int64
		tb   = newStepLogTailBuffer(maxExcerpt)
	)
	for _, seg := range segments {
		remaining := maxExpanded - used
		var (
			b   []byte
			end ghtext.SourceEnd
		)
		if seg.file != nil {
			if seg.file.UncompressedSize64 > uint64(remaining) {
				return "", false, nil, fmt.Errorf("%w: expanded size", errLogTooLarge)
			}
			rc, err := seg.file.Open()
			if err != nil {
				return "", false, nil, fmt.Errorf("%w: open zip entry", ErrUpstream)
			}
			// gh reads the entry through archive/zip as well: how it
			// reports its end is a property of the entry (its method and,
			// for a deflated one, its deflate blocks), recorded here.
			er := ghtext.NewEndReader(rc)
			b, err = io.ReadAll(io.LimitReader(er, remaining+1))
			_ = rc.Close()
			end = er.End()
			if int64(len(b)) > remaining {
				return "", false, nil, fmt.Errorf("%w: expanded size", errLogTooLarge)
			}
			if err != nil {
				return "", false, nil, fmt.Errorf("%w: read zip entry", ErrUpstream)
			}
		} else {
			b, err = fetchJobLog(seg.jobID)
			if err != nil {
				// gh downloads such a log only when it gets to it, after
				// printing the logs before it.
				stop, ok := jobLogStop(seg.jobID, err)
				if !ok {
					return "", false, nil, err
				}
				excerpt, truncated := tb.finish(maxExcerpt)
				return excerpt, truncated, stop, nil
			}
			if int64(len(b)) > remaining {
				return "", false, nil, fmt.Errorf("%w: expanded size", errLogTooLarge)
			}
			// gh follows the job log API's redirect to GitHub's log
			// storage (Azure Blob Storage), which answers over HTTP/1.1
			// with a Content-Length: net/http returns io.EOF with the
			// body's last bytes.
			end = ghtext.EOFWithLastBytes
		}
		used += int64(len(b))

		// gh copyLogWithLinePrefix reads the log through go-gh's sanitizer
		// and prints every line it gets, a last line without "\n" and the
		// part of a line before a read error included, without one "\n"
		// and then one "\r".
		content, readErr := ghtext.ReaderBytes(b, end)
		prefix := []byte(seg.jobName + "\t" + seg.stepName + "\t")
		for len(content) > 0 {
			line, rest, _ := bytes.Cut(content, []byte("\n"))
			tb.appendLine(prefix, bytes.TrimSuffix(line, []byte("\r")))
			content = rest
		}
		if readErr != nil {
			stop := &api.CILogStop{Reason: api.CILogStopInvalidUTF8}
			if errors.Is(readErr, ghtext.ErrShortSource) {
				stop.Reason = api.CILogStopShortSource
			}
			excerpt, truncated := tb.finish(maxExcerpt)
			return excerpt, truncated, stop, nil
		}
	}

	excerpt, truncated := tb.finish(maxExcerpt)
	return excerpt, truncated, nil, nil
}
