package gwclient

import (
	"errors"
	"fmt"
	"strings"
	"syscall"
	"testing"
)

func TestCommitOpFromErrUsesTypedStep(t *testing.T) {
	t.Parallel()

	cases := []struct {
		step commitStep
		want string
	}{
		{commitStepWriteGenRecord, "write generation record"},
		{commitStepWriteGenKey, "write generation key"},
		{commitStepCreateGenDir, "create generation directory"},
		{commitStepCreateGensDir, "create gens directory"},
		{commitStepCreateWorkspaceLock, "create workspace lock"},
		{commitStepWriteFormatMarker, "write workspace format marker"},
		{commitStepSyncGenDir, "sync generation directory"},
		{commitStepSyncGensDir, "sync gens directory"},
		{commitStepPublishCurrentPointer, "publish current pointer"},
	}

	for _, tc := range cases {
		// Deliberately use misleading text naming a different step to prove
		// commitOpFromErr relies solely on *commitStepError, never err.Error().
		misleading := errors.New("write generation record / publish current generation / unrelated")
		wrapped := fmt.Errorf("outer: %w", wrapCommitStep(tc.step, fmt.Errorf("%w: %w", misleading, syscall.ENOSPC)))
		if got := commitOpFromErr(wrapped, "fallback"); got != tc.want {
			t.Errorf("step %d: commitOpFromErr = %q, want %q", tc.step, got, tc.want)
		}
		if !errors.Is(wrapped, syscall.ENOSPC) {
			t.Errorf("step %d: wrapped error lost inner syscall.ENOSPC", tc.step)
		}
	}

	// Plain string errors whose text mentions step phrases must NOT match;
	// they must return the caller's fallback.
	plain := errors.New("path /tmp/write generation record/create gens directory failed")
	if got := commitOpFromErr(plain, "stage workspace generation"); got != "stage workspace generation" {
		t.Errorf("plain misleading text: commitOpFromErr = %q, want fallback", got)
	}
	if got := commitOpFromErr(nil, "fallback"); got != "fallback" {
		t.Errorf("nil error: commitOpFromErr = %q, want fallback", got)
	}
	if got := commitOpFromErr(wrapCommitStep(commitStepNone, errors.New("x")), "fallback"); got != "fallback" {
		t.Errorf("commitStepNone: commitOpFromErr = %q, want fallback", got)
	}
}

func TestLocalCommitRecoveryUsesUmaskSentinel(t *testing.T) {
	t.Parallel()

	// 1. Sentinel triggers umask recovery even when the human message does not mention "umask".
	sentinelErr := safeWrap("directory unreadable by owner", fmt.Errorf("%w: %w", ErrCreatedDirNotOwnerReadable, syscall.EACCES))
	got := localCommitRecovery("/tmp/ws/.bx", false, sentinelErr)
	if !strings.Contains(got, "fix umask") {
		t.Errorf("sentinel without umask text: localCommitRecovery = %q, want umask hint", got)
	}

	// 2. A path containing "umask" with an ordinary EACCES must NOT trigger umask recovery.
	pathWithUmask := safeWrap("cannot access /home/umask-user/.bx", syscall.EACCES)
	got = localCommitRecovery("/home/umask-user/.bx", false, pathWithUmask)
	if strings.Contains(got, "fix umask") {
		t.Errorf("path containing umask without sentinel: localCommitRecovery = %q, must not suggest umask", got)
	}
	if !strings.Contains(got, "fix filesystem permissions") {
		t.Errorf("path containing umask with EACCES: localCommitRecovery = %q, want permissions hint", got)
	}

	// 3. Sentinel wrapped inside commitStepError still triggers umask recovery.
	wrapped := wrapCommitStep(commitStepCreateGensDir, sentinelErr)
	if !errors.Is(wrapped, ErrCreatedDirNotOwnerReadable) {
		t.Fatalf("wrapCommitStep lost ErrCreatedDirNotOwnerReadable")
	}
	if got := localCommitRecovery("/tmp/ws/.bx", false, wrapped); !strings.Contains(got, "fix umask") {
		t.Errorf("wrapped sentinel: localCommitRecovery = %q, want umask hint", got)
	}
}

func TestCreatePrivateSubdirExclusiveWrapsOwnerUnreadableSentinel(t *testing.T) {
	// Not parallel: modifies process umask temporarily.
	tmp := t.TempDir()
	parentFD, _, err := openDirNoFollow(tmp, false)
	if err != nil {
		t.Fatalf("openDirNoFollow: %v", err)
	}
	defer syscall.Close(parentFD)

	oldMask := syscall.Umask(0o777)
	defer syscall.Umask(oldMask)

	_, _, err = createPrivateSubdirExclusive(parentFD, tmp, "sub")
	if err == nil {
		t.Fatalf("expected createPrivateSubdirExclusive under umask 0777 to fail")
	}
	if !errors.Is(err, ErrCreatedDirNotOwnerReadable) {
		t.Fatalf("createPrivateSubdirExclusive err = %v, want errors.Is(ErrCreatedDirNotOwnerReadable)", err)
	}
	if !errors.Is(err, syscall.EACCES) && !errors.Is(err, syscall.EPERM) {
		t.Fatalf("createPrivateSubdirExclusive err = %v, want underlying EACCES/EPERM", err)
	}
	lcErr := &LocalCommitError{
		Operation:     "create gens directory",
		WorkspacePath: tmp,
		Err:           err,
	}
	if !strings.Contains(lcErr.Error(), "fix umask") {
		t.Fatalf("LocalCommitError = %q, want umask recovery hint", lcErr.Error())
	}
}
