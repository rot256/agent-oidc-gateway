# Releasing

A release is made by merging a release pull request into `main`.

## 1. Open the release pull request

Work lands on `dev`. To release, open the pull request from `dev` into `main`
and add one file to it: `release-notes/<tag>.md`, for example
`release-notes/v0.4.0.md`. The file name is the release's tag, a `v` followed
by a full semantic version (`vMAJOR.MINOR.PATCH`, optionally with a
prerelease such as `-rc.1`); its contents are the release notes, in Markdown.

On the pull request, the `release-notes` job in `.github/workflows/ci.yml` checks
that it adds no release-notes file, or exactly one whose version is valid,
higher than the latest `v*` tag and every version already recorded on
`main`, and whose notes are non-empty. The tag and generated asset filenames
must be valid. Pull requests into `main` without a new release-notes file
do not create a release. To remove or rename notes for a pending release,
tag the release commit first, or ask the owner to handle the pending release
manually.

The release-notes check runs locally too, from a checkout with its tags:

```sh
go run ./internal/releasenotes/cmd check origin/main
```

## 2. Merge

Merge as usual: once every check is green, fast-forward `main` to the pull
request's head. CI then runs on `main`; after all its jobs pass for that
commit, its `release` job ([scripts/tag-release.sh](../scripts/tag-release.sh)):

1. finds the release-notes file added by this push to `main`;
2. tags the commit with an annotated tag of that name, created by the
   workflow and not signed;
3. starts `.github/workflows/release.yml` on the tag with the expected commit
   SHA. The workflow checks that the dispatch resolved the tag to that commit
   before proceeding.

`release.yml` runs the real-GitHub test and the newest-tools oracle suites on
the tag, builds the release, signs its files with Sigstore (see
[Verify a release download](deploy.md#verify-a-release-download)), checks the
uploaded files, and publishes the release with the release-notes file as its
notes. A version such as `v0.4.0-rc.1` is published as a prerelease.

## Retry a failed release

- If CI failed before tagging or dispatching the release, rerun the original
  push's failed CI jobs. A retry uses the same commit, checks that it is
  still on `main`, and checks that any existing remote tag points to it.
  If the release exists and its remote tag is missing, verify and restore
  the original tag before retrying.
- If the push created or rewrote `main`, restore the intended history as
  needed and merge a release PR that adds a new notes file. Use a version
  higher than the tags and notes already on `main`.
- If Release failed before creating a draft, fix the cause and rerun the failed
  jobs in that Release run on the tag.
- If Release left a draft, fix the cause and rerun its failed jobs on the tag.
  Retried jobs replace their previous uploads while the release is a draft.
  If another run has already published it, those jobs finish without
  uploading anything. The workflow verifies the uploaded assets before
  publishing the draft.

Pushing a `v*` tag by hand also starts `release.yml` on the pushed commit.
That commit must contain the tag's release-notes file.

## Tags are not signed

Release tags are unsigned annotated tags. What is signed are the release
files: the gateway binaries, the `gw` tarballs and both checksum files carry a
Sigstore build provenance attestation from `release.yml` running on the tag,
recorded in the Rekor transparency log. Verify downloads with those, as
described in [Verify a release download](deploy.md#verify-a-release-download),
not with the tag.
