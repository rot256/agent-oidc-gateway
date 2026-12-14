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
higher than the latest `v*` tag, and whose notes are not empty. Pull requests
into `main` without a release-notes file release nothing.

The release-notes check runs locally too, from a checkout with its tags:

```sh
go run ./internal/releasenotes/cmd check origin/main
```

## 2. Merge

Merge as usual: once every check is green, fast-forward `main` to the pull
request's head. CI then runs on `main`; after all its jobs pass for that
commit, its `release` job ([scripts/tag-release.sh](../scripts/tag-release.sh)):

1. finds the release-notes file whose version has no tag yet;
2. tags the commit with an annotated tag of that name, created by the
   workflow and not signed;
3. starts `.github/workflows/release.yml` on the tag.

`release.yml` runs the real-GitHub test and the newest-tools oracle suites on
the tag, builds the release, signs its files with Sigstore (see
[Verify a release download](deploy.md#verify-a-release-download)), checks the
uploaded files, and publishes the release with the release-notes file as its
notes. If any step fails, the release stays a draft.

Re-running the `release` job is safe: it keeps an existing tag, and does not
start `release.yml` again while it runs for the tag or once the release
exists. To retry after `release.yml` failed, delete the draft release, then
re-run the job.

Pushing a `v*` tag by hand also starts `release.yml`; the tagged commit must
contain the tag's release-notes file.

## Tags are not signed

Release tags are unsigned annotated tags. What is signed are the release
files: the gateway binaries, the `gw` tarballs and both checksum files carry a
Sigstore build provenance attestation from `release.yml` running on the tag,
recorded in the Rekor transparency log. Verify downloads with those, as
described in [Verify a release download](deploy.md#verify-a-release-download),
not with the tag.
