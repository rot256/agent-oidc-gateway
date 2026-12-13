#!/usr/bin/env bash
set -euo pipefail

# Verify downloaded release assets of agent-oidc-gateway.
#
# For every asset in DIR that SHA256SUMS lists, and for SHA256SUMS and
# gw_<tag>_SHA256SUMS themselves, this checks:
#   1. the SHA-256 checksum (sha256sum -c);
#   2. the build provenance attestation stored by GitHub
#      (gh attestation verify);
#   3. the same attestation in the release's Sigstore bundle
#      agent-oidc-gateway_<tag>.sigstore.json, without GitHub's API
#      (cosign verify-blob-attestation).
# Checks 2 and 3 accept only a signing certificate issued to this
# repository's release workflow running for refs/tags/<tag>, recorded in
# the Rekor transparency log. Needs sha256sum, gh (logged in) and cosign.
# The release workflow runs this script before it publishes a release.

repo_url="https://github.com/rot256/agent-oidc-gateway"
repo="${repo_url#https://github.com/}"
workflow=".github/workflows/release.yml"
issuer="https://token.actions.githubusercontent.com"

usage() {
  echo "Usage: $0 <tag> <dir>" >&2
  exit 2
}

die() {
  echo "$0: $*" >&2
  exit 1
}

[[ $# -eq 2 ]] || usage
tag="$1"
dir="$2"
[[ -n "$tag" ]] || usage
[[ -d "$dir" ]] || die "not a directory: $dir"

for tool in sha256sum gh cosign; do
  command -v "$tool" >/dev/null || die "$tool not found in PATH"
done

ref="refs/tags/${tag}"
identity="${repo_url}/${workflow}@${ref}"
bundle="agent-oidc-gateway_${tag}.sigstore.json"
gw_sums="gw_${tag}_SHA256SUMS"

cd "$dir"
[[ -f SHA256SUMS ]] || die "SHA256SUMS not found in $dir"
[[ -f "$bundle" ]] || die "$bundle not found in $dir"

# Assets listed in SHA256SUMS that are present in DIR. Each line is
# "<64 hex digits>  <name>" as written by sha256sum.
subjects=()
while IFS= read -r line; do
  [[ "$line" =~ ^[0-9a-f]{64}\ \ ([^/]+)$ ]] || die "malformed line in SHA256SUMS: $line"
  name="${BASH_REMATCH[1]}"
  if [[ -f "$name" ]]; then
    subjects+=("$name")
  fi
done < SHA256SUMS
[[ ${#subjects[@]} -gt 0 ]] || die "none of the assets listed in SHA256SUMS is in $dir"

sha256sum -c --strict --ignore-missing SHA256SUMS
subjects+=(SHA256SUMS)
if [[ -f "$gw_sums" ]]; then
  sha256sum -c --strict --ignore-missing "$gw_sums"
  subjects+=("$gw_sums")
fi

for subject in "${subjects[@]}"; do
  gh attestation verify "$subject" \
    --repo "$repo" \
    --signer-workflow "${repo}/${workflow}" \
    --source-ref "$ref" \
    --deny-self-hosted-runners
  cosign verify-blob-attestation \
    --bundle "$bundle" \
    --certificate-identity "$identity" \
    --certificate-oidc-issuer "$issuer" \
    --type slsaprovenance1 \
    "$subject"
  echo "$subject: attestation OK"
done
