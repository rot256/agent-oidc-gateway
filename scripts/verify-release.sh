#!/usr/bin/env bash
set -euo pipefail

# Verify a complete downloaded release of agent-oidc-gateway.
#
# DIR must hold every asset of release <tag>: the gateway binaries
# agent-oidc-gateway_<tag>_linux_{amd64,arm64}, the gw tarballs
# gw_<tag>_linux_{amd64,arm64}.tar.gz (gw and its agent skill), SHA256SUMS,
# gw_<tag>_SHA256SUMS and the Sigstore bundle
# agent-oidc-gateway_<tag>.sigstore.json. Any missing asset fails. Then:
#   1. each checksum file lists exactly its expected assets, and every
#      listed checksum matches (sha256sum -c --strict);
#   2. each gateway binary, gw tarball and checksum file has a build
#      provenance attestation stored by GitHub (gh attestation verify);
#   3. the same attestation in the bundle verifies without GitHub's API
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

srv="agent-oidc-gateway_${tag}_linux"
tgz="gw_${tag}_linux"
gw_assets=("${tgz}_amd64.tar.gz" "${tgz}_arm64.tar.gz")
assets=("${srv}_amd64" "${srv}_arm64" "${gw_assets[@]}")
subjects=("${assets[@]}" SHA256SUMS "$gw_sums")

cd "$dir"
missing=()
for asset in "${subjects[@]}" "$bundle"; do
  [[ -f "$asset" ]] || missing+=("$asset")
done
[[ ${#missing[@]} -eq 0 ]] || die "missing from $dir: ${missing[*]}"

# check_manifest <file> <name>...: the file has one "<64 hex digits>  <name>"
# line, as written by sha256sum, for each expected name and nothing else.
check_manifest() {
  local file="$1"
  shift
  local want got
  want="$(printf '%s\n' "$@" | LC_ALL=C sort)"
  got="$(sed -E 's/^[0-9a-f]{64}  //' "$file" | LC_ALL=C sort)"
  if [[ "$(grep -cvE '^[0-9a-f]{64}  [^/]+$' "$file")" != 0 || "$got" != "$want" ]]; then
    die "$file does not list exactly: $*"
  fi
}
check_manifest SHA256SUMS "${assets[@]}"
check_manifest "$gw_sums" "${gw_assets[@]}"
sha256sum -c --strict SHA256SUMS
sha256sum -c --strict "$gw_sums"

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
