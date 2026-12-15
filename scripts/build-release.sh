#!/usr/bin/env bash
set -euo pipefail

# Clear ambient target overrides so host helpers (`go run`) execute on the
# build runner; target GOOS/GOARCH are set explicitly on each `go build` below.
unset GOOS GOARCH

usage() {
  echo "Usage:" >&2
  echo "  $0 --check-tag --tag <vX.Y.Z>" >&2
  echo "  $0 --tag <vX.Y.Z> [--os <linux|darwin>] --arch <amd64|arm64> --out-dir <dir>" >&2
  echo "  $0 --checksums --tag <vX.Y.Z> --out-dir <dir>" >&2
  exit 2
}

mode="build"
tag=""
target_os="linux"
arch=""
out_dir=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --check-tag)
      mode="check-tag"
      shift
      ;;
    --checksums)
      mode="checksums"
      shift
      ;;
    --tag)
      [[ $# -ge 2 ]] || usage
      tag="$2"
      shift 2
      ;;
    --os)
      [[ $# -ge 2 ]] || usage
      target_os="$2"
      shift 2
      ;;
    --arch)
      [[ $# -ge 2 ]] || usage
      arch="$2"
      shift 2
      ;;
    --out-dir)
      [[ $# -ge 2 ]] || usage
      out_dir="$2"
      shift 2
      ;;
    *)
      usage
      ;;
  esac
done

[[ -n "$tag" ]] || usage

# Validate with the shared buildinfo.Semver parser so any tag it rejects
# (including numeric prereleases with leading zeros such as v0.1.1-01) fails.
CGO_ENABLED=0 GOOS="$(go env GOHOSTOS)" GOARCH="$(go env GOHOSTARCH)" go run ./internal/buildinfo/cmd "$tag"

if [[ "$mode" == "check-tag" ]]; then
  [[ -z "$arch" && -z "$out_dir" ]] || usage
  exit 0
fi

[[ -n "$out_dir" ]] || usage

if [[ "$mode" == "checksums" ]]; then
  [[ -z "$arch" ]] || usage
  (
    cd "$out_dir"
    bx_srv="bxtion_${tag}_linux"
    bx_linux="bx_${tag}_linux"
    bx_darwin="bx_${tag}_darwin"
    sha256sum \
      "${bx_srv}_amd64" "${bx_srv}_arm64" \
      "${bx_linux}_amd64.tar.gz" "${bx_linux}_arm64.tar.gz" \
      "${bx_darwin}_amd64.tar.gz" "${bx_darwin}_arm64.tar.gz" > SHA256SUMS
    sha256sum \
      "${bx_linux}_amd64.tar.gz" "${bx_linux}_arm64.tar.gz" \
      "${bx_darwin}_amd64.tar.gz" "${bx_darwin}_arm64.tar.gz" > "bx_${tag}_SHA256SUMS"
    sha256sum -c --strict SHA256SUMS >/dev/null
    sha256sum -c --strict "bx_${tag}_SHA256SUMS" >/dev/null
  )
  exit 0
fi

case "$target_os" in
  linux|darwin) ;;
  *) usage ;;
esac

case "$arch" in
  amd64)
    want_macho_hdr="cffaedfe07000001"
    host_linux_arch="x86_64"
    host_darwin_arch="x86_64"
    ;;
  arm64)
    want_macho_hdr="cffaedfe0c000001"
    host_linux_arch="aarch64"
    host_darwin_arch="arm64"
    ;;
  *)
    usage
    ;;
esac

mkdir -p "$out_dir"

# bx ships as bx_<tag>_<os>_<arch>.tar.gz: the bx binary, a gw compatibility
# link pointing at bx, the default agent skill (skill/SKILL.md and
# skill/references/), and the alternative intent-first skill
# (skill-intent-first/SKILL.md and skill-intent-first/references/), staged here
# first. Bxtion itself ships for Linux only.
stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT

ldflags="-s -w -X github.com/rot256/agent-oidc-gateway/internal/buildinfo.releaseVersion=${tag}"
cli_bin="${stage}/bx"
cli_tgz="${out_dir}/bx_${tag}_${target_os}_${arch}.tar.gz"

CGO_ENABLED=0 GOOS="${target_os}" GOARCH="${arch}" go build -trimpath -buildvcs=false -ldflags "${ldflags}" -o "${cli_bin}" ./cmd/bx
ln -s bx "${stage}/gw"

if [[ "${target_os}" == "linux" ]]; then
  srv_bin="${out_dir}/bxtion_${tag}_linux_${arch}"
  CGO_ENABLED=0 GOOS=linux GOARCH="${arch}" go build -trimpath -buildvcs=false -ldflags "${ldflags}" -o "${srv_bin}" ./cmd/bxtion
  for bin in "${srv_bin}" "${cli_bin}"; do
    if [[ ! -x "${bin}" ]]; then
      echo "expected executable binary at ${bin}" >&2
      exit 1
    fi
  done
  CGO_ENABLED=0 GOOS="$(go env GOHOSTOS)" GOARCH="$(go env GOHOSTARCH)" go run ./internal/buildinfo/cmd check-elf "${arch}" "${srv_bin}" "${cli_bin}"
  if [[ "$(uname -s)" == "Linux" && "$(uname -m)" == "${host_linux_arch}" ]]; then
    got_cli="$("${cli_bin}" --version)"
    if [[ "${got_cli}" != "bx ${tag}" ]]; then
      echo "unexpected bx --version output: got '${got_cli}', want 'bx ${tag}'" >&2
      exit 1
    fi
    got_compat="$("${stage}/gw" --version 2>/dev/null)"
    if [[ "${got_compat}" != "bx ${tag}" ]]; then
      echo "unexpected gw --version output: got '${got_compat}', want 'bx ${tag}'" >&2
      exit 1
    fi
    got_srv="$("${srv_bin}" -version)"
    if [[ "${got_srv}" != "${tag}" ]]; then
      echo "unexpected bxtion -version output: got '${got_srv}', want '${tag}'" >&2
      exit 1
    fi
  fi
else
  if [[ ! -x "${cli_bin}" ]]; then
    echo "expected executable binary at ${cli_bin}" >&2
    exit 1
  fi
  got_macho_hdr="$(od -An -tx1 -N 8 "${cli_bin}" | tr -d ' \n')"
  if [[ "${got_macho_hdr}" != "${want_macho_hdr}" ]]; then
    echo "binary ${cli_bin} Mach-O header ${got_macho_hdr} does not match expected ${want_macho_hdr} (darwin/${arch})" >&2
    exit 1
  fi
  if [[ "$(uname -s)" == "Darwin" && "$(uname -m)" == "${host_darwin_arch}" ]]; then
    got_cli="$("${cli_bin}" --version)"
    if [[ "${got_cli}" != "bx ${tag}" ]]; then
      echo "unexpected bx --version output: got '${got_cli}', want 'bx ${tag}'" >&2
      exit 1
    fi
    got_compat="$("${stage}/gw" --version 2>/dev/null)"
    if [[ "${got_compat}" != "bx ${tag}" ]]; then
      echo "unexpected gw --version output: got '${got_compat}', want 'bx ${tag}'" >&2
      exit 1
    fi
  fi
fi

# The skill files are the ones package skill embeds into bx, written by bx
# itself (built for this host), so the tarball and bx skill ship the same sets.
CGO_ENABLED=0 GOOS="$(go env GOHOSTOS)" GOARCH="$(go env GOHOSTARCH)" go run ./cmd/bx skill install "${stage}/skill"
CGO_ENABLED=0 GOOS="$(go env GOHOSTOS)" GOARCH="$(go env GOHOSTARCH)" go run ./cmd/bx skill install --intent-first "${stage}/skill-intent-first"
chmod 0755 "${cli_bin}"
find "${stage}/skill" "${stage}/skill-intent-first" -type d -exec chmod 0755 {} +
find "${stage}/skill" "${stage}/skill-intent-first" -type f -exec chmod 0644 {} +

# Reproducible: entries sorted by name, fixed mtime, owner and modes, and a
# gzip header without name or timestamp.
tar --sort=name --format=gnu --owner=0 --group=0 --numeric-owner --mtime=@0 \
  -C "${stage}" -cf - bx gw skill skill-intent-first | gzip -n -9 > "${cli_tgz}"
