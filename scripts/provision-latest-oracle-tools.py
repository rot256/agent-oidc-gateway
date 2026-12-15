#!/usr/bin/env python3
"""Provision the newest oracle tools for the release-time conformance run.

Unlike provision-oracle-tools.py (pinned versions and digests for per-commit
CI), this takes each tool from the runner image when it has one and installs
the newest release at run time otherwise, with no version or checksum pins.
Downloads are still checked against the digests their publisher serves next
to them where one exists.

It links every tool into DEST/bin under the names the conformance tests use,
writes a manifest of the resolved versions (the schema the tests read from
scripts/oracle-tools.json, plus where each tool came from) to --manifest-out,
and prints every resolved version.
"""

import argparse
import hashlib
import io
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
from pathlib import Path

USER_AGENT = "gw-oracle-provision-latest/1"
PROVIDERS = ("hashicorp/aws", "hetznercloud/hcloud")


class HTTPSOnlyRedirects(urllib.request.HTTPRedirectHandler):
    """Follows redirects only to HTTPS URLs."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.startswith("https://"):
            raise RuntimeError(f"refusing redirect to non-HTTPS URL: {newurl}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


OPENER = urllib.request.build_opener(HTTPSOnlyRedirects)


def fetch(url: str) -> bytes:
    if not url.startswith("https://"):
        raise RuntimeError(f"refusing non-HTTPS URL: {url}")
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with OPENER.open(req, timeout=300) as resp:
        return resp.read()


def fetch_json(url: str):
    return json.loads(fetch(url))


def check_sha256(data: bytes, want: str, what: str) -> None:
    got = hashlib.sha256(data).hexdigest()
    if got != want.lower():
        raise RuntimeError(f"SHA-256 mismatch for {what}: got {got}, publisher says {want}")


def first_line(argv: list[str], env: dict) -> str:
    proc = subprocess.run(argv, env=env, capture_output=True, text=True, check=True, timeout=60)
    out = proc.stdout or proc.stderr
    return out.splitlines()[0] if out else ""


# External-tool exception: most oracle CLIs (git, ssh, gh, aws, node, hcloud, cf)
# provide no machine-readable version output, so we match the first banner line.
# Each tool's version line: the pattern that extracts the version, and the
# prefix and suffix around it in the version_regex the tests match.
VERSION_FORMS = {
    "git": (["--version"], r"^git version (\S+)$", "^git version ", "$"),
    "ssh": (["-V"], r"^OpenSSH_([^ ,]+)", "^OpenSSH_", r"\b"),
    "gh": (["--version"], r"^gh version (\S+) \(", "^gh version ", r" \("),
    "aws": (["--version"], r"^aws-cli/(\S+) ", "^aws-cli/", " "),
    "node": (["--version"], r"^v(\S+)$", "^v", "$"),
    "hcloud": (["version"], r"^hcloud v?(\S+)$", "^hcloud ", "$"),
    "terraform": (["version"], r"^Terraform v(\S+)$", "^Terraform v", "$"),
    "cf": (["--version"], r"^(\S+)$", "^", "$"),
}


def resolve_version(name: str, bin_dir: Path) -> tuple[str, str, list[str]]:
    args, pattern, prefix, suffix = VERSION_FORMS[name]
    env = {"PATH": f"{bin_dir}{os.pathsep}/usr/bin:/bin", "HOME": str(bin_dir.parent), "LC_ALL": "C"}
    line = first_line([str(bin_dir / name), *args], env)
    m = re.match(pattern, line)
    if m is None:
        raise RuntimeError(f"cannot read the {name} version from {line!r}")
    version = m.group(1)
    regex = prefix + re.escape(version) + suffix
    if re.search(regex, line) is None:
        raise RuntimeError(f"{name} version pattern {regex!r} does not match {line!r}")
    return version, regex, args


def link(target: Path, link_path: Path) -> None:
    if link_path.exists() or link_path.is_symlink():
        link_path.unlink()
    link_path.symlink_to(target)


def runner_tool(name: str) -> Path | None:
    found = shutil.which(name)
    return Path(found).resolve() if found else None


def install_hcloud(dest_root: Path) -> Path:
    data = fetch("https://github.com/hetznercloud/cli/releases/latest/download/hcloud-linux-amd64.tar.gz")
    sums = fetch("https://github.com/hetznercloud/cli/releases/latest/download/checksums.txt").decode()
    want = next((l.split()[0] for l in sums.splitlines() if l.endswith(" hcloud-linux-amd64.tar.gz")), None)
    if want is None:
        raise RuntimeError("hcloud checksums.txt does not list hcloud-linux-amd64.tar.gz")
    check_sha256(data, want, "hcloud-linux-amd64.tar.gz")
    out = dest_root / "hcloud" / "hcloud"
    out.parent.mkdir(parents=True)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
        member = tf.getmember("hcloud")
        if not member.isfile():
            raise RuntimeError("hcloud archive member is not a file")
        out.write_bytes(tf.extractfile(member).read())
    out.chmod(0o755)
    return out


def hashicorp_zip_binary(product: str, version: str, filename: str, member: str, out: Path) -> None:
    base = f"https://releases.hashicorp.com/{product}/{version}"
    data = fetch(f"{base}/{filename}")
    sums = fetch(f"{base}/{product}_{version}_SHA256SUMS").decode()
    want = next((l.split()[0] for l in sums.splitlines() if l.endswith("  " + filename)), None)
    if want is None:
        raise RuntimeError(f"{product} {version} SHA256SUMS does not list {filename}")
    check_sha256(data, want, filename)
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        out.write_bytes(zf.read(member))
    out.chmod(0o755)


def install_terraform(dest_root: Path) -> Path:
    version = fetch_json("https://checkpoint-api.hashicorp.com/v1/check/terraform")["current_version"]
    out = dest_root / "terraform" / "terraform"
    out.parent.mkdir(parents=True)
    hashicorp_zip_binary("terraform", version, f"terraform_{version}_linux_amd64.zip", "terraform", out)
    return out


def install_provider(source: str, dest_root: Path) -> tuple[str, Path]:
    """Install the newest release of a Terraform provider from the registry."""
    namespace, ptype = source.split("/")
    api = f"https://registry.terraform.io/v1/providers/{namespace}/{ptype}"
    version = fetch_json(api)["version"]
    pkg = fetch_json(f"{api}/{version}/download/linux/amd64")
    data = fetch(pkg["download_url"])
    check_sha256(data, pkg["shasum"], pkg["filename"])
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        members = [n for n in zf.namelist() if n.startswith(f"terraform-provider-{ptype}_v")]
        if len(members) != 1 or "/" in members[0]:
            raise RuntimeError(f"unexpected {source} {version} package layout: {zf.namelist()}")
        out = dest_root / "providers" / members[0]
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(zf.read(members[0]))
    out.chmod(0o755)
    return version, out


def install_cf(dest_root: Path, bin_dir: Path, cache_dir: Path) -> Path:
    """Install the newest cf package from npm with the runner's Node.js."""
    npm = runner_tool("npm")
    node = bin_dir / "node"
    if npm is None:
        raise RuntimeError("the runner has no npm to install cf with")
    install_dir = dest_root / "cf"
    install_dir.mkdir(parents=True)
    (install_dir / "package.json").write_text('{"name": "gw-cf-oracle-latest", "private": true}\n', encoding="utf-8")
    subprocess.run(
        [str(npm), "install", "--ignore-scripts", "--no-audit", "--no-fund", "--update-notifier=false",
         "--cache", str(cache_dir / "npm"), "cf@latest"],
        cwd=install_dir, check=True, stdout=subprocess.DEVNULL,
    )
    pkg = json.loads((install_dir / "node_modules" / "cf" / "package.json").read_text(encoding="utf-8"))
    bin_entry = pkg["bin"]["cf"] if isinstance(pkg.get("bin"), dict) else pkg["bin"]
    entry = (install_dir / "node_modules" / "cf" / bin_entry).resolve()
    if not entry.is_file():
        raise RuntimeError(f"npm install did not produce {entry}")
    launcher = install_dir / "cf-launcher"
    launcher.write_text(
        "#!/bin/sh\n"
        f"exec {shlex.quote(str(node.resolve()))} {shlex.quote(str(entry))} \"$@\"\n",
        encoding="utf-8",
    )
    launcher.chmod(0o755)
    return launcher


def install_python_sdk(dest_root: Path) -> dict:
    """Install the newest boto3 and botocore into DEST/python."""
    venv = dest_root / "python"
    subprocess.run([sys.executable, "-m", "venv", str(venv)], check=True)
    py = venv / "bin" / "python"
    subprocess.run([str(py), "-m", "pip", "install", "--quiet", "--only-binary=:all:", "boto3", "botocore"], check=True)
    out = subprocess.run(
        [str(py), "-c", "import boto3, botocore, json; print(json.dumps({'boto3': boto3.__version__, 'botocore': botocore.__version__}))"],
        capture_output=True, text=True, check=True,
    ).stdout
    return json.loads(out)


def main() -> int:
    parser = argparse.ArgumentParser(description="Provision the newest oracle tools.")
    parser.add_argument("--dest", required=True, help="Private installation directory")
    parser.add_argument("--manifest-out", required=True, help="Where to write the resolved manifest")
    args = parser.parse_args()

    dest_root = Path(args.dest).resolve()
    if dest_root.exists():
        shutil.rmtree(dest_root)
    bin_dir = dest_root / "bin"
    bin_dir.mkdir(parents=True)
    cache = tempfile.TemporaryDirectory(prefix="gw-oracle-latest-")
    cache_dir = Path(cache.name)

    tools = []

    def add(name: str, path: Path, source: str) -> None:
        link(path, bin_dir / name)
        version, regex, version_args = resolve_version(name, bin_dir)
        tools.append({"name": name, "version": version, "version_args": version_args,
                      "version_regex": regex, "path": str(path), "source": source})

    try:
        for name in ("git", "ssh", "gh", "aws", "node"):
            path = runner_tool(name)
            if path is None:
                raise RuntimeError(f"the runner image has no {name}")
            add(name, path, "runner")
            if name == "ssh":
                keygen = runner_tool("ssh-keygen")
                if keygen is None:
                    raise RuntimeError("the runner image has ssh but no ssh-keygen")
                link(keygen, bin_dir / "ssh-keygen")
        for name, install in (("hcloud", install_hcloud), ("terraform", install_terraform)):
            path = runner_tool(name)
            if path is not None:
                add(name, path, "runner")
            else:
                add(name, install(dest_root), "installed")
        add("cf", install_cf(dest_root, bin_dir, cache_dir), "installed")
        for source in PROVIDERS:
            version, path = install_provider(source, dest_root)
            ptype = source.split("/")[1]
            link(path, bin_dir / f"terraform-provider-{ptype}")
            tools.append({"name": f"terraform-provider-{ptype}", "version": version,
                          "provider": f"registry.terraform.io/{source}", "binary_path": path.name,
                          "path": str(path), "source": "installed"})
        python_packages = install_python_sdk(dest_root)
    finally:
        cache.cleanup()

    manifest = {"schema_version": 1, "platform": "linux/amd64", "tools": tools, "python_packages": python_packages}
    Path(args.manifest_out).write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    for tool in tools:
        print(f"{tool['name']:<28} {tool['version']:<16} {tool['source']:<10} {tool['path']}")
    for name, version in sorted(python_packages.items()):
        print(f"{name:<28} {version:<16} installed  (pip)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
