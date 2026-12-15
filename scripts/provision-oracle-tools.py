#!/usr/bin/env python3
"""Provision pinned oracle CLI binaries into a private tool directory.

Caches only the publisher archives and re-verifies every archive's SHA-256
digest against the checked-in manifest before extraction on every run (both
cold downloads and warm cache restores). Extracts into a clean private tool
directory and verifies exact version tokens without falling back to ambient
runner tools.
"""

import argparse
import hashlib
import json
import os
import platform
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
from pathlib import Path


def host_platform() -> str:
    sys_name = platform.system().lower()
    machine = platform.machine().lower()
    arch_map = {
        "x86_64": "amd64",
        "amd64": "amd64",
        "aarch64": "arm64",
        "arm64": "arm64",
    }
    return f"{sys_name}/{arch_map.get(machine, machine)}"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def ensure_verified_archive(tool: dict, cache_dir: Path) -> tuple[Path, str]:
    expected = tool["sha256"].lower()
    archive_path = cache_dir / f"{tool['name']}-{tool['version']}-{expected[:16]}.pkg"
    if archive_path.is_file():
        got = sha256_file(archive_path)
        if got == expected:
            return archive_path, "cached"
        archive_path.unlink(missing_ok=True)

    url = tool["url"]
    if not url.startswith("https://"):
        raise RuntimeError(f"refusing non-HTTPS artifact URL: {url}")

    tmp_path = cache_dir / f".{archive_path.name}.tmp"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "gw-oracle-provision/1"})
        with urllib.request.urlopen(req, timeout=120) as resp, tmp_path.open("wb") as out:
            shutil.copyfileobj(resp, out)
        got = sha256_file(tmp_path)
        if got != expected:
            raise RuntimeError(
                f"SHA-256 mismatch for {url}: got {got}, expected {expected}"
            )
        tmp_path.replace(archive_path)
    finally:
        tmp_path.unlink(missing_ok=True)
    return archive_path, "downloaded"


def safe_extract_zip(archive: Path, out_dir: Path) -> None:
    out_resolved = out_dir.resolve()
    with zipfile.ZipFile(archive, "r") as zf:
        for info in zf.infolist():
            member_path = (out_dir / info.filename).resolve()
            if member_path != out_resolved and out_resolved not in member_path.parents:
                raise RuntimeError(f"unsafe zip member path: {info.filename}")
        zf.extractall(out_dir)
        # Preserve Unix executable permissions stored in zip external_attr.
        for info in zf.infolist():
            mode = (info.external_attr >> 16) & 0o777
            if mode:
                target = out_dir / info.filename
                if target.exists() and not target.is_symlink():
                    os.chmod(target, mode)


def install_binary_from_targz(archive: Path, binary_path: str, dest_bin: Path) -> None:
    with tarfile.open(archive, "r:gz") as tf:
        target_member = None
        norm_want = binary_path.lstrip("./")
        for member in tf.getmembers():
            norm_name = member.name.lstrip("./")
            if norm_name == norm_want:
                target_member = member
                break
        if target_member is None or not target_member.isfile():
            raise RuntimeError(f"binary {binary_path!r} not found in {archive.name}")
        src = tf.extractfile(target_member)
        if src is None:
            raise RuntimeError(f"failed to extract {binary_path!r} from {archive.name}")
        with src, dest_bin.open("wb") as out:
            shutil.copyfileobj(src, out)
    dest_bin.chmod(0o755)


def install_binary_from_zip(archive: Path, binary_path: str, dest_bin: Path) -> None:
    with zipfile.ZipFile(archive, "r") as zf:
        norm_want = binary_path.lstrip("./")
        matched = None
        for name in zf.namelist():
            if name.lstrip("./") == norm_want:
                matched = name
                break
        if matched is None:
            raise RuntimeError(f"binary {binary_path!r} not found in {archive.name}")
        with zf.open(matched, "r") as src, dest_bin.open("wb") as out:
            shutil.copyfileobj(src, out)
    dest_bin.chmod(0o755)


def install_awscli_zip(archive: Path, dest_root: Path, bin_dir: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="awscli-extract-") as tmp:
        tmp_path = Path(tmp)
        safe_extract_zip(archive, tmp_path)
        installer = tmp_path / "aws" / "install"
        if not installer.is_file():
            raise RuntimeError("aws/install not found in AWS CLI archive")
        installer.chmod(0o755)
        install_dir = dest_root / "aws-cli"
        if install_dir.exists():
            shutil.rmtree(install_dir)
        subprocess.run(
            [
                str(installer),
                "--install-dir",
                str(install_dir),
                "--bin-dir",
                str(bin_dir),
                "--update",
            ],
            check=True,
        )
        # Convert installer symlinks to relative paths so dest_root is relocatable.
        for link_name in ("aws", "aws_completer"):
            link_path = bin_dir / link_name
            target = install_dir / "v2" / "current" / "bin" / link_name
            if target.exists():
                rel = os.path.relpath(target, bin_dir)
                if link_path.exists() or link_path.is_symlink():
                    link_path.unlink()
                link_path.symlink_to(rel)


def safe_extract_targz(archive: Path, out_dir: Path, mode: str = "r:gz") -> None:
    out_resolved = out_dir.resolve()
    with tarfile.open(archive, mode) as tf:
        members = tf.getmembers()
        for member in members:
            if member.isdev() or member.isfifo():
                raise RuntimeError(f"refusing special tar member: {member.name}")
            member_path = (out_dir / member.name).resolve()
            if member_path != out_resolved and out_resolved not in member_path.parents:
                raise RuntimeError(f"unsafe tar member path: {member.name}")
            if member.issym():
                link_target = (member_path.parent / member.linkname).resolve()
                if link_target != out_resolved and out_resolved not in link_target.parents:
                    raise RuntimeError(f"unsafe tar symlink target: {member.name} -> {member.linkname}")
            elif member.islnk():
                link_target = (out_dir / member.linkname).resolve()
                if link_target != out_resolved and out_resolved not in link_target.parents:
                    raise RuntimeError(f"unsafe tar hardlink target: {member.name} -> {member.linkname}")
        tf.extractall(out_dir, members=members, filter="data")


def install_openssh_src(archive: Path, bin_dir: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="openssh-build-") as tmp:
        tmp_path = Path(tmp)
        safe_extract_targz(archive, tmp_path)
        src_dirs = sorted(p for p in tmp_path.iterdir() if p.is_dir())
        if len(src_dirs) != 1 or not (src_dirs[0] / "configure").is_file():
            raise RuntimeError("unexpected OpenSSH source archive layout")
        src_dir = src_dirs[0]
        jobs = str(min(os.cpu_count() or 2, 4))
        subprocess.run(
            ["./configure", "--without-openssl", "--without-zlib"],
            cwd=src_dir,
            check=True,
            stdout=subprocess.DEVNULL,
        )
        subprocess.run(
            ["make", f"-j{jobs}", "ssh", "ssh-keygen"],
            cwd=src_dir,
            check=True,
            stdout=subprocess.DEVNULL,
        )
        for name in ("ssh", "ssh-keygen"):
            built = src_dir / name
            if not built.is_file():
                raise RuntimeError(f"OpenSSH build did not produce {name}")
            dest = bin_dir / name
            shutil.copy2(built, dest)
            dest.chmod(0o755)


def install_git_src(archive: Path, dest_root: Path, bin_dir: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="git-build-") as tmp:
        tmp_path = Path(tmp)
        safe_extract_targz(archive, tmp_path)
        src_dirs = sorted(p for p in tmp_path.iterdir() if p.is_dir())
        if len(src_dirs) != 1 or not (src_dirs[0] / "Makefile").is_file():
            raise RuntimeError("unexpected Git source archive layout")
        src_dir = src_dirs[0]
        install_dir = dest_root / "git"
        if install_dir.exists():
            shutil.rmtree(install_dir)
        jobs = str(min(os.cpu_count() or 2, 4))
        make_flags = [
            f"-j{jobs}",
            f"prefix={install_dir}",
            "NO_TCLTK=1",
            "NO_GETTEXT=1",
            "NO_PERL=1",
            "NO_PYTHON=1",
            "NO_EXPAT=1",
            "NO_CURL=1",
            "NO_OPENSSL=1",
            "NO_RUST=1",
            "RUNTIME_PREFIX=YesPlease",
        ]
        subprocess.run(
            ["make", *make_flags, "install"],
            cwd=src_dir,
            check=True,
            stdout=subprocess.DEVNULL,
        )
        for name in ("git", "git-upload-pack", "git-receive-pack"):
            target = install_dir / "bin" / name
            if not target.is_file():
                raise RuntimeError(f"Git build did not produce {name}")
            link_path = bin_dir / name
            rel = os.path.relpath(target, bin_dir)
            if link_path.exists() or link_path.is_symlink():
                link_path.unlink()
            link_path.symlink_to(rel)


def install_node_tarxz(archive: Path, tool: dict, dest_root: Path, bin_dir: Path) -> None:
    install_dir = dest_root / "node"
    if install_dir.exists():
        shutil.rmtree(install_dir)
    with tempfile.TemporaryDirectory(prefix="node-extract-") as tmp:
        tmp_path = Path(tmp)
        safe_extract_targz(archive, tmp_path, "r:xz")
        src_dirs = sorted(p for p in tmp_path.iterdir() if p.is_dir())
        if len(src_dirs) != 1 or not (src_dirs[0] / "bin" / "node").is_file():
            raise RuntimeError("unexpected Node.js archive layout")
        shutil.move(str(src_dirs[0]), install_dir)
    link_path = bin_dir / tool["name"]
    link_path.symlink_to(os.path.relpath(install_dir / "bin" / "node", bin_dir))


def install_npm_lock(tool: dict, manifest_dir: Path, dest_root: Path, bin_dir: Path, cache_dir: Path) -> None:
    """Install an npm package exactly as pinned by a checked-in package-lock.json.

    npm ci verifies every package against the lockfile's sha512 integrity and
    fails if package.json and the lockfile disagree. Install scripts are not run.
    """
    lock_dir = (manifest_dir / tool["lock_dir"]).resolve()
    node_dir = dest_root / "node" / "bin"
    if not (node_dir / "npm").is_file():
        raise RuntimeError(f"{tool['name']} needs the pinned node tool installed first")
    install_dir = dest_root / tool["name"]
    if install_dir.exists():
        shutil.rmtree(install_dir)
    install_dir.mkdir(parents=True)
    for name in ("package.json", "package-lock.json"):
        shutil.copy2(lock_dir / name, install_dir / name)
    env = dict(os.environ)
    env["PATH"] = f"{node_dir}{os.pathsep}{env.get('PATH', '')}"
    subprocess.run(
        [
            str(node_dir / "npm"),
            "ci",
            "--ignore-scripts",
            "--no-audit",
            "--no-fund",
            "--update-notifier=false",
            "--cache",
            str(cache_dir / "npm"),
        ],
        cwd=install_dir,
        env=env,
        check=True,
        stdout=subprocess.DEVNULL,
    )
    entry = install_dir / "node_modules" / tool["package"] / tool["entry"]
    if not entry.is_file():
        raise RuntimeError(f"npm install did not produce {entry}")
    launcher = bin_dir / tool["name"]
    # Absolute paths: the launcher may be reached through symlinks.
    launcher.write_text(
        "#!/bin/sh\n"
        f"exec {shlex.quote(str(node_dir / 'node'))} {shlex.quote(str(entry))} \"$@\"\n",
        encoding="utf-8",
    )
    launcher.chmod(0o755)


def verify_tool_version(tool: dict, bin_dir: Path) -> str:
    bin_path = bin_dir / tool["name"]
    if not bin_path.exists():
        raise RuntimeError(f"missing installed binary: {bin_path}")
    st = os.stat(bin_path)
    if not stat.S_ISREG(st.st_mode) or (st.st_mode & 0o111) == 0:
        raise RuntimeError(f"tool is not executable: {bin_path}")

    env = {
        "PATH": str(bin_dir),
        "HOME": str(bin_dir.parent),
        "LC_ALL": "C",
    }
    proc = subprocess.run(
        [str(bin_path), *tool["version_args"]],
        env=env,
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    output = proc.stdout or proc.stderr
    # External-tool exception: most oracle CLIs (git, ssh, gh, aws, node, hcloud, cf)
    # provide no machine-readable version output, so we verify the first banner line.
    first_line = output.splitlines()[0] if output else ""
    pattern = tool["version_regex"]
    if re.search(pattern, first_line) is None:
        raise RuntimeError(
            f"unexpected version for {tool['name']}: got {first_line!r}, want pattern {pattern!r}"
        )
    return first_line


def main() -> int:
    parser = argparse.ArgumentParser(description="Provision pinned oracle tools.")
    parser.add_argument("--manifest", required=True, help="Path to oracle-tools.json")
    parser.add_argument("--dest", required=True, help="Private installation directory")
    parser.add_argument(
        "--cache-dir",
        help="Optional archive cache directory (re-verified by SHA-256 before extraction)",
    )
    parser.add_argument(
        "--tool",
        action="append",
        dest="tools",
        help="Install only the named tool(s) from the manifest (repeatable; default: all)",
    )
    args = parser.parse_args()

    manifest_path = Path(args.manifest).resolve()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    want_platform = manifest["platform"]
    got_platform = host_platform()
    if got_platform != want_platform:
        print(
            f"oracle provisioning requires {want_platform} (running on {got_platform})",
            file=sys.stderr,
        )
        return 1

    selected_tools = manifest["tools"]
    if args.tools:
        requested = set(args.tools)
        known = {t["name"] for t in manifest["tools"]}
        unknown = sorted(requested - known)
        if unknown:
            print(
                f"unknown --tool name(s) not in {manifest_path.name}: {', '.join(unknown)}",
                file=sys.stderr,
            )
            return 1
        selected_tools = [t for t in manifest["tools"] if t["name"] in requested]

    dest_root = Path(args.dest).resolve()
    if dest_root.exists():
        shutil.rmtree(dest_root)
    bin_dir = dest_root / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)

    temp_cache = None
    if args.cache_dir:
        cache_dir = Path(args.cache_dir).resolve()
        cache_dir.mkdir(parents=True, exist_ok=True)
    else:
        temp_cache = tempfile.TemporaryDirectory(prefix="gw-oracle-archives-")
        cache_dir = Path(temp_cache.name)

    try:
        for tool in selected_tools:
            if tool["platform"] != want_platform:
                raise RuntimeError(
                    f"tool {tool['name']} platform {tool['platform']} != {want_platform}"
                )
            archive_type = tool["archive_type"]
            if archive_type == "npm-lock":
                install_npm_lock(tool, manifest_path.parent, dest_root, bin_dir, cache_dir)
                line = verify_tool_version(tool, bin_dir)
                print(f"verified {tool['name']} (npm ci, sha512 lockfile ok): {line}")
                continue
            archive, source = ensure_verified_archive(tool, cache_dir)
            if archive_type == "tar.gz":
                install_binary_from_targz(archive, tool["binary_path"], bin_dir / tool["name"])
            elif archive_type == "zip":
                install_binary_from_zip(archive, tool["binary_path"], bin_dir / tool["name"])
            elif archive_type == "awscli-zip":
                install_awscli_zip(archive, dest_root, bin_dir)
            elif archive_type == "openssh-src":
                install_openssh_src(archive, bin_dir)
            elif archive_type == "git-src":
                install_git_src(archive, dest_root, bin_dir)
            elif archive_type == "node-tar.xz":
                install_node_tarxz(archive, tool, dest_root, bin_dir)
            else:
                raise RuntimeError(f"unsupported archive_type: {archive_type}")

            # Terraform plugins have no standalone version command. Terraform
            # checks the pinned provider version and lock in the conformance test.
            line = verify_tool_version(tool, bin_dir) if "version_args" in tool else tool["version"]
            print(f"verified {tool['name']} ({source}, sha256 ok): {line}")
    finally:
        if temp_cache is not None:
            temp_cache.cleanup()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
