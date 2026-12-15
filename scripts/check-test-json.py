#!/usr/bin/env python3
"""Verify go test -json output passed and executed every required test."""

import json
import sys


def main(argv: list[str]) -> int:
    if len(argv) < 3:
        sys.stderr.write(
            f"usage: {argv[0]} <go-test-json-file> <pkg:TestName> [<pkg:TestName> ...]\n"
        )
        return 2

    log_path = argv[1]
    required: list[tuple[str, str]] = []
    for spec in argv[2:]:
        pkg, sep, test = spec.partition(":")
        if not sep or not pkg or not test:
            sys.stderr.write(f"invalid required test spec (want pkg:TestName): {spec!r}\n")
            return 2
        required.append((pkg, test))

    passed: set[tuple[str, str]] = set()
    skipped: set[tuple[str, str]] = set()
    failed_tests: set[tuple[str, str]] = set()
    failed_pkgs: set[str] = set()
    failed_builds: set[str] = set()
    output_by_key: dict[tuple[str, str], list[str]] = {}
    pkg_output: dict[str, list[str]] = {}
    build_output: dict[str, list[str]] = {}
    total_passed = 0
    total_skipped = 0

    try:
        with open(log_path, "r", encoding="utf-8", errors="replace") as fh:
            for lineno, raw in enumerate(fh, 1):
                line = raw.strip()
                if not line:
                    continue
                try:
                    ev = json.loads(line)
                except json.JSONDecodeError as exc:
                    sys.stderr.write(f"{log_path}:{lineno}: malformed JSON: {exc}\n")
                    return 1
                if not isinstance(ev, dict):
                    sys.stderr.write(f"{log_path}:{lineno}: expected JSON object\n")
                    return 1

                action = ev.get("Action")
                pkg = ev.get("Package") or ""
                test = ev.get("Test") or ""
                import_path = ev.get("ImportPath") or ""
                failed_build = ev.get("FailedBuild") or ""
                out = ev.get("Output")
                if action == "output" and isinstance(out, str):
                    if test:
                        output_by_key.setdefault((pkg, test), []).append(out)
                    else:
                        pkg_output.setdefault(pkg, []).append(out)
                elif action == "build-output" and isinstance(out, str):
                    build_output.setdefault(import_path, []).append(out)
                elif action == "build-fail":
                    if import_path:
                        failed_builds.add(import_path)
                elif action == "pass" and test:
                    passed.add((pkg, test))
                    total_passed += 1
                elif action == "skip" and test:
                    skipped.add((pkg, test))
                    total_skipped += 1
                elif action == "fail":
                    if failed_build:
                        failed_builds.add(failed_build)
                    if test:
                        failed_tests.add((pkg, test))
                    elif pkg:
                        failed_pkgs.add(pkg)
    except OSError as exc:
        sys.stderr.write(f"open {log_path}: {exc}\n")
        return 1

    # Echo output for any failing builds, tests, or packages so CI logs show the failure.
    printed_builds: set[str] = set()
    for imp in sorted(failed_builds):
        printed_builds.add(imp)
        for chunk in build_output.get(imp, ()):
            sys.stdout.write(chunk)
    for key in sorted(failed_tests):
        for chunk in output_by_key.get(key, ()):
            sys.stdout.write(chunk)
    for pkg in sorted(failed_pkgs):
        if pkg not in printed_builds:
            for chunk in build_output.get(pkg, ()):
                sys.stdout.write(chunk)
        for chunk in pkg_output.get(pkg, ()):
            sys.stdout.write(chunk)

    problems: list[str] = []
    for pkg, test in required:
        key = (pkg, test)
        if key in failed_tests:
            problems.append(f"FAILED required test: {pkg}:{test}")
        elif key in skipped:
            problems.append(f"SKIPPED required test: {pkg}:{test}")
        elif key not in passed:
            problems.append(f"MISSING pass event for required test: {pkg}:{test}")

    if failed_tests or failed_pkgs or failed_builds:
        problems.append(
            f"go test reported failures ({len(failed_tests)} test(s), "
            f"{len(failed_pkgs)} package(s), {len(failed_builds)} build(s))"
        )

    if problems:
        for p in problems:
            sys.stderr.write(p + "\n")
        return 1

    sys.stdout.write(
        f"Verified {len(required)} required test(s) passed "
        f"(total test events: {total_passed} passed, {total_skipped} skipped).\n"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
