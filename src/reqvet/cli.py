from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

from . import __version__

PKG_NAME_RE = re.compile(r"^([A-Za-z0-9_.\-]+)(.*)$")


def parse_requirements(path: Path) -> tuple[dict[str, list[str]], list[str], list[int]]:
    """Parse requirements file into (packages_map, insecure_sources, malformed_lines)."""
    packages: dict[str, list[str]] = {}
    insecure: list[str] = []
    malformed: list[int] = []

    for line_no, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue

        # Strip trailing inline comments
        if " #" in line:
            line = line.split(" #", 1)[0].strip()

        if "http://" in line:
            insecure.append(f"Line {line_no}: Insecure HTTP source found: '{line}'")

        if line.startswith(("-r ", "--requirement ", "-f ", "--find-links ", "-i ", "--index-url ")):
            continue

        if line.startswith("-e "):
            line = line[3:].strip()

        match = PKG_NAME_RE.match(line)
        if not match:
            malformed.append(line_no)
            continue

        name = match.group(1).lower().replace("_", "-")
        spec = match.group(2).strip()
        packages.setdefault(name, []).append(spec)

    return packages, insecure, malformed


def audit_requirements(
    req_path: Path,
    *,
    require_pinned: bool = False,
    disallow_loose_gte: bool = False,
) -> tuple[list[str], list[str]]:
    """Audit requirements file and return (errors, warnings)."""
    errors, warnings, _, _ = _audit(req_path, require_pinned, disallow_loose_gte)
    return errors, warnings


def _audit(
    req_path: Path, require_pinned: bool, disallow_loose_gte: bool
) -> tuple[list[str], list[str], int, int]:
    """Return findings, unique package count and packages without findings."""
    errors: list[str] = []
    warnings: list[str] = []

    packages, insecure, malformed = parse_requirements(req_path)

    for warning in insecure:
        warnings.append(warning)
    for line_no in malformed:
        errors.append(f"Malformed requirement at line {line_no}")

    passed = 0
    for name, specs in packages.items():
        before = len(errors) + len(warnings)
        if len(specs) > 1:
            unique_specs = sorted(set(specs))
            if len(unique_specs) > 1:
                errors.append(f"Conflicting duplicate specifications for '{name}': {unique_specs}")
            else:
                warnings.append(f"Redundant duplicate requirement for '{name}'")

        for spec in specs:
            clean_spec = spec.split(";")[0].strip()
            if not clean_spec:
                msg = f"Package '{name}' is unpinned (no version specifier)"
                if require_pinned:
                    errors.append(msg)
                else:
                    warnings.append(msg)
            elif disallow_loose_gte and clean_spec.startswith(">="):
                warnings.append(f"Package '{name}' uses loose '>=' bound: '{clean_spec}'")

        # HTTP warnings were recorded during parsing, including index directives
        # that do not belong to any package.
        if len(errors) + len(warnings) == before and not any("http://" in spec for spec in specs):
            passed += 1

    return errors, warnings, len(packages), passed


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="reqvet",
        description="Audit and lint requirements.txt files for CI/CD.",
    )
    parser.add_argument(
        "file",
        nargs="?",
        default="requirements.txt",
        type=Path,
        help="Path to requirements file (default: requirements.txt)",
    )
    parser.add_argument(
        "--require-pinned",
        action="store_true",
        help="Fail if any dependency is unpinned without a version specifier",
    )
    parser.add_argument(
        "--disallow-loose-gte",
        action="store_true",
        help="Warn on open-ended '>=' dependencies without upper limits",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output audit report as JSON",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.file.is_file():
        msg = f"Requirements file not found: {args.file}"
        if args.json:
            print(json.dumps({"ok": False, "file": str(args.file), "errors": [msg], "warnings": []}))
        else:
            print(f"Error: {msg}", file=sys.stderr)
        return 2

    errors, warnings, total, passed = _audit(
        args.file,
        require_pinned=args.require_pinned,
        disallow_loose_gte=args.disallow_loose_gte,
    )

    if args.json:
        payload = {
            "ok": len(errors) == 0,
            "file": str(args.file),
            "errors": errors,
            "warnings": warnings,
        }
        print(json.dumps(payload, indent=2))
        return 1 if errors else 0

    for warning in warnings:
        print(f"WARNING: {warning}")
    for error in errors:
        print(f"ERROR: {error}", file=sys.stderr)

    if errors:
        print(f"\nAudit failed with {len(errors)} error(s).", file=sys.stderr)
    else:
        print(f"OK: {args.file} passed audit.")
    print(f"Packages: {total}, passed: {passed}, warnings: {len(warnings)}, errors: {len(errors)}")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
