#!/usr/bin/env python3
"""Clone and verify pinned OWASP Juice Shop into an external workspace."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path


def resolve_repo_roots(script_path: Path) -> list[Path]:
    roots = [script_path.resolve().parents[2]]
    try:
        out = subprocess.run(
            ["git", "-C", str(script_path.parent), "rev-parse", "--show-toplevel"],
            capture_output=True,
            text=True,
            check=False,
        )
        if out.returncode == 0 and out.stdout.strip():
            git_root = Path(out.stdout.strip()).resolve()
            if git_root not in roots:
                roots.append(git_root)
    except OSError:
        pass
    return roots


def is_inside_or_equal(dest: Path, root: Path) -> bool:
    norm_dest = Path(os.path.normcase(str(dest.resolve())))
    norm_root = Path(os.path.normcase(str(root.resolve())))
    return norm_dest == norm_root or norm_dest.is_relative_to(norm_root)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Fetch pinned OWASP Juice Shop tag v17.1.1 outside the recast repository."
    )
    parser.add_argument(
        "--dest",
        required=True,
        help="Destination directory outside the recast git repository.",
    )
    args = parser.parse_args(argv)

    script_path = Path(__file__).resolve()
    dest = Path(args.dest).expanduser().resolve()

    for repo_root in resolve_repo_roots(script_path):
        if is_inside_or_equal(dest, repo_root):
            print(
                f"error: --dest '{dest}' must be outside the recast git root '{repo_root}'",
                file=sys.stderr,
            )
            return 2

    if dest.exists() and any(dest.iterdir()):
        print(
            f"error: destination '{dest}' already exists and is not empty",
            file=sys.stderr,
        )
        return 2

    checklist_path = script_path.parent / "acceptance_checklist.json"
    checklist = json.loads(checklist_path.read_text(encoding="utf-8"))
    repo_url = checklist["repository"]
    pinned_tag = checklist["pinned_tag"]
    expected_version = pinned_tag.lstrip("v")

    dest.parent.mkdir(parents=True, exist_ok=True)
    clone = subprocess.run(
        [
            "git",
            "clone",
            "--depth",
            "1",
            "--branch",
            pinned_tag,
            repo_url,
            str(dest),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if clone.returncode != 0:
        print(
            f"error: git clone failed for {repo_url}@{pinned_tag}: {clone.stderr.strip()}",
            file=sys.stderr,
        )
        return 2

    tag_check = subprocess.run(
        ["git", "-C", str(dest), "describe", "--tags", "--exact-match"],
        capture_output=True,
        text=True,
        check=False,
    )
    if tag_check.returncode != 0 or tag_check.stdout.strip() != pinned_tag:
        print(
            f"error: expected checked-out tag '{pinned_tag}', got '{tag_check.stdout.strip()}'",
            file=sys.stderr,
        )
        return 2

    pkg_path = dest / "package.json"
    if not pkg_path.is_file():
        print(f"error: missing package.json at '{pkg_path}'", file=sys.stderr)
        return 2

    pkg_version = json.loads(pkg_path.read_text(encoding="utf-8")).get("version")
    if pkg_version != expected_version:
        print(
            f"error: expected package.json version '{expected_version}', got '{pkg_version}'",
            file=sys.stderr,
        )
        return 2

    commit_out = subprocess.run(
        ["git", "-C", str(dest), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
    )
    print(
        json.dumps(
            {
                "ok": True,
                "pilot": checklist["pilot"],
                "tag": pinned_tag,
                "version": pkg_version,
                "commit": commit_out.stdout.strip(),
                "path": str(dest),
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
