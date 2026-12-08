#!/usr/bin/env python3
"""Download and SHA-256 verify pinned PuTTYgen into an external workspace."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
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


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(65536):
            digest.update(chunk)
    return digest.hexdigest()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Fetch pinned PuTTY 0.83 puttygen.exe outside the recast repository."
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

    checklist_path = script_path.parent / "acceptance_checklist.json"
    checklist = json.loads(checklist_path.read_text(encoding="utf-8"))
    artifact = checklist["artifact"]
    url = artifact["url"]
    filename = artifact["filename"]
    expected_sha256 = artifact["sha256"].lower()

    dest.mkdir(parents=True, exist_ok=True)
    target_path = dest / filename

    tmp_fd, tmp_name = tempfile.mkstemp(prefix=".puttygen-", suffix=".tmp", dir=str(dest))
    os.close(tmp_fd)
    tmp_path = Path(tmp_name)

    try:
        req = urllib.request.Request(url, headers={"User-Agent": "recast-pilot-fetcher/0.1"})
        with urllib.request.urlopen(req, timeout=60) as resp, tmp_path.open("wb") as out_file:
            while chunk := resp.read(65536):
                out_file.write(chunk)
    except (urllib.error.URLError, OSError) as exc:
        tmp_path.unlink(missing_ok=True)
        print(f"error: failed to download {url}: {exc}", file=sys.stderr)
        return 2

    actual_sha256 = sha256_file(tmp_path).lower()
    if actual_sha256 != expected_sha256:
        tmp_path.unlink(missing_ok=True)
        print(
            f"error: SHA-256 mismatch for {filename}: expected {expected_sha256}, got {actual_sha256}",
            file=sys.stderr,
        )
        return 2

    os.replace(tmp_path, target_path)
    print(
        json.dumps(
            {
                "ok": True,
                "pilot": checklist["pilot"],
                "version": checklist["pinned_version"],
                "path": str(target_path),
                "sha256": actual_sha256,
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
