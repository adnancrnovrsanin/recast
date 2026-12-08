"""Shared Vault artifact storage, atomic file writes, permissions, and stdin/stdout bridge runner."""

from __future__ import annotations

import getpass
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable


class BridgeError(Exception):
    """Structured error surfaced by a one-shot stdin/stdout Python bridge."""

    def __init__(self, error_code: str, message: str) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message


def validate_safe_id(value: str, label: str = "identifier") -> str:
    """Validate a single path segment (no separators, drive letters, or traversal)."""
    if (
        not value
        or value in {".", ".."}
        or ".." in value
        or "/" in value
        or "\\" in value
        or ":" in value
        or "\x00" in value
    ):
        raise BridgeError("unsafe_path", f"unsafe {label}: {value!r}")
    if not all(c.isascii() and (c.isalnum() or c in "-_.") for c in value):
        raise BridgeError("unsafe_path", f"unsafe {label}: {value!r}")
    return value


def sanitize_vault_filename(filename: str) -> str:
    """Sanitize a filename for storage inside the Vault, rejecting traversal."""
    if (
        not filename
        or filename in {".", ".."}
        or ".." in filename
        or "/" in filename
        or "\\" in filename
        or ":" in filename
        or "\x00" in filename
    ):
        raise BridgeError("unsafe_path", f"unsafe vault filename: {filename!r}")

    sanitized = "".join(
        c if (c.isascii() and (c.isalnum() or c in "-_.")) else "_"
        for c in filename
    ).lstrip(".")
    if not sanitized:
        raise BridgeError("unsafe_path", f"unsafe vault filename: {filename!r}")
    return sanitized


def safe_label(value: str, fallback: str = "artifact") -> str:
    """Convert an arbitrary label (window title, symbol name) into a safe filename stem."""
    cleaned = "".join(
        c if (c.isascii() and (c.isalnum() or c in "-_")) else "_"
        for c in value
    ).strip("_")
    return cleaned[:80] or fallback


def set_user_only_permissions(path: Path) -> None:
    """Restrict file permissions to the current user (0o600 on POSIX, owner-only ACL on Windows)."""
    if os.name == "nt":
        user = os.environ.get("USERNAME") or getpass.getuser()
        domain = os.environ.get("USERDOMAIN")
        principal = f"{domain}\\{user}" if domain else user
        kwargs: dict[str, Any] = {"capture_output": True, "text": True, "check": False}
        if hasattr(subprocess, "CREATE_NO_WINDOW"):
            kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
        res = subprocess.run(
            ["icacls", str(path), "/inheritance:r", "/grant:r", f"{principal}:F"],
            **kwargs,
        )
        if res.returncode != 0 and domain:
            res = subprocess.run(
                ["icacls", str(path), "/inheritance:r", "/grant:r", f"{user}:F"],
                **kwargs,
            )
        if res.returncode != 0:
            raise OSError(f"failed to set owner-only ACL on {path}: {res.stderr or res.stdout}")
    else:
        os.chmod(path, 0o600)


def write_bytes_atomic(dest: Path, data: bytes, *, user_only: bool = False) -> None:
    """Write bytes to a sibling temporary file, fsync, and atomically replace destination."""
    dest = Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        fd, raw_tmp = tempfile.mkstemp(
            dir=str(dest.parent),
            prefix=f".{dest.name}.",
            suffix=".tmp",
        )
        tmp_path = Path(raw_tmp)
        if user_only and os.name != "nt":
            os.chmod(tmp_path, 0o600)
        try:
            handle = os.fdopen(fd, "wb")
        except Exception:
            os.close(fd)
            raise
        with handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())

        if user_only and os.name == "nt":
            set_user_only_permissions(tmp_path)
        os.replace(tmp_path, dest)
        tmp_path = None
        if user_only:
            set_user_only_permissions(dest)
    finally:
        if tmp_path is not None and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def save_vault_artifact(
    vault_dir: Path,
    subdir: str,
    filename: str,
    data: bytes,
    kind: str,
) -> dict[str, Any]:
    """Store immutable bytes in `<vault_dir>/<subdir>/<sha12>-<sanitized>` and return Vault metadata."""
    vault_root = Path(vault_dir)
    safe_subdir = validate_safe_id(subdir, label="vault subdir")
    safe_name = sanitize_vault_filename(filename)

    digest = hashlib.sha256(data).hexdigest()
    stored_name = f"{digest[:12]}-{safe_name}"
    dest = (vault_root / safe_subdir / stored_name).resolve()
    resolved_root = vault_root.resolve()
    try:
        dest.relative_to(resolved_root)
    except ValueError as exc:
        raise BridgeError("unsafe_path", f"vault path escapes root: {dest}") from exc

    write_bytes_atomic(dest, data)
    rel_path = f".recast/vault/{safe_subdir}/{stored_name}"
    return {
        "kind": kind,
        "vault_path": rel_path,
        "sha256": digest,
        "bytes": len(data),
    }


def run_stdin_bridge(handler: Callable[[str, dict[str, Any], Path], dict[str, Any]]) -> None:
    """Execute a one-shot JSON stdin/stdout bridge request and exit 0 on success or 2 on error."""
    try:
        raw_input = sys.stdin.read()
        if not raw_input.strip():
            raise BridgeError("invalid_request", "empty JSON request on stdin")
        try:
            request = json.loads(raw_input)
        except json.JSONDecodeError as exc:
            raise BridgeError("invalid_json", f"malformed JSON request: {exc}") from exc

        if not isinstance(request, dict):
            raise BridgeError("invalid_request", "JSON request must be an object")

        action = request.get("action")
        if not isinstance(action, str) or not action.strip():
            raise BridgeError("invalid_request", "missing or invalid 'action'")

        params = request.get("params")
        if params is None:
            params = {}
        elif not isinstance(params, dict):
            raise BridgeError("invalid_request", "'params' must be an object")

        vault_dir_raw = request.get("vault_dir")
        if not isinstance(vault_dir_raw, str) or not vault_dir_raw.strip():
            raise BridgeError("invalid_request", "missing or invalid 'vault_dir'")

        result = handler(action, params, Path(vault_dir_raw))
        if not isinstance(result, dict):
            raise BridgeError("internal_error", "bridge handler must return a dict")

        payload = {
            "ok": True,
            "summary": result.get("summary", {}),
            "vault_artifacts": result.get("vault_artifacts", []),
        }
        sys.stdout.write(json.dumps(payload) + "\n")
        sys.stdout.flush()
        sys.exit(0)
    except BridgeError as exc:
        sys.stdout.write(
            json.dumps({"ok": False, "error_code": exc.error_code, "message": exc.message}) + "\n"
        )
        sys.stdout.flush()
        sys.exit(2)
    except Exception as exc:
        sys.stdout.write(
            json.dumps({"ok": False, "error_code": "bridge_error", "message": str(exc)}) + "\n"
        )
        sys.stdout.flush()
        sys.exit(2)
