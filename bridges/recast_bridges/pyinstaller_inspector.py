"""Pure-stdlib PyInstaller CArchive/PYZ/onedir inspector and bounded pycdc bridge.

Never executes target bytecode; relies strictly on struct, zlib, marshal, dis,
and optional bounded pycdc invocation.
"""

from __future__ import annotations

import dis
import importlib.util
import json
import marshal
import math
import os
import re
import shutil
import struct
import subprocess
import sys
import types
import zlib
from pathlib import Path
from typing import Any

from recast_bridges.common import (
    BridgeError,
    run_stdin_bridge,
    safe_label,
    save_vault_artifact,
    write_bytes_atomic,
)

MEI_MAGIC = b"MEI\x0c\x0b\x0a\x0b\x0e"
COOKIE_V20_FMT = "!8siiii"
COOKIE_V21_FMT = "!8siiii64s"
COOKIE_V20_SIZE = struct.calcsize(COOKIE_V20_FMT)  # 24 bytes
COOKIE_V21_SIZE = struct.calcsize(COOKIE_V21_FMT)  # 88 bytes
TOC_ENTRY_FMT = "!iIIIBB"
TOC_ENTRY_HEADER_SIZE = struct.calcsize(TOC_ENTRY_FMT)  # 18 bytes
TAIL_SCAN_BYTES = 65536
MAX_PYZ_ENTRIES = 20000
DEFAULT_PYCDC_TIMEOUT_SECS = 15.0

_PYC_MAGIC_BY_PYVERS: dict[int, bytes] = {
    38: b"\x55\x0d\x0d\x0a",
    308: b"\x55\x0d\x0d\x0a",
    39: b"\x61\x0d\x0d\x0a",
    309: b"\x61\x0d\x0d\x0a",
    310: b"\x6f\x0d\x0d\x0a",
    311: b"\xa7\x0d\x0d\x0a",
    312: b"\xcb\x0d\x0d\x0a",
    313: b"\xf3\x0d\x0d\x0a",
    314: b"\x2b\x0e\x0d\x0a",
}

_PLIST_EXEC_RE = re.compile(
    r"<key>\s*CFBundleExecutable\s*</key>\s*<string>\s*([^<]*?)\s*</string>",
    re.DOTALL,
)


def _require_nonempty_str(params: dict[str, Any], field: str) -> str:
    val = params.get(field)
    if not isinstance(val, str) or not val.strip() or "\x00" in val:
        raise BridgeError("invalid_params", f"missing or invalid '{field}' path")
    return val.strip()


def _parse_positive_float(raw: Any, field: str, default: float) -> float:
    if raw is None:
        return default
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise BridgeError("invalid_params", f"'{field}' must be a positive number")
    val = float(raw)
    if not math.isfinite(val) or val <= 0:
        raise BridgeError("invalid_params", f"'{field}' must be finite and > 0")
    return val


def _validate_rel_segments(raw_path: str) -> list[str]:
    if (
        not isinstance(raw_path, str)
        or not raw_path
        or "\x00" in raw_path
        or ":" in raw_path
        or raw_path.startswith(("/", "\\"))
        or raw_path.endswith(("/", "\\"))
    ):
        raise BridgeError("unsafe_path", f"unsafe archive entry path: {raw_path!r}")

    segments = re.split(r"[/\\]", raw_path)
    if not segments or any(seg in {"", ".", ".."} for seg in segments):
        raise BridgeError("unsafe_path", f"unsafe archive entry segment in {raw_path!r}")
    if Path(*segments).is_absolute():
        raise BridgeError("unsafe_path", f"archive entry path must be relative: {raw_path!r}")
    return segments


def _validate_pyz_module_segments(mod_name: str, ispkg: int) -> list[str]:
    if (
        not isinstance(mod_name, str)
        or not mod_name
        or "\x00" in mod_name
        or ":" in mod_name
        or "/" in mod_name
        or "\\" in mod_name
        or ".." in mod_name
    ):
        raise BridgeError("unsafe_path", f"unsafe PYZ module name: {mod_name!r}")

    parts = mod_name.split(".")
    if not parts or any(p in {"", ".", ".."} for p in parts):
        raise BridgeError("unsafe_path", f"unsafe PYZ module name: {mod_name!r}")

    if ispkg:
        parts.append("__init__.pyc")
    else:
        parts[-1] = f"{parts[-1]}.pyc"
    return parts


def _validate_symlink_target(dest_root: Path, link_segments: list[str], target: str) -> None:
    if (
        not target
        or "\x00" in target
        or ":" in target
        or target.startswith(("/", "\\"))
        or Path(target).is_absolute()
    ):
        raise BridgeError("unsafe_path", f"unsafe symlink target {target!r}")

    resolved = list(link_segments[:-1])
    for seg in re.split(r"[/\\]", target):
        if seg in {"", "."}:
            continue
        if seg == "..":
            if not resolved:
                raise BridgeError("unsafe_path", f"symlink target {target!r} escapes destination root")
            resolved.pop()
        else:
            resolved.append(seg)
    _resolve_safe_dest_path(dest_root, resolved, target)


def _resolve_safe_dest_path(dest_root: Path, segments: list[str], raw_label: str) -> Path:
    if dest_root.is_symlink():
        raise BridgeError("unsafe_path", f"destination root must not be a symlink: {dest_root}")
    dest_resolved = dest_root.resolve()

    if dest_root.exists():
        cur = dest_root
        for seg in segments:
            cur = cur / seg
            if cur.is_symlink():
                raise BridgeError("unsafe_path", f"destination path traverses existing symlink: {cur}")
            if not cur.exists():
                break

    candidate = (dest_resolved / Path(*segments)).resolve()
    try:
        rel = candidate.relative_to(dest_resolved)
    except ValueError as exc:
        raise BridgeError("unsafe_path", f"archive entry {raw_label!r} escapes destination root") from exc
    if not rel.parts:
        raise BridgeError("unsafe_path", f"archive entry {raw_label!r} resolves to destination root")
    return dest_root.joinpath(*segments)


def _validate_cookie_candidate(
    cookie_pos: int,
    cookie_size: int,
    pkg_len: int,
    toc_offset: int,
    toc_len: int,
    pyvers: int,
    file_size: int,
) -> int | None:
    if pkg_len < cookie_size or toc_offset < 0 or toc_len < 0:
        return None
    if toc_offset + toc_len > pkg_len - cookie_size:
        return None
    overlay_start = cookie_pos + cookie_size - pkg_len
    if overlay_start < 0 or overlay_start > cookie_pos:
        return None
    if overlay_start + pkg_len > file_size:
        return None
    if pyvers <= 0 or pyvers > 9999:
        return None
    return overlay_start


def _is_plausible_pylib_bytes(raw_pylib: bytes) -> bool:
    before_nul = raw_pylib.split(b"\x00", 1)[0]
    if not before_nul:
        return True
    return all(32 <= b < 127 for b in before_nul)


def _build_cookie_dict(
    version: str,
    cookie_pos: int,
    overlay_start: int,
    pkg_len: int,
    toc_offset: int,
    toc_len: int,
    pyvers: int,
    pylib_name: str | None = None,
) -> dict[str, Any]:
    return {
        "version": version,
        "cookie_pos": cookie_pos,
        "overlay_start": overlay_start,
        "pkg_len": pkg_len,
        "toc_offset": toc_offset,
        "toc_len": toc_len,
        "pyvers": pyvers,
        "pylib_name": pylib_name,
    }


def _try_parse_carchive(exe_path: Path) -> dict[str, Any] | None:
    if not exe_path.is_file():
        return None
    file_size = exe_path.stat().st_size
    if file_size < COOKIE_V20_SIZE:
        return None

    with exe_path.open("rb") as fh:
        tail_start = max(0, file_size - TAIL_SCAN_BYTES)
        fh.seek(tail_start)
        tail = fh.read(file_size - tail_start)

        search_end = len(tail)
        parsed_cookie: dict[str, Any] | None = None
        while True:
            rel_idx = tail.rfind(MEI_MAGIC, 0, search_end)
            if rel_idx < 0:
                break
            cookie_pos = tail_start + rel_idx
            remaining = file_size - cookie_pos

            v21_info: tuple[int, int, int, int, str, int] | None = None
            v20_info: tuple[int, int, int, int, int] | None = None

            if remaining >= COOKIE_V21_SIZE:
                raw_v21 = tail[rel_idx : rel_idx + COOKIE_V21_SIZE]
                _, pkg_len, toc_off, toc_len, pyvers, raw_pylib = struct.unpack(COOKIE_V21_FMT, raw_v21)
                ov21 = _validate_cookie_candidate(
                    cookie_pos, COOKIE_V21_SIZE, pkg_len, toc_off, toc_len, pyvers, file_size
                )
                if ov21 is not None and _is_plausible_pylib_bytes(raw_pylib):
                    pylib_name = raw_pylib.split(b"\x00", 1)[0].decode("ascii", errors="replace")
                    v21_info = (ov21, pkg_len, toc_off, toc_len, pylib_name, pyvers)

            if remaining >= COOKIE_V20_SIZE:
                raw_v20 = tail[rel_idx : rel_idx + COOKIE_V20_SIZE]
                _, pkg_len, toc_off, toc_len, pyvers = struct.unpack(COOKIE_V20_FMT, raw_v20)
                ov20 = _validate_cookie_candidate(
                    cookie_pos, COOKIE_V20_SIZE, pkg_len, toc_off, toc_len, pyvers, file_size
                )
                if ov20 is not None:
                    v20_info = (ov20, pkg_len, toc_off, toc_len, pyvers)

            # Disambiguate v2.1+ vs v2.0 even when a v2.0 archive has >= 64 bytes of trailing signature.
            if v21_info is not None and v21_info[2] + v21_info[3] == v21_info[1] - COOKIE_V21_SIZE:
                ov, pkg_len, toc_off, toc_len, pylib_name, pyvers = v21_info
                parsed_cookie = _build_cookie_dict(
                    "2.1+", cookie_pos, ov, pkg_len, toc_off, toc_len, pyvers, pylib_name or None
                )
                break
            if v20_info is not None and v20_info[2] + v20_info[3] == v20_info[1] - COOKIE_V20_SIZE:
                ov, pkg_len, toc_off, toc_len, pyvers = v20_info
                parsed_cookie = _build_cookie_dict(
                    "2.0", cookie_pos, ov, pkg_len, toc_off, toc_len, pyvers
                )
                break
            if v21_info is not None:
                ov, pkg_len, toc_off, toc_len, pylib_name, pyvers = v21_info
                parsed_cookie = _build_cookie_dict(
                    "2.1+", cookie_pos, ov, pkg_len, toc_off, toc_len, pyvers, pylib_name or None
                )
                break
            if v20_info is not None:
                ov, pkg_len, toc_off, toc_len, pyvers = v20_info
                parsed_cookie = _build_cookie_dict(
                    "2.0", cookie_pos, ov, pkg_len, toc_off, toc_len, pyvers
                )
                break

            search_end = rel_idx

        if parsed_cookie is None:
            return None

        toc_abs = parsed_cookie["overlay_start"] + parsed_cookie["toc_offset"]
        fh.seek(toc_abs)
        toc_bytes = fh.read(parsed_cookie["toc_len"])
        if len(toc_bytes) != parsed_cookie["toc_len"]:
            raise BridgeError("invalid_archive", "truncated PyInstaller CArchive TOC")

        entries: list[dict[str, Any]] = []
        pos = 0
        while pos < len(toc_bytes):
            if pos + TOC_ENTRY_HEADER_SIZE > len(toc_bytes):
                raise BridgeError("invalid_archive", "truncated PyInstaller TOC entry header")
            entry_len, data_pos, comp_len, uncomp_len, compress_flag, type_int = struct.unpack(
                TOC_ENTRY_FMT, toc_bytes[pos : pos + TOC_ENTRY_HEADER_SIZE]
            )
            if entry_len < TOC_ENTRY_HEADER_SIZE or pos + entry_len > len(toc_bytes):
                raise BridgeError("invalid_archive", f"invalid TOC entry length {entry_len}")
            raw_name = toc_bytes[pos + TOC_ENTRY_HEADER_SIZE : pos + entry_len].split(b"\x00", 1)[0]
            name = raw_name.decode("utf-8", errors="replace")
            abs_start = parsed_cookie["overlay_start"] + data_pos
            abs_end = abs_start + comp_len
            if abs_end > parsed_cookie["cookie_pos"]:
                raise BridgeError("invalid_archive", f"TOC entry {name!r} data exceeds archive bounds")

            entries.append(
                {
                    "name": name,
                    "type_code": chr(type_int),
                    "compressed": bool(compress_flag),
                    "compressed_size": comp_len,
                    "uncompressed_size": uncomp_len,
                    "abs_start": abs_start,
                }
            )
            pos += entry_len

        parsed_cookie["entries"] = entries
        return parsed_cookie


def _read_carchive_entry_bytes(fh: Any, entry: dict[str, Any]) -> bytes:
    fh.seek(entry["abs_start"])
    raw = fh.read(entry["compressed_size"])
    if len(raw) != entry["compressed_size"]:
        raise BridgeError("invalid_archive", f"truncated payload for entry {entry['name']!r}")
    if entry["compressed"]:
        try:
            return zlib.decompress(raw)
        except zlib.error as exc:
            raise BridgeError(
                "invalid_archive", f"zlib decompression failed for {entry['name']!r}: {exc}"
            ) from exc
    return raw


def _parse_pyz_bytes(pyz_bytes: bytes, label: str = "PYZ") -> dict[str, Any]:
    if len(pyz_bytes) < 12 or pyz_bytes[:4] != b"PYZ\x00":
        raise BridgeError("invalid_archive", f"{label} does not start with PYZ magic")

    pyc_magic = pyz_bytes[4:8]
    toc_offset = struct.unpack("!i", pyz_bytes[8:12])[0]
    if toc_offset < 12 or toc_offset >= len(pyz_bytes):
        raise BridgeError("invalid_archive", f"{label} TOC offset {toc_offset} out of bounds")

    try:
        raw_toc = marshal.loads(pyz_bytes[toc_offset:])
    except (ValueError, EOFError, TypeError) as exc:
        raise BridgeError("invalid_archive", f"failed to unmarshal {label} TOC: {exc}") from exc

    if isinstance(raw_toc, dict):
        items = list(raw_toc.items())
    elif isinstance(raw_toc, (list, tuple)):
        items = list(raw_toc)
    else:
        raise BridgeError("invalid_archive", f"unsupported {label} TOC container: {type(raw_toc).__name__}")

    if len(items) > MAX_PYZ_ENTRIES:
        raise BridgeError("invalid_archive", f"{label} entry count exceeds limit")

    modules: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, (list, tuple)) or len(item) != 2:
            raise BridgeError("invalid_archive", f"malformed {label} TOC record")
        raw_name, meta = item
        if isinstance(raw_name, bytes):
            mod_name = raw_name.decode("utf-8", errors="replace")
        elif isinstance(raw_name, str):
            mod_name = raw_name
        else:
            raise BridgeError("invalid_archive", f"invalid {label} module key type")

        if not isinstance(meta, (list, tuple)) or len(meta) != 3:
            raise BridgeError("invalid_archive", f"malformed {label} module metadata for {mod_name!r}")
        ispkg, pos, length = meta
        if not (isinstance(ispkg, (int, bool)) and isinstance(pos, int) and isinstance(length, int)):
            raise BridgeError("invalid_archive", f"non-integer {label} module offsets for {mod_name!r}")
        if pos < 0 or length < 0 or pos + length > toc_offset:
            raise BridgeError("invalid_archive", f"{label} module {mod_name!r} out of bounds")

        modules.append(
            {
                "name": mod_name,
                "ispkg": int(bool(ispkg)),
                "pos": pos,
                "length": length,
            }
        )

    return {
        "pyc_magic": pyc_magic,
        "pyc_magic_hex": pyc_magic.hex(),
        "modules": modules,
    }


def _infer_pyc_magic(pyvers: int | None, pyz_magics: list[bytes]) -> bytes:
    if pyz_magics:
        return pyz_magics[0]
    runtime_pyvers = sys.version_info.major * 100 + sys.version_info.minor
    if pyvers == runtime_pyvers or (
        sys.version_info.minor < 10 and pyvers == sys.version_info.major * 10 + sys.version_info.minor
    ):
        return importlib.util.MAGIC_NUMBER
    if pyvers is not None and pyvers in _PYC_MAGIC_BY_PYVERS:
        return _PYC_MAGIC_BY_PYVERS[pyvers]
    return importlib.util.MAGIC_NUMBER


def _reconstruct_pyc_bytes(raw_payload: bytes, pyc_magic: bytes) -> tuple[bytes, bool]:
    if len(raw_payload) >= 16 and raw_payload[:4] == pyc_magic:
        return raw_payload, False
    header = pyc_magic + b"\x00" * 12
    return header + raw_payload, True


def _resolve_macos_bundle_exec(app_dir: Path) -> Path | None:
    plist_path = app_dir / "Contents" / "Info.plist"
    if not plist_path.is_file():
        return None
    try:
        plist_text = plist_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    match = _PLIST_EXEC_RE.search(plist_text)
    if not match:
        return None
    exec_name = match.group(1).strip()
    if not exec_name:
        return None
    candidate = app_dir / "Contents" / "MacOS" / exec_name
    return candidate if candidate.is_file() else None


def _dir_has_onedir_markers(directory: Path) -> bool:
    if not directory.is_dir():
        return False
    if (directory / "base_library.zip").is_file():
        return True
    try:
        return any(
            child.is_file() and child.name.lower().endswith(".pyz")
            for child in directory.iterdir()
        )
    except OSError:
        return False


def _locate_onedir_root(target: Path) -> Path | None:
    candidates: list[Path] = []
    if target.is_file():
        candidates.append(target.parent / "_internal")
        if target.parent.name == "MacOS":
            contents = target.parent.parent
            for sub in ("Frameworks", "Resources"):
                cand = contents / sub
                if _dir_has_onedir_markers(cand):
                    candidates.append(cand)
        if _dir_has_onedir_markers(target.parent):
            candidates.append(target.parent)
    elif target.is_dir():
        candidates.append(target / "_internal")
        if target.name == "_internal":
            candidates.append(target)
        candidates.append(target / "Contents" / "MacOS" / "_internal")
        for sub in ("Frameworks", "Resources"):
            cand = target / "Contents" / sub
            if _dir_has_onedir_markers(cand):
                candidates.append(cand)
        if _dir_has_onedir_markers(target):
            candidates.append(target)

    for cand in candidates:
        if cand.is_dir():
            return cand
    return None


def _open_pyinstaller_target(target_path: Path) -> dict[str, Any]:
    if not target_path.exists():
        raise BridgeError("not_found", f"PyInstaller target not found: {target_path}")

    effective_file = target_path
    if target_path.is_dir():
        bundle_exec = _resolve_macos_bundle_exec(target_path)
        if bundle_exec is not None:
            effective_file = bundle_exec

    archive = _try_parse_carchive(effective_file)
    if archive is not None:
        return {"layout": "onefile", "file": effective_file, "archive": archive}

    onedir_root = _locate_onedir_root(target_path)
    if onedir_root is not None:
        return {"layout": "onedir", "onedir_root": onedir_root}

    raise BridgeError(
        "not_pyinstaller",
        f"target is neither a PyInstaller CArchive nor an onedir _internal layout: {target_path}",
    )


def _walk_onedir_files(onedir_root: Path) -> list[tuple[list[str], Path]]:
    items: list[tuple[list[str], Path]] = []
    for root, dirs, files in os.walk(onedir_root, followlinks=False):
        dirs.sort()
        files.sort()
        root_path = Path(root)
        # Filter out symlinked subdirectories so walk never escapes root.
        safe_dirs = []
        for d in dirs:
            if not (root_path / d).is_symlink():
                safe_dirs.append(d)
        dirs[:] = safe_dirs

        for fname in files:
            fpath = root_path / fname
            if fpath.is_symlink():
                continue
            rel = fpath.relative_to(onedir_root)
            parts = list(rel.parts)
            items.append((parts, fpath))
    return items


def _pyinstaller_list_impl(params: dict[str, Any], vault_dir: Path) -> dict[str, Any]:
    target_path = Path(_require_nonempty_str(params, "target"))
    opened = _open_pyinstaller_target(target_path)
    vault_root = Path(vault_dir)
    stem = safe_label(target_path.stem or target_path.name, "pyinstaller")

    if opened["layout"] == "onefile":
        archive = opened["archive"]
        entries_meta: list[dict[str, Any]] = []
        script_entries: list[str] = []
        module_entries: list[str] = []
        binary_entries: list[str] = []
        data_entries: list[str] = []
        pyz_archives: list[dict[str, Any]] = []
        pyz_modules: set[str] = set()

        with opened["file"].open("rb") as fh:
            for entry in archive["entries"]:
                entries_meta.append(
                    {
                        "name": entry["name"],
                        "type_code": entry["type_code"],
                        "compressed": entry["compressed"],
                        "compressed_size": entry["compressed_size"],
                        "uncompressed_size": entry["uncompressed_size"],
                    }
                )
                tc = entry["type_code"]
                if tc == "s":
                    script_entries.append(entry["name"])
                elif tc in {"m", "M"}:
                    module_entries.append(entry["name"])
                elif tc == "b":
                    binary_entries.append(entry["name"])
                elif tc == "x":
                    data_entries.append(entry["name"])
                elif tc == "z":
                    pyz_bytes = _read_carchive_entry_bytes(fh, entry)
                    pyz = _parse_pyz_bytes(pyz_bytes, label=entry["name"])
                    mod_names = [m["name"] for m in pyz["modules"]]
                    pyz_modules.update(mod_names)
                    pyz_archives.append(
                        {
                            "name": entry["name"],
                            "pyc_magic_hex": pyz["pyc_magic_hex"],
                            "module_count": len(mod_names),
                        }
                    )

        sorted_pyz = sorted(pyz_modules)
        summary = {
            "action": "pyinstaller_list",
            "layout": "onefile",
            "target": str(target_path),
            "pyinstaller_version": archive["version"],
            "python_version": archive["pyvers"],
            "pylib_name": archive["pylib_name"],
            "overlay_start": archive["overlay_start"],
            "entry_count": len(entries_meta),
            "script_entries": script_entries,
            "module_entries": module_entries,
            "binary_entries": binary_entries,
            "data_entries": data_entries,
            "pyz_archives": pyz_archives,
            "pyz_module_count": len(sorted_pyz),
            "pyz_modules": sorted_pyz,
            "entries": entries_meta,
        }
    else:
        onedir_root = opened["onedir_root"]
        walked = _walk_onedir_files(onedir_root)
        entries_meta = []
        script_entries = []
        binary_entries = []
        data_entries = []
        pyz_archives = []
        pyz_modules = set()

        for parts, fpath in walked:
            rel_posix = "/".join(parts)
            size = fpath.stat().st_size
            lower = rel_posix.lower()
            if lower.endswith(".pyz"):
                kind = "pyz"
                pyz = _parse_pyz_bytes(fpath.read_bytes(), label=rel_posix)
                mod_names = [m["name"] for m in pyz["modules"]]
                pyz_modules.update(mod_names)
                pyz_archives.append(
                    {
                        "name": rel_posix,
                        "pyc_magic_hex": pyz["pyc_magic_hex"],
                        "module_count": len(mod_names),
                    }
                )
            elif lower.endswith(".pyc"):
                kind = "pyc"
                script_entries.append(rel_posix[:-4])
            elif lower.endswith((".dll", ".so", ".dylib", ".pyd")):
                kind = "binary"
                binary_entries.append(rel_posix)
            else:
                kind = "data"
                data_entries.append(rel_posix)

            entries_meta.append(
                {
                    "name": rel_posix,
                    "kind": kind,
                    "size": size,
                }
            )

        sorted_pyz = sorted(pyz_modules)
        summary = {
            "action": "pyinstaller_list",
            "layout": "onedir",
            "target": str(target_path),
            "onedir_root": str(onedir_root),
            "pyinstaller_version": None,
            "python_version": None,
            "pylib_name": None,
            "overlay_start": None,
            "entry_count": len(entries_meta),
            "script_entries": script_entries,
            "module_entries": [],
            "binary_entries": binary_entries,
            "data_entries": data_entries,
            "pyz_archives": pyz_archives,
            "pyz_module_count": len(sorted_pyz),
            "pyz_modules": sorted_pyz,
            "entries": entries_meta,
        }

    artifact = save_vault_artifact(
        vault_root,
        "pyinstaller",
        f"{stem}-toc.json",
        (json.dumps(summary, indent=2) + "\n").encode("utf-8"),
        "pyinstaller_toc",
    )
    return {"summary": summary, "vault_artifacts": [artifact]}


def _pyc_entry_segments(segments: list[str]) -> list[str]:
    out = list(segments)
    if out[-1].endswith(".py"):
        out[-1] = out[-1][:-3] + ".pyc"
    elif not out[-1].endswith(".pyc"):
        out[-1] = f"{out[-1]}.pyc"
    return out


def _plan_pyz_extraction(
    pyz_bytes: bytes,
    pyz_rel_segments: list[str],
    dest_dir: Path,
) -> list[tuple[str, Path, bytes, bool]]:
    pyz_label = "/".join(pyz_rel_segments)
    pyz = _parse_pyz_bytes(pyz_bytes, label=pyz_label)
    pyz_dir_segments = [*pyz_rel_segments[:-1], f"{pyz_rel_segments[-1]}_extracted"]
    planned: list[tuple[str, Path, bytes, bool]] = []

    for mod in pyz["modules"]:
        mod_segments = _validate_pyz_module_segments(mod["name"], mod["ispkg"])
        full_segments = [*pyz_dir_segments, *mod_segments]
        rel_posix = "/".join(full_segments)
        dest_path = _resolve_safe_dest_path(dest_dir, full_segments, rel_posix)

        comp_slice = pyz_bytes[mod["pos"] : mod["pos"] + mod["length"]]
        try:
            raw_code = zlib.decompress(comp_slice)
        except zlib.error as exc:
            raise BridgeError(
                "invalid_archive", f"failed to decompress PYZ module {mod['name']!r}: {exc}"
            ) from exc
        pyc_data, reconstructed = _reconstruct_pyc_bytes(raw_code, pyz["pyc_magic"])
        planned.append((rel_posix, dest_path, pyc_data, reconstructed))

    return planned


def _pyinstaller_extract_impl(params: dict[str, Any], vault_dir: Path) -> dict[str, Any]:
    target_path = Path(_require_nonempty_str(params, "target"))
    dest_dir = Path(_require_nonempty_str(params, "dest_dir"))
    if dest_dir.exists() and not dest_dir.is_dir():
        raise BridgeError("invalid_params", f"dest_dir exists and is not a directory: {dest_dir}")
    opened = _open_pyinstaller_target(target_path)
    vault_root = Path(vault_dir)
    stem = safe_label(target_path.stem or target_path.name, "pyinstaller")

    # Pass 1: validate every entry path, PYZ module path, and payload before writing any file.
    planned_files: list[tuple[str, Path, bytes, bool]] = []
    skipped_symlinks: list[dict[str, str]] = []

    if opened["layout"] == "onefile":
        archive = opened["archive"]
        with opened["file"].open("rb") as fh:
            loaded_entries: list[tuple[dict[str, Any], list[str], bytes]] = []
            pyz_magics: list[bytes] = []

            for entry in archive["entries"]:
                raw_segments = _validate_rel_segments(entry["name"])
                payload = _read_carchive_entry_bytes(fh, entry)
                if entry["type_code"] == "z":
                    pyz_info = _parse_pyz_bytes(payload, label=entry["name"])
                    pyz_magics.append(pyz_info["pyc_magic"])
                loaded_entries.append((entry, raw_segments, payload))

            pyc_magic = _infer_pyc_magic(archive["pyvers"], pyz_magics)

            for entry, raw_segments, payload in loaded_entries:
                tc = entry["type_code"]
                if tc == "l":
                    link_target = payload.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
                    _validate_symlink_target(dest_dir, raw_segments, link_target)
                    skipped_symlinks.append({"path": entry["name"], "target": link_target})
                    continue

                if tc in {"s", "m", "M"}:
                    out_segments = _pyc_entry_segments(raw_segments)
                    rel_posix = "/".join(out_segments)
                    dest_path = _resolve_safe_dest_path(dest_dir, out_segments, rel_posix)
                    pyc_data, reconstructed = _reconstruct_pyc_bytes(payload, pyc_magic)
                    planned_files.append((rel_posix, dest_path, pyc_data, reconstructed))
                elif tc == "z":
                    rel_posix = "/".join(raw_segments)
                    dest_path = _resolve_safe_dest_path(dest_dir, raw_segments, rel_posix)
                    planned_files.append((rel_posix, dest_path, payload, False))
                    planned_files.extend(_plan_pyz_extraction(payload, raw_segments, dest_dir))
                else:
                    rel_posix = "/".join(raw_segments)
                    dest_path = _resolve_safe_dest_path(dest_dir, raw_segments, rel_posix)
                    planned_files.append((rel_posix, dest_path, payload, False))
    else:
        onedir_root = opened["onedir_root"]
        for parts, fpath in _walk_onedir_files(onedir_root):
            rel_posix = "/".join(parts)
            raw_segments = _validate_rel_segments(rel_posix)
            dest_path = _resolve_safe_dest_path(dest_dir, raw_segments, rel_posix)
            payload = fpath.read_bytes()
            planned_files.append((rel_posix, dest_path, payload, False))
            if rel_posix.lower().endswith(".pyz"):
                planned_files.extend(_plan_pyz_extraction(payload, raw_segments, dest_dir))

    # Pass 2: materialize files atomically under dest_dir.
    extracted_paths: list[str] = []
    reconstructed_count = 0
    for rel_posix, dest_path, content, reconstructed in planned_files:
        write_bytes_atomic(dest_path, content)
        extracted_paths.append(rel_posix)
        if reconstructed:
            reconstructed_count += 1

    extracted_paths.sort()
    summary = {
        "action": "pyinstaller_extract",
        "layout": opened["layout"],
        "target": str(target_path),
        "dest_dir": str(dest_dir),
        "extracted_count": len(extracted_paths),
        "reconstructed_pyc_count": reconstructed_count,
        "files": extracted_paths,
        "skipped_symlinks": skipped_symlinks,
    }
    artifact = save_vault_artifact(
        vault_root,
        "pyinstaller",
        f"{stem}-extract-manifest.json",
        (json.dumps(summary, indent=2) + "\n").encode("utf-8"),
        "pyinstaller_extract_manifest",
    )
    return {"summary": summary, "vault_artifacts": [artifact]}


def _collect_disassembly(root_code: types.CodeType) -> tuple[list[str], list[str], str]:
    code_names: list[str] = []
    seen_code_names: set[str] = set()
    ref_names: set[str] = set()
    sections: list[str] = []
    visited_ids: set[int] = set()

    def _walk(co: types.CodeType) -> None:
        obj_id = id(co)
        if obj_id in visited_ids:
            return
        visited_ids.add(obj_id)

        if co.co_name not in seen_code_names:
            seen_code_names.add(co.co_name)
            code_names.append(co.co_name)
        ref_names.update(co.co_names)

        qual = getattr(co, "co_qualname", co.co_name)
        header = (
            f"=== {qual} (argcount={co.co_argcount}, "
            f"filename={co.co_filename!r}, firstlineno={co.co_firstlineno}) ==="
        )
        sections.append(f"{header}\n{dis.Bytecode(co).dis()}")

        for const in co.co_consts:
            if isinstance(const, types.CodeType):
                _walk(const)

    _walk(root_code)
    return code_names, sorted(ref_names), "\n".join(sections)


def _run_optional_pycdc(pyc_file: Path, timeout_secs: float) -> tuple[str, str | None, str | None]:
    pycdc_bin = shutil.which("pycdc")
    if not pycdc_bin:
        return (
            "dis_fallback",
            "pycdc not found on PATH; using marshal/dis bytecode disassembly",
            None,
        )

    run_kwargs: dict[str, Any] = {
        "capture_output": True,
        "text": True,
        "timeout": timeout_secs,
        "check": False,
    }
    if hasattr(subprocess, "CREATE_NO_WINDOW"):
        run_kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW

    try:
        proc = subprocess.run([pycdc_bin, str(pyc_file)], **run_kwargs)
    except subprocess.TimeoutExpired:
        return ("dis_fallback", f"pycdc timed out after {timeout_secs}s", None)
    except OSError as exc:
        return ("dis_fallback", f"pycdc execution failed: {exc}", None)

    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or f"exit code {proc.returncode}").strip()
        return ("dis_fallback", f"pycdc exited with {proc.returncode}: {detail}", None)

    if not proc.stdout or not proc.stdout.strip():
        return ("dis_fallback", "pycdc returned empty output", None)

    return ("pycdc", None, proc.stdout)


def _pyinstaller_inspect_pyc_impl(params: dict[str, Any], vault_dir: Path) -> dict[str, Any]:
    pyc_file = Path(_require_nonempty_str(params, "pyc_path"))
    if not pyc_file.is_file():
        raise BridgeError("not_found", f".pyc file not found: {pyc_file}")

    decompile = params.get("decompile", True)
    if not isinstance(decompile, bool):
        raise BridgeError("invalid_params", "'decompile' must be a boolean")
    pycdc_timeout_secs = _parse_positive_float(
        params.get("pycdc_timeout_secs"), "pycdc_timeout_secs", DEFAULT_PYCDC_TIMEOUT_SECS
    )

    pyc_bytes = pyc_file.read_bytes()
    if len(pyc_bytes) < 4:
        raise BridgeError("invalid_pyc", f".pyc file too short ({len(pyc_bytes)} bytes)")

    pyc_magic = pyc_bytes[:4]
    pyc_magic_hex = pyc_magic.hex()
    runtime_magic_hex = importlib.util.MAGIC_NUMBER.hex()
    version_mismatch = pyc_magic != importlib.util.MAGIC_NUMBER
    marshal_error: str | None = None
    code_obj: types.CodeType | None = None

    if version_mismatch:
        marshal_error = (
            f"pyc magic {pyc_magic_hex} does not match runtime magic {runtime_magic_hex}"
        )
    else:
        if len(pyc_bytes) < 16:
            raise BridgeError(
                "invalid_pyc",
                f".pyc file shorter than 16-byte PEP 552 header ({len(pyc_bytes)} bytes)",
            )
        try:
            loaded = marshal.loads(pyc_bytes[16:])
            if isinstance(loaded, types.CodeType):
                code_obj = loaded
            else:
                version_mismatch = True
                marshal_error = f"unmarshaled object is {type(loaded).__name__}, expected code"
        except (ValueError, EOFError, TypeError) as exc:
            version_mismatch = True
            marshal_error = str(exc)

    vault_root = Path(vault_dir)
    stem = safe_label(pyc_file.stem or pyc_file.name, "module")
    artifacts: list[dict[str, Any]] = []

    code_names: list[str] = []
    names: list[str] = []
    if code_obj is not None:
        code_names, names, dis_text = _collect_disassembly(code_obj)
        artifacts.append(
            save_vault_artifact(
                vault_root,
                "pyinstaller",
                f"{stem}.dis.txt",
                dis_text.encode("utf-8"),
                "pyinstaller_disassembly",
            )
        )

    if decompile:
        decompiler, decompiler_note, decompiled_source = _run_optional_pycdc(
            pyc_file, pycdc_timeout_secs
        )
        if decompiled_source is not None:
            artifacts.append(
                save_vault_artifact(
                    vault_root,
                    "pyinstaller",
                    f"{stem}.py",
                    decompiled_source.encode("utf-8"),
                    "pyinstaller_decompiled_source",
                )
            )
    else:
        decompiler = "dis"
        decompiler_note = "decompilation disabled (decompile=false)"

    summary: dict[str, Any] = {
        "action": "pyinstaller_inspect_pyc",
        "pyc_path": str(pyc_file),
        "pyc_magic_hex": pyc_magic_hex,
        "runtime_magic_hex": runtime_magic_hex,
        "version_mismatch": version_mismatch,
        "marshal_error": marshal_error,
        "code_names": code_names,
        "names": names,
        "decompiler": decompiler,
        "decompiler_note": decompiler_note,
    }
    artifacts.append(
        save_vault_artifact(
            vault_root,
            "pyinstaller",
            f"{stem}-inspect.json",
            (json.dumps(summary, indent=2) + "\n").encode("utf-8"),
            "pyinstaller_pyc_metadata",
        )
    )
    return {"summary": summary, "vault_artifacts": artifacts}


def handle_action(action: str, params: dict[str, Any], vault_dir: Path) -> dict[str, Any]:
    """Dispatch PyInstaller archive listing, extraction, or bytecode inspection."""
    if action in {"pyinstaller_list", "list"}:
        return _pyinstaller_list_impl(params, vault_dir)
    if action in {"pyinstaller_extract", "extract"}:
        return _pyinstaller_extract_impl(params, vault_dir)
    if action in {"pyinstaller_inspect_pyc", "inspect_pyc"}:
        return _pyinstaller_inspect_pyc_impl(params, vault_dir)
    raise BridgeError("unknown_action", f"unsupported pyinstaller_inspector action: {action!r}")


if __name__ == "__main__":
    run_stdin_bridge(handle_action)
