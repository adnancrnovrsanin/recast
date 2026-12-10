"""Persistent loopback HTTP JSON-RPC 2.0 daemon for PyGhidra and deterministic stub analysis."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Protocol

from recast_bridges.common import (
    safe_label,
    save_vault_artifact,
    write_bytes_atomic,
)

DEFAULT_IDLE_TIMEOUT_SECS = 1800
MAX_READ_BYTES = 65536


def _normalize_hex_address(raw: Any) -> int:
    if isinstance(raw, int):
        if raw < 0:
            raise ValueError(f"negative address: {raw}")
        return raw
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            raise ValueError("empty address")
        val = int(text, 16) if text.lower().startswith("0x") else int(text, 0)
        if val < 0:
            raise ValueError(f"negative address: {raw}")
        return val
    raise ValueError(f"invalid address: {raw!r}")


def _format_hex(addr: int) -> str:
    return f"0x{addr:x}"


def _format_ghidra_address(addr: Any) -> str:
    """Format a Ghidra Address without corrupting non-default spaces like EXTERNAL:00000003."""
    text = str(addr.toString())
    if ":" in text or text.lower().startswith("0x"):
        return text
    return f"0x{text}"


def _resolve_ghidra_address(program: Any, raw: Any) -> Any:
    """Resolve hex integers, memory addresses, or space-qualified addresses (e.g. EXTERNAL:00000003)."""
    af = program.getAddressFactory()
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            raise ValueError("empty address")
        # Accept legacy '0xEXTERNAL:00000003' alongside canonical 'EXTERNAL:00000003'.
        if text.lower().startswith("0x") and ":" in text[2:]:
            text = text[2:]
        if ":" in text:
            resolved = af.getAddress(text)
            if resolved is None:
                raise ValueError(f"invalid address: {raw!r}")
            return resolved
    addr_int = _normalize_hex_address(raw)
    return af.getDefaultAddressSpace().getAddress(addr_int)


def _iter_defined_strings(program: Any) -> Any:
    """Iterate defined strings across Ghidra 12+ (DefinedStringIterator) and Ghidra 11 (DefinedDataIterator)."""
    try:
        from ghidra.program.util import DefinedStringIterator

        return DefinedStringIterator.forProgram(program)
    except (ImportError, AttributeError):
        from ghidra.program.util import DefinedDataIterator

        return DefinedDataIterator.definedStrings(program)


def _paginate(
    items: list[dict[str, Any]],
    *,
    filter_text: str | None = None,
    match_fields: tuple[str, ...] = ("name",),
    offset: int = 0,
    limit: int = 100,
) -> dict[str, Any]:
    if offset < 0:
        raise ValueError("offset must be >= 0")
    if limit < 1:
        raise ValueError("limit must be >= 1")
    filtered = items
    if filter_text:
        needle = filter_text.lower()
        filtered = [
            item
            for item in items
            if any(needle in str(item.get(field, "")).lower() for field in match_fields)
        ]
    page = filtered[offset : offset + limit]
    return {
        "items": page,
        "total": len(filtered),
        "offset": offset,
        "limit": limit,
    }


def _read_java_memory_bytes(mem: Any, addr: Any, length: int, jpype_mod: Any) -> bytes:
    """Read bytes from Ghidra Program Memory into a mutable JPype JByte array."""
    if length == 0:
        return b""
    jbuf = jpype_mod.JArray(jpype_mod.JByte)(length)
    try:
        read_len = mem.getBytes(addr, jbuf)
    except Exception as exc:
        if type(exc).__name__ == "MemoryAccessException" or "MemoryAccessException" in repr(exc):
            raise ValueError(f"memory read failed at 0x{addr.toString()}: {exc}") from exc
        raise
    return bytes(int(b) & 0xFF for b in jbuf[: max(0, read_len)])


class AnalysisBackend(Protocol):
    """Common interface implemented by both the stub and PyGhidra backends."""

    cache_hit: bool

    def list_functions(self, params: dict[str, Any]) -> dict[str, Any]: ...
    def list_strings(self, params: dict[str, Any]) -> dict[str, Any]: ...
    def list_imports(self, params: dict[str, Any]) -> dict[str, Any]: ...
    def list_exports(self, params: dict[str, Any]) -> dict[str, Any]: ...
    def list_symbols(self, params: dict[str, Any]) -> dict[str, Any]: ...
    def decompile_source(self, params: dict[str, Any]) -> tuple[str, str, str]: ...
    def xrefs_to(self, params: dict[str, Any]) -> dict[str, Any]: ...
    def xrefs_from(self, params: dict[str, Any]) -> dict[str, Any]: ...
    def read_bytes(self, params: dict[str, Any]) -> dict[str, Any]: ...
    def close(self) -> None: ...


class StubBackend:
    """Deterministic binary analysis backend used when JVM/Ghidra is not required."""

    def __init__(self, binary_path: Path, binary_sha256: str, cache_dir: Path) -> None:
        self.binary_path = binary_path
        self.binary_sha256 = binary_sha256
        self._data = binary_path.read_bytes()
        cache_entry = cache_dir / binary_sha256
        cache_file = cache_entry / "analysis.json"

        cached: dict[str, Any] | None = None
        if cache_file.is_file():
            try:
                loaded = json.loads(cache_file.read_text(encoding="utf-8"))
                if (
                    isinstance(loaded, dict)
                    and loaded.get("binary_sha256") == binary_sha256
                    and loaded.get("backend") == "stub"
                ):
                    cached = loaded
            except (OSError, json.JSONDecodeError):
                cached = None

        if cached is not None:
            self.cache_hit = True
            self._analysis = cached
        else:
            self.cache_hit = False
            self._analysis = self._build_analysis()
            write_bytes_atomic(
                cache_file,
                json.dumps(self._analysis, indent=2).encode("utf-8"),
            )

    def _build_analysis(self) -> dict[str, Any]:
        strings = [
            {
                "address": _format_hex(match.start()),
                "value": match.group(0).decode("ascii", errors="replace"),
                "length": len(match.group(0)),
                "encoding": "ascii",
            }
            for match in re.finditer(rb"[\x20-\x7e]{4,}", self._data)
        ]
        functions = [
            {
                "name": "entry",
                "address": "0x0",
                "size": min(len(self._data), 64),
                "signature": "int entry(void)",
            }
        ]
        imports: list[dict[str, Any]] = []
        xrefs: list[dict[str, Any]] = []
        if strings:
            first_str = strings[0]["address"]
            xrefs.append(
                {
                    "from_address": "0x0",
                    "to_address": first_str,
                    "type": "DATA",
                    "from_function": "entry",
                    "to_function": "",
                }
            )
        return {
            "binary_sha256": self.binary_sha256,
            "backend": "stub",
            "functions": functions,
            "strings": strings,
            "imports": imports,
            "xrefs": xrefs,
        }

    def list_functions(self, params: dict[str, Any]) -> dict[str, Any]:
        return _paginate(
            self._analysis["functions"],
            filter_text=params.get("filter"),
            match_fields=("name", "address", "signature"),
            offset=int(params.get("offset", 0)),
            limit=int(params.get("limit", 100)),
        )

    def list_strings(self, params: dict[str, Any]) -> dict[str, Any]:
        min_length = int(params.get("min_length", 4))
        items = [s for s in self._analysis["strings"] if s["length"] >= min_length]
        return _paginate(
            items,
            filter_text=params.get("filter"),
            match_fields=("value", "address"),
            offset=int(params.get("offset", 0)),
            limit=int(params.get("limit", 100)),
        )

    def list_imports(self, params: dict[str, Any]) -> dict[str, Any]:
        return _paginate(
            self._analysis["imports"],
            filter_text=params.get("filter"),
            match_fields=("name", "library", "address"),
            offset=int(params.get("offset", 0)),
            limit=int(params.get("limit", 100)),
        )

    def list_exports(self, params: dict[str, Any]) -> dict[str, Any]:
        exports = self._analysis.get("exports") or [
            {
                "name": fn["name"],
                "address": fn["address"],
                "type": "Function",
                "namespace": "Global",
                "is_primary": True,
            }
            for fn in self._analysis["functions"]
        ]
        return _paginate(
            exports,
            filter_text=params.get("filter"),
            match_fields=("name", "address", "type", "namespace"),
            offset=int(params.get("offset", 0)),
            limit=int(params.get("limit", 100)),
        )

    def list_symbols(self, params: dict[str, Any]) -> dict[str, Any]:
        symbols = [
            {
                "name": fn["name"],
                "address": fn["address"],
                "type": "Function",
                "namespace": "Global",
                "is_external": False,
                "is_primary": True,
            }
            for fn in self._analysis["functions"]
        ] + [
            {
                "name": imp["name"],
                "address": imp["address"],
                "type": "Function",
                "namespace": imp.get("library", ""),
                "is_external": True,
                "is_primary": True,
            }
            for imp in self._analysis["imports"]
        ]
        sym_type = params.get("type")
        if sym_type:
            needle = str(sym_type).lower()
            symbols = [s for s in symbols if s["type"].lower() == needle]
        return _paginate(
            symbols,
            filter_text=params.get("filter"),
            match_fields=("name", "address", "type", "namespace"),
            offset=int(params.get("offset", 0)),
            limit=int(params.get("limit", 100)),
        )

    def decompile_source(self, params: dict[str, Any]) -> tuple[str, str, str]:
        target_fn = params.get("function")
        target_addr = params.get("address")
        func = None
        for candidate in self._analysis["functions"]:
            if target_fn and candidate["name"] == target_fn:
                func = candidate
                break
            if target_addr and candidate["address"].lower() == str(target_addr).lower():
                func = candidate
                break
        if func is None:
            if target_fn:
                name = str(target_fn)
                addr = str(target_addr or "0x0")
            elif target_addr:
                addr = _format_hex(_normalize_hex_address(target_addr))
                name = f"FUN_{addr[2:]}"
            else:
                raise ValueError("decompile requires 'function' or 'address'")
        else:
            name = func["name"]
            addr = func["address"]

        c_code = (
            f"/* Stub decompilation for {name} @ {addr} */\n"
            f"int {safe_label(name, 'func')}(void) {{\n"
            f"    return 0;\n"
            f"}}\n"
        )
        return name, addr, c_code

    def xrefs_to(self, params: dict[str, Any]) -> dict[str, Any]:
        addr = _format_hex(_normalize_hex_address(params.get("address", "0x0")))
        items = [x for x in self._analysis["xrefs"] if x["to_address"].lower() == addr.lower()]
        return {"address": addr, "items": items}

    def xrefs_from(self, params: dict[str, Any]) -> dict[str, Any]:
        addr = _format_hex(_normalize_hex_address(params.get("address", "0x0")))
        items = [x for x in self._analysis["xrefs"] if x["from_address"].lower() == addr.lower()]
        return {"address": addr, "items": items}

    def read_bytes(self, params: dict[str, Any]) -> dict[str, Any]:
        addr = _normalize_hex_address(params.get("address", "0x0"))
        length = int(params.get("length", 64))
        if length < 0 or length > MAX_READ_BYTES:
            raise ValueError(f"length must be between 0 and {MAX_READ_BYTES}")
        chunk = self._data[addr : addr + length]
        ascii_repr = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        return {
            "address": _format_hex(addr),
            "length": len(chunk),
            "hex": chunk.hex(),
            "ascii": ascii_repr,
        }

    def close(self) -> None:
        return None


def _has_dot_folder(path: Path) -> bool:
    resolved = path if path.is_absolute() else path.resolve()
    return any(
        part.startswith(".") and part not in (".", "..")
        for part in resolved.parts
        if part != resolved.anchor
    )


def _ghidra_cache_root(
    cache_dir: Path,
    binary_sha256: str,
    env: Any = None,
    tempdir: str | None = None,
) -> Path:
    """Pick the per-binary Ghidra cache directory.

    Ghidra's ProjectLocator rejects any path element starting with '.', and the
    workspace cache lives under `.recast/`. When the given cache dir contains a
    dot folder, keep the project in a dot-free per-user location instead.
    """
    if not _has_dot_folder(cache_dir):
        return cache_dir / binary_sha256
    env = os.environ if env is None else env
    local = env.get("LOCALAPPDATA")
    if local:
        candidate = Path(local) / "recast" / "ghidra-cache"
        if not _has_dot_folder(candidate):
            return candidate / binary_sha256
    if sys.platform == "darwin":
        home = env.get("HOME")
        if home:
            candidate = Path(home) / "Library" / "Caches" / "recast" / "ghidra-cache"
            if not _has_dot_folder(candidate):
                return candidate / binary_sha256
    if tempdir is None:
        import tempfile

        tempdir = tempfile.gettempdir()
    return Path(tempdir) / "recast-ghidra-cache" / binary_sha256


class PyGhidraBackend:
    """Live headless PyGhidra backend cached by binary SHA-256."""

    def __init__(self, binary_path: Path, binary_sha256: str, cache_dir: Path) -> None:
        import pyghidra  # Lazy import so stub/unit tests require no JVM or Ghidra install.

        self.binary_path = binary_path
        self.binary_sha256 = binary_sha256
        cache_root = _ghidra_cache_root(cache_dir, binary_sha256)
        project_dir = cache_root / "ghidra_project"
        marker_file = cache_root / "analysis.json"
        self.cache_hit = marker_file.is_file() and (project_dir / "recast_cache.gpr").is_file()
        project_dir.mkdir(parents=True, exist_ok=True)

        pyghidra.start()
        self._ctx = pyghidra.open_program(
            binary_path,
            project_location=project_dir,
            project_name="recast_cache",
            analyze=not self.cache_hit,
        )
        self._flat_api = self._ctx.__enter__()
        self._program = self._flat_api.getCurrentProgram()

        if not self.cache_hit:
            write_bytes_atomic(
                marker_file,
                json.dumps(
                    {
                        "binary_sha256": binary_sha256,
                        "backend": "pyghidra",
                        "program_name": str(self._program.getName()),
                    },
                    indent=2,
                ).encode("utf-8"),
            )

    def _resolve_address(self, raw: Any) -> Any:
        return _resolve_ghidra_address(self._program, raw)

    def _resolve_address_from_params(self, params: dict[str, Any]) -> Any:
        if params.get("address") is not None:
            return self._resolve_address(params["address"])
        symbol_name = params.get("symbol")
        if symbol_name:
            st = self._program.getSymbolTable()
            for sym in st.getSymbols(str(symbol_name)):
                return sym.getAddress()
            for sym in st.getExternalSymbols():
                if str(sym.getName()) == str(symbol_name):
                    return sym.getAddress()
            raise ValueError(f"symbol not found: {symbol_name!r}")
        return self._resolve_address("0x0")

    def list_functions(self, params: dict[str, Any]) -> dict[str, Any]:
        fm = self._program.getFunctionManager()
        items = []
        for fn in fm.getFunctions(True):
            body = fn.getBody()
            items.append(
                {
                    "name": str(fn.getName()),
                    "address": _format_ghidra_address(fn.getEntryPoint()),
                    "size": int(body.getNumAddresses()) if body is not None else 0,
                    "signature": str(fn.getSignature().getPrototypeString()),
                }
            )
        return _paginate(
            items,
            filter_text=params.get("filter"),
            match_fields=("name", "address", "signature"),
            offset=int(params.get("offset", 0)),
            limit=int(params.get("limit", 100)),
        )

    def list_strings(self, params: dict[str, Any]) -> dict[str, Any]:
        min_length = int(params.get("min_length", 4))
        items = []
        for data in _iter_defined_strings(self._program):
            raw_val = data.getValue()
            if raw_val is None:
                continue
            val = str(raw_val)
            if len(val) >= min_length:
                items.append(
                    {
                        "address": _format_ghidra_address(data.getAddress()),
                        "value": val,
                        "length": len(val),
                        "encoding": str(data.getDataType().getName()),
                    }
                )
        return _paginate(
            items,
            filter_text=params.get("filter"),
            match_fields=("value", "address"),
            offset=int(params.get("offset", 0)),
            limit=int(params.get("limit", 100)),
        )

    def list_imports(self, params: dict[str, Any]) -> dict[str, Any]:
        st = self._program.getSymbolTable()
        items = []
        for sym in st.getExternalSymbols():
            items.append(
                {
                    "name": str(sym.getName()),
                    "library": str(sym.getParentNamespace().getName()),
                    "address": _format_ghidra_address(sym.getAddress()),
                }
            )
        return _paginate(
            items,
            filter_text=params.get("filter"),
            match_fields=("name", "library", "address"),
            offset=int(params.get("offset", 0)),
            limit=int(params.get("limit", 100)),
        )

    def list_exports(self, params: dict[str, Any]) -> dict[str, Any]:
        st = self._program.getSymbolTable()
        items = []
        for entry_addr in st.getExternalEntryPointIterator():
            addr_str = _format_ghidra_address(entry_addr)
            syms = list(st.getSymbols(entry_addr))
            if not syms:
                items.append(
                    {
                        "name": addr_str,
                        "address": addr_str,
                        "type": "Entry",
                        "namespace": "Global",
                        "is_primary": True,
                    }
                )
                continue
            for sym in syms:
                ns = sym.getParentNamespace()
                items.append(
                    {
                        "name": str(sym.getName()),
                        "address": addr_str,
                        "type": str(sym.getSymbolType()),
                        "namespace": str(ns.getName(True)) if ns is not None else "Global",
                        "is_primary": bool(sym.isPrimary()),
                    }
                )
        return _paginate(
            items,
            filter_text=params.get("filter"),
            match_fields=("name", "address", "type", "namespace"),
            offset=int(params.get("offset", 0)),
            limit=int(params.get("limit", 100)),
        )

    def list_symbols(self, params: dict[str, Any]) -> dict[str, Any]:
        st = self._program.getSymbolTable()
        sym_type = params.get("type")
        type_needle = str(sym_type).lower() if sym_type else None
        include_dynamic = bool(params.get("include_dynamic", False))
        items = []
        for sym in st.getAllSymbols(include_dynamic):
            stype = str(sym.getSymbolType())
            if type_needle is not None and stype.lower() != type_needle:
                continue
            ns = sym.getParentNamespace()
            items.append(
                {
                    "name": str(sym.getName()),
                    "address": _format_ghidra_address(sym.getAddress()),
                    "type": stype,
                    "namespace": str(ns.getName(True)) if ns is not None else "Global",
                    "is_external": bool(sym.isExternal()),
                    "is_primary": bool(sym.isPrimary()),
                }
            )
        return _paginate(
            items,
            filter_text=params.get("filter"),
            match_fields=("name", "address", "type", "namespace"),
            offset=int(params.get("offset", 0)),
            limit=int(params.get("limit", 100)),
        )

    def decompile_source(self, params: dict[str, Any]) -> tuple[str, str, str]:
        from ghidra.app.decompiler import DecompInterface

        fm = self._program.getFunctionManager()
        target_fn = params.get("function")
        target_addr = params.get("address")
        func = None
        if target_addr is not None:
            func = fm.getFunctionAt(self._resolve_address(target_addr))
        elif target_fn is not None:
            for candidate in fm.getFunctions(True):
                if str(candidate.getName()) == str(target_fn):
                    func = candidate
                    break
        else:
            raise ValueError("decompile requires 'function' or 'address'")

        if func is None:
            raise ValueError(f"function not found: {target_fn or target_addr}")

        ifc = DecompInterface()
        ifc.openProgram(self._program)
        try:
            res = ifc.decompileFunction(func, 30, self._flat_api.getMonitor())
            if not res or not res.decompileCompleted():
                raise RuntimeError(f"decompilation failed for {func.getName()}")
            c_code = str(res.getDecompiledFunction().getC())
        finally:
            ifc.dispose()

        return str(func.getName()), _format_ghidra_address(func.getEntryPoint()), c_code

    def xrefs_to(self, params: dict[str, Any]) -> dict[str, Any]:
        addr = self._resolve_address_from_params(params)
        rm = self._program.getReferenceManager()
        fm = self._program.getFunctionManager()
        items = []
        seen: set[tuple[str, str, str]] = set()
        hop_targets: list[Any] = []
        is_external = ":" in str(addr.toString()) and str(addr.toString()).upper().startswith("EXTERNAL:")

        for ref in rm.getReferencesTo(addr):
            from_addr = ref.getFromAddress()
            from_fn = fm.getFunctionContaining(from_addr)
            from_str = _format_ghidra_address(from_addr)
            to_str = _format_ghidra_address(ref.getToAddress())
            rtype = str(ref.getReferenceType().getName())
            key = (from_str, to_str, rtype)
            if key not in seen:
                seen.add(key)
                items.append(
                    {
                        "from_address": from_str,
                        "to_address": to_str,
                        "type": rtype,
                        "from_function": str(from_fn.getName()) if from_fn else "",
                    }
                )
            if is_external:
                if from_fn is not None and from_fn.isThunk():
                    hop_targets.append((from_fn.getEntryPoint(), from_str))
                elif from_fn is None:
                    hop_targets.append((from_addr, from_str))

        # Follow one hop through IAT slots / thunk functions for external imports so callers show up directly.
        for hop_addr, via_str in hop_targets:
            for ref in rm.getReferencesTo(hop_addr):
                from_addr = ref.getFromAddress()
                from_fn = fm.getFunctionContaining(from_addr)
                from_str = _format_ghidra_address(from_addr)
                to_str = _format_ghidra_address(ref.getToAddress())
                rtype = str(ref.getReferenceType().getName())
                key = (from_str, to_str, rtype)
                if key not in seen:
                    seen.add(key)
                    items.append(
                        {
                            "from_address": from_str,
                            "to_address": to_str,
                            "type": rtype,
                            "from_function": str(from_fn.getName()) if from_fn else "",
                            "via": via_str,
                        }
                    )
        return {"address": _format_ghidra_address(addr), "items": items}

    def xrefs_from(self, params: dict[str, Any]) -> dict[str, Any]:
        addr = self._resolve_address_from_params(params)
        rm = self._program.getReferenceManager()
        fm = self._program.getFunctionManager()
        items = []
        for ref in rm.getReferencesFrom(addr):
            to_addr = ref.getToAddress()
            to_fn = fm.getFunctionContaining(to_addr)
            items.append(
                {
                    "from_address": _format_ghidra_address(ref.getFromAddress()),
                    "to_address": _format_ghidra_address(to_addr),
                    "type": str(ref.getReferenceType().getName()),
                    "to_function": str(to_fn.getName()) if to_fn else "",
                }
            )
        return {"address": _format_ghidra_address(addr), "items": items}

    def read_bytes(self, params: dict[str, Any]) -> dict[str, Any]:
        import jpype  # Lazy import alongside pyghidra so stub/unit tests require no JVM.

        addr = self._resolve_address(params.get("address", "0x0"))
        length = int(params.get("length", 64))
        if length < 0 or length > MAX_READ_BYTES:
            raise ValueError(f"length must be between 0 and {MAX_READ_BYTES}")
        chunk = _read_java_memory_bytes(self._program.getMemory(), addr, length, jpype)
        ascii_repr = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        return {
            "address": _format_ghidra_address(addr),
            "length": len(chunk),
            "hex": chunk.hex(),
            "ascii": ascii_repr,
        }

    def close(self) -> None:
        self._ctx.__exit__(None, None, None)


class DaemonState:
    """Thread-safe JSON-RPC method dispatcher and activity tracker."""

    def __init__(
        self,
        *,
        backend: AnalysisBackend,
        backend_name: str,
        binary_sha256: str,
        vault_dir: Path,
        token: str,
        idle_timeout_secs: float,
    ) -> None:
        self.backend = backend
        self.backend_name = backend_name
        self.binary_sha256 = binary_sha256
        self.vault_dir = vault_dir
        self.token = token
        self.idle_timeout_secs = idle_timeout_secs
        self.last_activity = time.monotonic()
        self.stop_event = threading.Event()
        self._lock = threading.Lock()
        self.server: ThreadingHTTPServer | None = None

    def touch(self) -> None:
        with self._lock:
            self.last_activity = time.monotonic()

    def dispatch(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            if method == "health":
                return {
                    "status": "ok",
                    "pid": os.getpid(),
                    "binary_sha256": self.binary_sha256,
                    "backend": self.backend_name,
                    "cache_hit": self.backend.cache_hit,
                    "idle_timeout_secs": self.idle_timeout_secs,
                }
            if method == "shutdown":
                self.stop_event.set()
                if self.server is not None:
                    threading.Thread(target=self.server.shutdown, daemon=True).start()
                return {"shutting_down": True}
            if method == "list_functions":
                return self.backend.list_functions(params)
            if method == "list_strings":
                return self.backend.list_strings(params)
            if method == "list_imports":
                return self.backend.list_imports(params)
            if method == "list_exports":
                return self.backend.list_exports(params)
            if method == "list_symbols":
                return self.backend.list_symbols(params)
            if method == "decompile":
                func_name, addr, c_code = self.backend.decompile_source(params)
                artifact = save_vault_artifact(
                    self.vault_dir,
                    "decompilations",
                    f"{safe_label(func_name, 'func')}.c",
                    c_code.encode("utf-8"),
                    "decompilation",
                )
                lines = c_code.splitlines()
                return {
                    "function": func_name,
                    "address": addr,
                    "vault_path": artifact["vault_path"],
                    "sha256": artifact["sha256"],
                    "line_count": len(lines),
                    "preview": "\n".join(lines[:10]),
                }
            if method == "xrefs_to":
                return self.backend.xrefs_to(params)
            if method == "xrefs_from":
                return self.backend.xrefs_from(params)
            if method == "read_bytes":
                return self.backend.read_bytes(params)
        raise KeyError(method)


def _make_handler(state: DaemonState) -> type[BaseHTTPRequestHandler]:
    class JsonRpcHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return None

        def _send_json(self, status_code: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:
            auth_header = self.headers.get("Authorization", "")
            prefix = "Bearer "
            provided_token = auth_header[len(prefix) :] if auth_header.startswith(prefix) else ""
            if not provided_token or not hmac.compare_digest(provided_token, state.token):
                self._send_json(
                    401,
                    {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": -32001, "message": "unauthorized"},
                    },
                )
                return

            state.touch()
            try:
                content_length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(
                    400,
                    {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": -32700, "message": "invalid content-length"},
                    },
                )
                return

            raw_body = self.rfile.read(content_length) if content_length > 0 else b""
            try:
                req = json.loads(raw_body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                self._send_json(
                    400,
                    {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": -32700, "message": f"parse error: {exc}"},
                    },
                )
                return

            if not isinstance(req, dict):
                self._send_json(
                    400,
                    {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": -32600, "message": "invalid request"},
                    },
                )
                return

            req_id = req.get("id")
            method = req.get("method")
            params = req.get("params") or {}
            if not isinstance(method, str) or not isinstance(params, dict):
                self._send_json(
                    400,
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32600, "message": "invalid method or params"},
                    },
                )
                return

            try:
                result = state.dispatch(method, params)
                self._send_json(200, {"jsonrpc": "2.0", "id": req_id, "result": result})
            except KeyError:
                self._send_json(
                    200,
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32601, "message": f"method not found: {method}"},
                    },
                )
            except ValueError as exc:
                self._send_json(
                    200,
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32602, "message": str(exc)},
                    },
                )
            except Exception as exc:
                self._send_json(
                    200,
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32603, "message": str(exc)},
                    },
                )

    return JsonRpcHandler


class _LoopbackHttpServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def _compute_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(65536):
            h.update(chunk)
    return h.hexdigest()


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Recast PyGhidra loopback JSON-RPC daemon")
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--vault-dir", required=True, type=Path)
    parser.add_argument("--runtime-file", required=True, type=Path)
    parser.add_argument("--cache-dir", required=True, type=Path)
    parser.add_argument("--idle-timeout", type=float, default=DEFAULT_IDLE_TIMEOUT_SECS)
    parser.add_argument("--backend", choices=["pyghidra", "stub"], default="pyghidra")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    binary_path = args.binary.resolve()
    if not binary_path.is_file():
        sys.stderr.write(f"binary not found: {binary_path}\n")
        return 2
    if args.idle_timeout <= 0:
        sys.stderr.write("--idle-timeout must be > 0\n")
        return 2

    idle_timeout: int | float = (
        int(args.idle_timeout) if float(args.idle_timeout).is_integer() else float(args.idle_timeout)
    )
    binary_sha256 = _compute_sha256(binary_path)
    token = secrets.token_hex(32)

    backend: AnalysisBackend
    if args.backend == "stub":
        backend = StubBackend(binary_path, binary_sha256, args.cache_dir)
    else:
        backend = PyGhidraBackend(binary_path, binary_sha256, args.cache_dir)

    state = DaemonState(
        backend=backend,
        backend_name=args.backend,
        binary_sha256=binary_sha256,
        vault_dir=args.vault_dir,
        token=token,
        idle_timeout_secs=idle_timeout,
    )
    server = _LoopbackHttpServer(("127.0.0.1", 0), _make_handler(state))
    state.server = server

    descriptor = {
        "pid": os.getpid(),
        "port": server.server_address[1],
        "token": token,
        "binary_sha256": binary_sha256,
        "started_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "idle_timeout_secs": idle_timeout,
    }

    def _idle_watchdog() -> None:
        poll_interval = min(0.25, max(0.05, float(idle_timeout) / 10.0))
        while not state.stop_event.wait(poll_interval):
            with state._lock:
                elapsed = time.monotonic() - state.last_activity
            if elapsed >= float(idle_timeout):
                state.stop_event.set()
                server.shutdown()
                break

    watchdog = threading.Thread(target=_idle_watchdog, daemon=True)
    try:
        write_bytes_atomic(
            args.runtime_file,
            json.dumps(descriptor, indent=2).encode("utf-8"),
            user_only=True,
        )
        watchdog.start()
        server.serve_forever()
    finally:
        state.stop_event.set()
        server.server_close()
        backend.close()
        try:
            if args.runtime_file.is_file():
                current = json.loads(args.runtime_file.read_text(encoding="utf-8"))
                if current.get("pid") == os.getpid():
                    args.runtime_file.unlink(missing_ok=True)
        except Exception:
            args.runtime_file.unlink(missing_ok=True)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
