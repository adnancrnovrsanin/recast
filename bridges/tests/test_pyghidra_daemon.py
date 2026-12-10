import json
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest
from recast_bridges.pyghidra_daemon import (
    _format_ghidra_address,
    _ghidra_cache_root,
    _read_java_memory_bytes,
    _resolve_ghidra_address,
)


def rpc(port: int, token: str, method: str, params: dict | None = None) -> dict:
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/",
        data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}).encode(),
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as r:
        return json.loads(r.read().decode())


def wait_desc(p: Path) -> dict:
    for _ in range(160):
        if p.exists() and p.stat().st_size > 0:
            return json.loads(p.read_text(encoding="utf-8"))
        time.sleep(0.05)
    raise AssertionError("runtime descriptor timeout")


def test_daemon_auth_all_methods_vault_cache_and_idle_shutdown(tmp_path: Path):
    sample = tmp_path / "demo.bin"
    sample.write_bytes(b"\x7fELF\x02\x01\x01" + b"\x00" * 16 + b"RECAST_CROWN_STR\x00")
    vault, cache, rt = tmp_path / ".recast/vault", tmp_path / "cache", tmp_path / ".recast/runtime/ghidra.json"
    cmd = [
        sys.executable,
        "-m",
        "recast_bridges.pyghidra_daemon",
        "--binary",
        str(sample),
        "--vault-dir",
        str(vault),
        "--runtime-file",
        str(rt),
        "--cache-dir",
        str(cache),
        "--backend",
        "stub",
    ]

    p1 = subprocess.Popen(cmd + ["--idle-timeout", "2"])
    try:
        d = wait_desc(rt)
        assert len(d["token"]) == 64
        try:
            rpc(d["port"], "bad-token", "health")
            raise AssertionError("expected 401")
        except urllib.error.HTTPError as e:
            assert e.code == 401

        assert rpc(d["port"], d["token"], "health")["result"]["cache_hit"] is False
        assert any(
            "RECAST_CROWN_STR" in x["value"]
            for x in rpc(d["port"], d["token"], "list_strings", {"filter": "CROWN"})["result"]["items"]
        )
        dec = rpc(d["port"], d["token"], "decompile", {"function": "entry"})["result"]
        assert dec["vault_path"].startswith(".recast/vault/") and (tmp_path / dec["vault_path"]).is_file()
        for m, par in [
            ("list_functions", {}),
            ("list_imports", {}),
            ("list_exports", {}),
            ("list_symbols", {}),
            ("xrefs_to", {"address": "0x0"}),
            ("xrefs_from", {"address": "0x0"}),
            ("read_bytes", {"address": "0x0", "length": 4}),
        ]:
            assert "result" in rpc(d["port"], d["token"], m, par)
        exp = rpc(d["port"], d["token"], "list_exports", {})["result"]
        assert exp["total"] >= 1 and exp["items"][0]["name"] == "entry"
        syms = rpc(d["port"], d["token"], "list_symbols", {"type": "Function"})["result"]
        assert syms["total"] >= 1 and syms["items"][0]["name"] == "entry"
        assert rpc(d["port"], d["token"], "read_bytes", {"address": "0x0", "length": 4})["result"]["hex"] == "7f454c46"
        assert p1.wait(timeout=6) == 0
        assert not rt.exists()
    finally:
        if p1.poll() is None:
            p1.terminate()

    p2 = subprocess.Popen(cmd + ["--idle-timeout", "30"])
    try:
        d2 = wait_desc(rt)
        assert rpc(d2["port"], d2["token"], "health")["result"]["cache_hit"] is True
        rpc(d2["port"], d2["token"], "shutdown")
        assert p2.wait(timeout=5) == 0
        assert not rt.exists()
    finally:
        if p2.poll() is None:
            p2.terminate()


def test_read_java_memory_bytes_uses_jarray_and_handles_signed_bytes_and_errors():
    class FakeJByte:
        pass

    class FakeByteArray(list):
        def __init__(self, length: int):
            super().__init__([0] * length)

    class FakeJpype:
        JByte = FakeJByte

        @staticmethod
        def JArray(elem_type):
            assert elem_type is FakeJByte
            return FakeByteArray

    class FakeMem:
        def getBytes(self, _addr, jbuf):
            assert isinstance(jbuf, FakeByteArray)
            # Signed Java bytes: 0x7F -> 127, -1 -> 0xFF, -128 -> 0x80, 0 -> 0x00
            for idx, val in enumerate([127, -1, -128, 0]):
                jbuf[idx] = val
            return 4

    class FakeAddr:
        def toString(self):
            return "1000"

    chunk = _read_java_memory_bytes(FakeMem(), FakeAddr(), 4, FakeJpype)
    assert chunk == b"\x7f\xff\x80\x00"

    class MemoryAccessException(Exception):
        pass

    class FailingMem:
        def getBytes(self, _addr, _jbuf):
            raise MemoryAccessException("unmapped")

    with pytest.raises(ValueError, match="memory read failed"):
        _read_java_memory_bytes(FailingMem(), FakeAddr(), 4, FakeJpype)


def test_ghidra_cache_root_keeps_dot_free_cache_dir(tmp_path: Path):
    cache_dir = tmp_path / "workspace" / "cache" / "ghidra"
    root = _ghidra_cache_root(cache_dir, "abc123", env={}, tempdir=str(tmp_path / "tmp"))
    assert root == cache_dir / "abc123"


def test_ghidra_cache_root_moves_out_of_dot_folders(tmp_path: Path):
    # Ghidra's ProjectLocator rejects any path element starting with '.',
    # and recast always passes <workspace>/.recast/cache/ghidra.
    cache_dir = tmp_path / "workspace" / ".recast" / "cache" / "ghidra"
    local = tmp_path / "AppData" / "Local"
    root = _ghidra_cache_root(
        cache_dir, "abc123", env={"LOCALAPPDATA": str(local)}, tempdir=str(tmp_path / "tmp")
    )
    assert root == local / "recast" / "ghidra-cache" / "abc123"
    assert not any(part.startswith(".") for part in root.parts)


def test_ghidra_cache_root_falls_back_to_tempdir(tmp_path: Path):
    cache_dir = tmp_path / ".recast" / "cache" / "ghidra"
    tmp = tmp_path / "tmp"
    # A LOCALAPPDATA that itself contains a dot folder is unusable too.
    env = {"LOCALAPPDATA": str(tmp_path / ".hidden")}
    root = _ghidra_cache_root(cache_dir, "abc123", env=env, tempdir=str(tmp))
    assert root == tmp / "recast-ghidra-cache" / "abc123"


def test_resolve_and_format_ghidra_external_and_memory_addresses():
    class FakeAddr:
        def __init__(self, text: str):
            self._text = text

        def toString(self) -> str:
            return self._text

    class FakeDefaultSpace:
        def getAddress(self, offset: int) -> FakeAddr:
            return FakeAddr(f"{offset:x}")

    class FakeFactory:
        def getDefaultAddressSpace(self) -> FakeDefaultSpace:
            return FakeDefaultSpace()

        def getAddress(self, text: str) -> FakeAddr | None:
            return FakeAddr(text) if text == "EXTERNAL:00000003" else None

    class FakeProgram:
        def getAddressFactory(self) -> FakeFactory:
            return FakeFactory()

    prog = FakeProgram()
    ext = _resolve_ghidra_address(prog, "EXTERNAL:00000003")
    assert _format_ghidra_address(ext) == "EXTERNAL:00000003"
    ext_prefixed = _resolve_ghidra_address(prog, "0xEXTERNAL:00000003")
    assert _format_ghidra_address(ext_prefixed) == "EXTERNAL:00000003"
    mem = _resolve_ghidra_address(prog, "0x140001010")
    assert _format_ghidra_address(mem) == "0x140001010"
    with pytest.raises(ValueError, match="invalid address"):
        _resolve_ghidra_address(prog, "EXTERNAL:deadbeef")
