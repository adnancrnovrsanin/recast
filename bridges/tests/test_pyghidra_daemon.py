import json
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path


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
            ("xrefs_to", {"address": "0x0"}),
            ("xrefs_from", {"address": "0x0"}),
            ("read_bytes", {"address": "0x0", "length": 4}),
        ]:
            assert "result" in rpc(d["port"], d["token"], m, par)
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
