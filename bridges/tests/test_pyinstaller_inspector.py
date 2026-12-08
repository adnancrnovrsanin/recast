import importlib.util
import json
import marshal
import os
import shutil
import struct
import subprocess
import sys
import zlib
from pathlib import Path

import pytest

from recast_bridges.common import BridgeError
from recast_bridges.pyinstaller_inspector import handle_action

MEI_MAGIC = b"MEI\x0c\x0b\x0a\x0b\x0e"


def _pack_toc_record(
    name: str,
    data_pos: int,
    compressed_len: int,
    uncompressed_len: int,
    compress_flag: int,
    type_code: bytes,
) -> bytes:
    name_bytes = name.encode("utf-8") + b"\x00"
    raw_len = 18 + len(name_bytes)
    pad = (16 - (raw_len % 16)) % 16
    entry_len = raw_len + pad
    header = struct.pack(
        "!iIIIBB",
        entry_len,
        data_pos,
        compressed_len,
        uncompressed_len,
        compress_flag,
        ord(type_code),
    )
    return header + name_bytes + (b"\x00" * pad)


def _build_pyz_bytes(modules: dict[str, tuple[int, str]], *, use_list_toc: bool = True) -> bytes:
    body = bytearray()
    entries: list[tuple[str, tuple[int, int, int]]] = []
    header_size = 16
    for mod_name, (ispkg, source) in modules.items():
        code_obj = compile(source, f"{mod_name}.py", "exec")
        compressed = zlib.compress(marshal.dumps(code_obj))
        pos = header_size + len(body)
        body.extend(compressed)
        entries.append((mod_name, (ispkg, pos, len(compressed))))

    toc_offset = header_size + len(body)
    toc_payload = marshal.dumps(entries if use_list_toc else dict(entries))
    header = b"PYZ\x00" + importlib.util.MAGIC_NUMBER + struct.pack("!ii", toc_offset, 0)
    return header + bytes(body) + toc_payload


def _build_pyinstaller_v21_fixture(
    dest: Path,
    extra_entries: list[tuple[str, bytes, int, bytes]] | None = None,
    trailing_sig: bytes = b"",
) -> Path:
    app_code = compile("def greet(x):\n    return x * 2\n", "app.py", "exec")
    app_marshaled = marshal.dumps(app_code)
    app_compressed = zlib.compress(app_marshaled)

    pyz_bytes = _build_pyz_bytes(
        {"helper": (0, "def helper_fn():\n    return 42\n")},
        use_list_toc=True,
    )

    entries: list[tuple[str, bytes, int, int, bytes]] = [
        ("app", app_compressed, len(app_marshaled), 1, b"s"),
        ("PYZ-00.pyz", pyz_bytes, len(pyz_bytes), 0, b"z"),
    ]
    for name, raw_payload, compress_flag, type_code in extra_entries or []:
        payload = zlib.compress(raw_payload) if compress_flag else raw_payload
        entries.append((name, payload, len(raw_payload), compress_flag, type_code))

    stub = b"MZ" + b"\x00" * 126
    data_blob = bytearray()
    toc_blob = bytearray()
    for name, payload, uncomp_len, compress_flag, type_code in entries:
        data_pos = len(data_blob)
        data_blob.extend(payload)
        toc_blob.extend(
            _pack_toc_record(
                name=name,
                data_pos=data_pos,
                compressed_len=len(payload),
                uncompressed_len=uncomp_len,
                compress_flag=compress_flag,
                type_code=type_code,
            )
        )

    cookie_size = 88
    toc_offset = len(data_blob)
    toc_len = len(toc_blob)
    pkg_len = toc_offset + toc_len + cookie_size
    pyvers = sys.version_info.major * 100 + sys.version_info.minor
    pylib = (
        f"python{sys.version_info.major}{sys.version_info.minor}.dll"
        .encode("ascii")
        .ljust(64, b"\x00")[:64]
    )
    cookie = struct.pack("!8siiii64s", MEI_MAGIC, pkg_len, toc_offset, toc_len, pyvers, pylib)

    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(stub + bytes(data_blob) + bytes(toc_blob) + cookie + trailing_sig)
    return dest


def _build_pyinstaller_v20_fixture(dest: Path, trailing_sig: bytes = b"") -> Path:
    main_code = compile("def run_v20():\n    return 'v20'\n", "main_v20.py", "exec")
    main_marshaled = marshal.dumps(main_code)
    main_compressed = zlib.compress(main_marshaled)

    mod_code = compile("VALUE = 7\n", "pkg_mod.py", "exec")
    mod_marshaled = marshal.dumps(mod_code)
    mod_compressed = zlib.compress(mod_marshaled)

    pyz_bytes = _build_pyz_bytes(
        {
            "pkg.sub": (0, "def sub_fn():\n    return 99\n"),
            "pkg": (1, "PKG_FLAG = True\n"),
        },
        use_list_toc=False,
    )

    entries = [
        ("main_v20", main_compressed, len(main_marshaled), 1, b"s"),
        ("pkg_mod", mod_compressed, len(mod_marshaled), 1, b"m"),
        ("PYZ-00.pyz", pyz_bytes, len(pyz_bytes), 0, b"z"),
    ]
    stub = b"\x7fELF" + b"\x00" * 60
    data_blob = bytearray()
    toc_blob = bytearray()
    for name, payload, uncomp_len, compress_flag, type_code in entries:
        data_pos = len(data_blob)
        data_blob.extend(payload)
        toc_blob.extend(
            _pack_toc_record(
                name=name,
                data_pos=data_pos,
                compressed_len=len(payload),
                uncompressed_len=uncomp_len,
                compress_flag=compress_flag,
                type_code=type_code,
            )
        )

    cookie_size = 24
    toc_offset = len(data_blob)
    toc_len = len(toc_blob)
    pkg_len = toc_offset + toc_len + cookie_size
    pyvers = sys.version_info.major * 100 + sys.version_info.minor
    cookie = struct.pack("!8siiii", MEI_MAGIC, pkg_len, toc_offset, toc_len, pyvers)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(stub + bytes(data_blob) + bytes(toc_blob) + cookie + trailing_sig)
    return dest


def _build_onedir_fixture(base_dir: Path) -> Path:
    base_dir.mkdir(parents=True, exist_ok=True)
    exe = base_dir / "onedir_app.exe"
    exe.write_bytes(b"MZ" + b"\x00" * 126)
    internal = base_dir / "_internal"
    internal.mkdir(parents=True, exist_ok=True)
    (internal / "base_library.zip").write_bytes(b"PK\x05\x06" + b"\x00" * 18)
    pyz_bytes = _build_pyz_bytes({"onedir_mod": (0, "X = 1\n")}, use_list_toc=True)
    (internal / "PYZ-00.pyz").write_bytes(pyz_bytes)
    return exe


def test_pyinstaller_list_extract_reconstructs_pyc_and_inspects_with_dis_fallback(
    tmp_path: Path, monkeypatch
):
    exe = _build_pyinstaller_v21_fixture(tmp_path / "frozen.exe", trailing_sig=b"SIG" * 128)
    vault = tmp_path / ".recast/vault"
    listed = handle_action("pyinstaller_list", {"target": str(exe)}, vault)
    assert listed["summary"]["layout"] == "onefile" and listed["summary"]["pyz_module_count"] == 1
    assert "app" in listed["summary"]["script_entries"]
    assert any(a["vault_path"].startswith(".recast/vault/pyinstaller/") for a in listed["vault_artifacts"])

    out_dir = tmp_path / "extracted"
    extracted = handle_action("pyinstaller_extract", {"target": str(exe), "dest_dir": str(out_dir)}, vault)
    assert extracted["summary"]["extracted_count"] >= 2
    assert (out_dir / "app.pyc").read_bytes()[:4] == importlib.util.MAGIC_NUMBER

    monkeypatch.setattr(shutil, "which", lambda _name: None)
    inspected = handle_action(
        "pyinstaller_inspect_pyc",
        {"pyc_path": str(out_dir / "app.pyc"), "decompile": True},
        vault,
    )
    assert inspected["summary"]["decompiler"] == "dis_fallback" and inspected["summary"]["version_mismatch"] is False
    assert "greet" in inspected["summary"]["code_names"]

    monkeypatch.setattr(shutil, "which", lambda _name: "/fake/pycdc")
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **kw: subprocess.CompletedProcess(a[0], 1, stdout="", stderr="unsupported opcode"),
    )
    fallback = handle_action(
        "pyinstaller_inspect_pyc",
        {"pyc_path": str(out_dir / "app.pyc"), "decompile": True},
        vault,
    )
    assert fallback["summary"]["decompiler"] == "dis_fallback" and "unsupported opcode" in fallback["summary"]["decompiler_note"]


def test_pyinstaller_rejects_traversal_before_writing_and_reports_pyc_version_mismatch(
    tmp_path: Path,
):
    evil = _build_pyinstaller_v21_fixture(
        tmp_path / "evil.exe", extra_entries=[("../escape.txt", b"boom", 0, b"x")]
    )
    with pytest.raises(BridgeError) as exc_info:
        handle_action(
            "pyinstaller_extract",
            {"target": str(evil), "dest_dir": str(tmp_path / "bad_out")},
            tmp_path / ".recast/vault",
        )
    assert exc_info.value.error_code == "unsafe_path"
    assert not (tmp_path / "bad_out" / "app.pyc").exists()

    bad_pyc = tmp_path / "future.pyc"
    bad_pyc.write_bytes(b"\x99\x99\x0d\x0a" + b"\x00" * 12 + b"\xff\xff\xff")
    mismatch = handle_action(
        "pyinstaller_inspect_pyc",
        {"pyc_path": str(bad_pyc), "decompile": False},
        tmp_path / ".recast/vault",
    )
    assert mismatch["summary"]["version_mismatch"] is True and mismatch["summary"]["pyc_magic_hex"] == "99990d0a"

    # Onedir _internal/ layout lists bundled entries without a MEI cookie.
    onedir_exe = _build_onedir_fixture(tmp_path / "onedir_app")
    od = handle_action("pyinstaller_list", {"target": str(onedir_exe)}, tmp_path / ".recast/vault")
    assert od["summary"]["layout"] == "onedir" and od["summary"]["entry_count"] >= 1


def test_pyinstaller_v20_dict_pyz_pycdc_success_timeout_and_cli_roundtrip(
    tmp_path: Path, monkeypatch
):
    v20 = _build_pyinstaller_v20_fixture(tmp_path / "v20.bin", trailing_sig=b"CERT" * 40)
    vault = tmp_path / ".recast/vault"
    listed = handle_action("list", {"target": str(v20)}, vault)
    assert listed["summary"]["pyinstaller_version"] == "2.0"
    assert listed["summary"]["pyz_module_count"] == 2
    assert "pkg.sub" in listed["summary"]["pyz_modules"]

    out_dir = tmp_path / "v20_out"
    extracted = handle_action("extract", {"target": str(v20), "dest_dir": str(out_dir)}, vault)
    assert (out_dir / "main_v20.pyc").read_bytes()[:4] == importlib.util.MAGIC_NUMBER
    assert (out_dir / "pkg_mod.pyc").read_bytes()[:4] == importlib.util.MAGIC_NUMBER
    assert (out_dir / "PYZ-00.pyz_extracted" / "pkg" / "sub.pyc").read_bytes()[:4] == importlib.util.MAGIC_NUMBER
    assert (out_dir / "PYZ-00.pyz_extracted" / "pkg" / "__init__.pyc").read_bytes()[:4] == importlib.util.MAGIC_NUMBER
    assert extracted["summary"]["reconstructed_pyc_count"] == 4

    # pycdc timeout falls back cleanly to dis_fallback
    real_run = subprocess.run
    monkeypatch.setattr(shutil, "which", lambda _name: "/fake/pycdc")

    def _timeout(*_args, **_kwargs):
        raise subprocess.TimeoutExpired(cmd=["/fake/pycdc"], timeout=0.5)

    monkeypatch.setattr(subprocess, "run", _timeout)
    timed_out = handle_action(
        "inspect_pyc",
        {"pyc_path": str(out_dir / "main_v20.pyc"), "decompile": True, "pycdc_timeout_secs": 0.5},
        vault,
    )
    assert timed_out["summary"]["decompiler"] == "dis_fallback"
    assert "timed out" in timed_out["summary"]["decompiler_note"].lower()

    # pycdc success saves recovered source in vault
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **kw: subprocess.CompletedProcess(
            a[0], 0, stdout="def run_v20():\n    return 'v20'\n", stderr=""
        ),
    )
    decompiled = handle_action(
        "pyinstaller_inspect_pyc",
        {"pyc_path": str(out_dir / "main_v20.pyc"), "decompile": True},
        vault,
    )
    assert decompiled["summary"]["decompiler"] == "pycdc"
    assert any(a["kind"] == "pyinstaller_decompiled_source" for a in decompiled["vault_artifacts"])

    # Nested PYZ path traversal also rejects before writing anything
    evil_pyz = _build_pyz_bytes({"../pyz_escape": (0, "X = 1\n")}, use_list_toc=True)
    evil_pyz_exe = _build_pyinstaller_v21_fixture(
        tmp_path / "evil_pyz.exe", extra_entries=[("PYZ-01.pyz", evil_pyz, 0, b"z")]
    )
    with pytest.raises(BridgeError) as pyz_exc:
        handle_action(
            "pyinstaller_extract",
            {"target": str(evil_pyz_exe), "dest_dir": str(tmp_path / "bad_pyz_out")},
            vault,
        )
    assert pyz_exc.value.error_code == "unsafe_path"
    assert not (tmp_path / "bad_pyz_out").exists()

    # End-to-end one-shot stdin/stdout JSON bridge invocation
    env = dict(os.environ)
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1])
    proc = real_run(
        [sys.executable, "-m", "recast_bridges.pyinstaller_inspector"],
        input=json.dumps(
            {
                "action": "pyinstaller_list",
                "params": {"target": str(v20)},
                "vault_dir": str(vault),
            }
        ),
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert proc.returncode == 0
    cli_resp = json.loads(proc.stdout)
    assert cli_resp["ok"] is True
    assert cli_resp["summary"]["layout"] == "onefile"

    bad_proc = real_run(
        [sys.executable, "-m", "recast_bridges.pyinstaller_inspector"],
        input=json.dumps(
            {
                "action": "pyinstaller_extract",
                "params": {"target": str(evil_pyz_exe), "dest_dir": str(tmp_path / "cli_bad")},
                "vault_dir": str(vault),
            }
        ),
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert bad_proc.returncode == 2
    bad_resp = json.loads(bad_proc.stdout)
    assert bad_resp["ok"] is False and bad_resp["error_code"] == "unsafe_path"


def test_pyinstaller_edge_cases_corrupt_marshal_drive_prefix_and_onedir_extract(tmp_path: Path):
    vault = tmp_path / ".recast/vault"

    # Matching magic + corrupt marshal returns version_mismatch=True rather than raising.
    corrupt_pyc = tmp_path / "corrupt.pyc"
    corrupt_pyc.write_bytes(importlib.util.MAGIC_NUMBER + b"\x00" * 12 + b"\xff\xff\xff")
    corrupt_res = handle_action(
        "pyinstaller_inspect_pyc",
        {"pyc_path": str(corrupt_pyc), "decompile": False},
        vault,
    )
    assert corrupt_res["summary"]["version_mismatch"] is True
    assert corrupt_res["summary"]["marshal_error"]

    # Non-PyInstaller binary fails with not_pyinstaller.
    plain = tmp_path / "plain.bin"
    plain.write_bytes(b"NOT_PYINSTALLER")
    with pytest.raises(BridgeError) as not_pyi:
        handle_action("pyinstaller_list", {"target": str(plain)}, vault)
    assert not_pyi.value.error_code == "not_pyinstaller"

    # Absolute/drive-prefixed paths reject before writing any file.
    for bad_name in ["/etc/passwd", "C:ads.txt"]:
        evil = _build_pyinstaller_v21_fixture(
            tmp_path / f"evil_{abs(hash(bad_name))}.exe",
            extra_entries=[(bad_name, b"x", 0, b"x")],
        )
        dest = tmp_path / f"dest_{abs(hash(bad_name))}"
        with pytest.raises(BridgeError) as exc:
            handle_action("pyinstaller_extract", {"target": str(evil), "dest_dir": str(dest)}, vault)
        assert exc.value.error_code == "unsafe_path"
        assert not dest.exists()

    # Invalid pycdc_timeout_secs (NaN or non-positive) fails with invalid_params.
    with pytest.raises(BridgeError) as bad_to:
        handle_action(
            "pyinstaller_inspect_pyc",
            {"pyc_path": str(corrupt_pyc), "decompile": False, "pycdc_timeout_secs": float("nan")},
            vault,
        )
    assert bad_to.value.error_code == "invalid_params"

    # Onedir extraction copies _internal/ entries and extracts nested PYZ modules.
    onedir_exe = _build_onedir_fixture(tmp_path / "onedir_extract_app")
    od_out = tmp_path / "onedir_extracted"
    od_ext = handle_action(
        "pyinstaller_extract",
        {"target": str(onedir_exe), "dest_dir": str(od_out)},
        vault,
    )
    assert od_ext["summary"]["layout"] == "onedir"
    assert (od_out / "base_library.zip").is_file()
    assert (od_out / "PYZ-00.pyz_extracted" / "onedir_mod.pyc").read_bytes()[:4] == importlib.util.MAGIC_NUMBER


@pytest.mark.skipif(shutil.which("pycdc") is None, reason="pycdc not installed")
def test_pyinstaller_local_smoke_pycdc_decompile(tmp_path: Path):
    exe = _build_pyinstaller_v21_fixture(tmp_path / "frozen_smoke.exe")
    vault = tmp_path / ".recast/vault"
    out_dir = tmp_path / "extracted_smoke"
    handle_action("pyinstaller_extract", {"target": str(exe), "dest_dir": str(out_dir)}, vault)
    res = handle_action("pyinstaller_inspect_pyc", {"pyc_path": str(out_dir / "app.pyc"), "decompile": True}, vault)
    assert res["summary"]["decompiler"] == "pycdc"

