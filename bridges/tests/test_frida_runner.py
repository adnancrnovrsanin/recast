import json
import time
from pathlib import Path
import pytest
from recast_bridges.common import BridgeError, save_vault_artifact
from recast_bridges.frida_runner import _build_frida_agent_script, _resolve_agent_script, run_trace


def test_frida_runner_writes_vault_trace_and_enforces_timeout(tmp_path: Path):
    def fake(_, emit):
        emit({"symbol": "keygen", "args": ["2048"]})
        time.sleep(1.5)

    out = run_trace(
        {"target": "puttygen.exe", "hooks": [{"symbol": "keygen"}], "timeout_secs": 0.2},
        tmp_path / ".recast/vault",
        backend=fake,
    )
    assert out["summary"]["timed_out"] is True and out["summary"]["event_count"] == 1
    saved = json.loads((tmp_path / out["vault_artifacts"][0]["vault_path"]).read_text(encoding="utf-8"))
    assert saved["events"][0]["symbol"] == "keygen"


def test_save_vault_artifact_rejects_path_traversal(tmp_path: Path):
    vault = tmp_path / ".recast/vault"
    with pytest.raises(BridgeError):
        save_vault_artifact(vault, "traces", "../escape.json", b"{}", "frida_trace")
    with pytest.raises(BridgeError):
        save_vault_artifact(vault, "../bad", "ok.json", b"{}", "frida_trace")


def test_frida_runner_waits_for_cleanup_when_stop_event_backend_times_out(tmp_path: Path):
    cleaned = []

    def cleanup_backend(_params, emit, stop_event):
        try:
            emit({"symbol": "keygen", "event": "enter"})
            while not stop_event.is_set():
                stop_event.wait(0.02)
            time.sleep(0.15)
        finally:
            cleaned.append("detached")

    out = run_trace(
        {"target": "puttygen.exe", "hooks": [{"symbol": "keygen"}], "timeout_secs": 0.1},
        tmp_path / ".recast/vault",
        backend=cleanup_backend,
    )
    assert out["summary"]["timed_out"] is True
    assert cleaned == ["detached"]


def test_frida_agent_script_uses_frida17_apis_dumps_context_and_module_observer(tmp_path: Path):
    js = _build_frida_agent_script(
        [
            {
                "module": "Filler.dll",
                "symbol": "?Decrypt@CFiller@@QAEXPAEK@Z",
                "arg_count": 4,
                "dumps": [
                    {"name": "plaintext", "when": "leave", "ptr": "enter_arg0", "len": "enter_arg1", "encoding": "hex"},
                    {"name": "this_hdr", "when": "enter", "ptr": "ecx", "len": 16, "encoding": "hex"},
                ],
            },
            {"symbol": "CreateFileW"},
            {"module": "Filler.dll", "offset": "0x1234"},
        ],
        spawn_mode=True,
    )
    assert "Module.findGlobalExportByName" in js
    assert "Process.attachModuleObserver" in js
    assert "captureRegisters" in js
    assert "readByteArray" in js
    assert "enter_arg0" in js
    assert '"ecx"' in js
    assert "Filler.dll" in js
    assert "0x1234" in js

    # Custom script_path and inline script support.
    custom_js = tmp_path / "agent.js"
    custom_js.write_text("send({event: 'custom'});", encoding="utf-8")
    assert _resolve_agent_script({"script_path": str(custom_js)}, [], False) == "send({event: 'custom'});"
    assert _resolve_agent_script({"script": "send({event: 'inline'});"}, [], False) == "send({event: 'inline'});"
    with pytest.raises(BridgeError):
        _resolve_agent_script({"script": "a", "script_path": str(custom_js)}, [], False)
    with pytest.raises(BridgeError):
        _build_frida_agent_script([{"symbol": "foo", "dumps": [{"ptr": "arg0", "encoding": "hex"}]}])


def test_frida_runner_reports_script_errors_in_summary(tmp_path: Path):
    def fake_with_error(_, emit, _stop):
        emit({"event": "script_error", "description": "TypeError: boom"})

    out = run_trace(
        {"target": "app.exe", "hooks": [{"symbol": "foo"}], "timeout_secs": 1.0},
        tmp_path / ".recast/vault",
        backend=fake_with_error,
    )
    assert out["summary"]["script_error_count"] == 1
    saved = json.loads((tmp_path / out["vault_artifacts"][0]["vault_path"]).read_text(encoding="utf-8"))
    assert saved["script_error_count"] == 1
    assert saved["events"][0]["event"] == "script_error"
