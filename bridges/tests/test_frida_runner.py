import json
import time
from pathlib import Path
import pytest
from recast_bridges.common import BridgeError, save_vault_artifact
from recast_bridges.frida_runner import run_trace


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
