import json
import os
import subprocess
import sys
from pathlib import Path

from recast_bridges.ui_tree import normalize_ax_node, normalize_uia_node


def _run_ui_cli(payload: dict) -> tuple[int, dict]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1])
    proc = subprocess.run(
        [sys.executable, "-m", "recast_bridges.ui_tree"],
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    return proc.returncode, json.loads(proc.stdout)


def test_win_uia_and_macos_ax_emit_identical_canonical_node():
    keys = {"id", "role", "name", "automation_id", "value", "enabled", "focused", "bounds", "children"}
    uia = normalize_uia_node(
        {
            "RuntimeId": "42.1",
            "ControlTypeName": "ButtonControl",
            "Name": "Generate",
            "AutomationId": "btnGen",
            "Value": None,
            "IsEnabled": True,
            "HasKeyboardFocus": False,
            "BoundingRectangle": {"left": 10, "top": 20, "right": 110, "bottom": 50},
            "Children": [],
        }
    )
    ax = normalize_ax_node(
        {
            "AXIdentifier": "btnGen",
            "AXRole": "AXButton",
            "AXTitle": "Generate",
            "AXValue": None,
            "AXEnabled": True,
            "AXFocused": False,
            "AXFrame": {"x": 10, "y": 20, "width": 100, "height": 30},
            "AXChildren": [],
        },
        node_id="42.1",
    )
    assert set(uia) == set(ax) == keys
    assert (uia["role"], uia["name"], uia["bounds"]) == (ax["role"], ax["name"], ax["bounds"]) == (
        "button",
        "Generate",
        {"x": 10, "y": 20, "width": 100, "height": 30},
    )


def test_ui_tree_cli_actions_and_error_exit_code(tmp_path: Path):
    vault = tmp_path / ".recast/vault"
    code, snap = _run_ui_cli(
        {"action": "snapshot", "params": {"backend": "stub", "window_title": "Demo:App"}, "vault_dir": str(vault)}
    )
    assert code == 0 and snap["ok"] is True
    assert snap["vault_artifacts"][0]["kind"] == "ui_tree"
    assert (tmp_path / snap["vault_artifacts"][0]["vault_path"]).is_file()

    code, shot = _run_ui_cli(
        {"action": "screenshot", "params": {"backend": "stub", "target": "demo"}, "vault_dir": str(vault)}
    )
    assert code == 0 and shot["ok"] is True
    assert (tmp_path / shot["vault_artifacts"][0]["vault_path"]).read_bytes().startswith(b"\x89PNG\r\n\x1a\n")

    code, inter = _run_ui_cli(
        {"action": "interact", "params": {"backend": "stub", "operation": "click", "automation_id": "btnGen"}, "vault_dir": str(vault)}
    )
    assert code == 0 and inter["ok"] is True and inter["summary"]["performed"] is True

    code, bad = _run_ui_cli({"action": "unknown", "params": {}, "vault_dir": str(vault)})
    assert code == 2 and bad["ok"] is False and bad["error_code"] == "unknown_action"
