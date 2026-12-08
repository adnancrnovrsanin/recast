import json
import os
import re
import subprocess
import sys
from pathlib import Path

from recast_bridges.ui_tree import (
    _extract_ax_frame,
    _interact_live_ax,
    _window_title_regex,
    normalize_ax_node,
    normalize_uia_node,
)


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


def test_window_title_regex_escapes_metacharacters():
    title = "PuTTYgen (64-bit) [v0.83]+test"
    pattern = _window_title_regex(title)
    assert re.search(pattern, f"Prefix - {title} - Suffix") is not None
    assert re.search(pattern, "PuTTYgen 64-bit v0.83test") is None


def test_extract_ax_frame_unpacks_ax_position_and_ax_size():
    class FakePoint:
        def __init__(self, x, y):
            self.x, self.y = x, y

    class FakeSize:
        def __init__(self, width, height):
            self.width, self.height = width, height

    class FakeAx:
        kAXValueCGPointType = 1
        kAXValueCGSizeType = 2
        kAXValueCGRectType = 3

        @staticmethod
        def AXValueGetValue(raw_val, val_type, _out):
            if val_type == 1 and isinstance(raw_val, tuple) and raw_val[0] == "pt":
                return True, FakePoint(raw_val[1], raw_val[2])
            if val_type == 2 and isinstance(raw_val, tuple) and raw_val[0] == "sz":
                return True, FakeSize(raw_val[1], raw_val[2])
            return False, None

    attrs = {"AXPosition": ("pt", 15, 25), "AXSize": ("sz", 120, 40)}
    frame = _extract_ax_frame(FakeAx, object(), lambda _e, k, d=None: attrs.get(k, d))
    assert frame == {"x": 15, "y": 25, "width": 120, "height": 40}


def test_interact_live_ax_dispatches_all_operations():
    calls = []
    elem_button = {"AXIdentifier": "btnGen", "AXRole": "AXButton", "AXTitle": "Generate", "AXChildren": []}
    elem_root = {"AXRole": "AXWindow", "AXTitle": "Demo", "AXChildren": [elem_button]}

    class FakeAx:
        @staticmethod
        def AXUIElementCreateApplication(pid):
            calls.append(("app", pid))
            return elem_root

        @staticmethod
        def AXUIElementCopyAttributeValue(elem, key, _out):
            if key in elem:
                return 0, elem[key]
            return -25212, None

        @staticmethod
        def AXUIElementPerformAction(elem, action_name):
            calls.append(("action", elem["AXIdentifier"], action_name))
            return 0

        @staticmethod
        def AXUIElementSetAttributeValue(elem, attr_name, value):
            calls.append(("set_attr", elem["AXIdentifier"], attr_name, value))
            return 0

    class FakeQuartz:
        kCGHIDEventTap = 0

        @staticmethod
        def CGEventCreateKeyboardEvent(_src, _keycode, key_down):
            return ("key_event", key_down)

        @staticmethod
        def CGEventKeyboardSetUnicodeString(ev, length, text):
            calls.append(("unicode", ev[1], length, text))

        @staticmethod
        def CGEventPost(tap, ev):
            calls.append(("post", tap, ev))

    for op, extra in [
        ("click", {}),
        ("set_value", {"value": "2048"}),
        ("focus", {}),
        ("press_key", {"keys": "ab"}),
    ]:
        res = _interact_live_ax(
            {"pid": 1234, "automation_id": "btnGen", **extra},
            op,
            ax_mod=FakeAx,
            quartz_mod=FakeQuartz,
        )
        assert res["summary"]["performed"] is True

    assert ("action", "btnGen", "AXPress") in calls
    assert ("set_attr", "btnGen", "AXValue", "2048") in calls
    assert ("set_attr", "btnGen", "AXFocused", True) in calls
    assert ("unicode", True, 1, "a") in calls and ("unicode", False, 1, "b") in calls
