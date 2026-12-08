"""Cross-platform canonical UI tree normalization and trust-gated GUI capture/interaction bridge."""

from __future__ import annotations

import io
import json
import re
import struct
import sys
import zlib
from collections import deque
from pathlib import Path
from typing import Any, Callable

from recast_bridges.common import BridgeError, run_stdin_bridge, safe_label, save_vault_artifact

_UIA_ROLE_MAP = {
    "ButtonControl": "button",
    "WindowControl": "window",
    "EditControl": "text_field",
    "DocumentControl": "text_field",
    "CheckBoxControl": "checkbox",
    "RadioButtonControl": "radio_button",
    "ComboBoxControl": "combo_box",
    "TextControl": "text",
    "ListControl": "list",
    "ListItemControl": "list_item",
    "MenuControl": "menu",
    "MenuItemControl": "menu_item",
    "TabControl": "tab",
    "TabItemControl": "tab_item",
    "TableControl": "table",
    "DataGridControl": "table",
    "TreeControl": "tree",
    "TreeItemControl": "tree_item",
    "GroupControl": "group",
    "PaneControl": "group",
    "ToolBarControl": "toolbar",
    "ScrollBarControl": "scroll_bar",
    "SliderControl": "slider",
    "ProgressBarControl": "progress_bar",
    "StatusBarControl": "status_bar",
}

_AX_ROLE_MAP = {
    "AXButton": "button",
    "AXWindow": "window",
    "AXTextField": "text_field",
    "AXTextArea": "text_field",
    "AXCheckBox": "checkbox",
    "AXRadioButton": "radio_button",
    "AXComboBox": "combo_box",
    "AXPopUpButton": "combo_box",
    "AXStaticText": "text",
    "AXList": "list",
    "AXRow": "list_item",
    "AXMenu": "menu",
    "AXMenuItem": "menu_item",
    "AXTabGroup": "tab",
    "AXTable": "table",
    "AXOutline": "tree",
    "AXGroup": "group",
    "AXToolbar": "toolbar",
    "AXScrollBar": "scroll_bar",
    "AXSlider": "slider",
    "AXProgressIndicator": "progress_bar",
}


def _normalize_uia_role(control_type: str | None) -> str:
    if not control_type:
        return "unknown"
    if control_type in _UIA_ROLE_MAP:
        return _UIA_ROLE_MAP[control_type]
    stripped = control_type[:-7] if control_type.endswith("Control") else control_type
    return stripped.lower() or "unknown"


def _normalize_ax_role(ax_role: str | None) -> str:
    if not ax_role:
        return "unknown"
    if ax_role in _AX_ROLE_MAP:
        return _AX_ROLE_MAP[ax_role]
    stripped = ax_role[2:] if ax_role.startswith("AX") else ax_role
    return stripped.lower() or "unknown"


def _normalize_uia_bounds(rect: Any) -> dict[str, int | float]:
    if isinstance(rect, dict):
        if {"x", "y", "width", "height"}.issubset(rect.keys()):
            return {
                "x": rect["x"],
                "y": rect["y"],
                "width": rect["width"],
                "height": rect["height"],
            }
        left = rect.get("left", 0)
        top = rect.get("top", 0)
        right = rect.get("right", left)
        bottom = rect.get("bottom", top)
        return {
            "x": left,
            "y": top,
            "width": max(0, right - left),
            "height": max(0, bottom - top),
        }
    if isinstance(rect, (list, tuple)) and len(rect) == 4:
        left, top, right, bottom = rect
        return {
            "x": left,
            "y": top,
            "width": max(0, right - left),
            "height": max(0, bottom - top),
        }
    return {"x": 0, "y": 0, "width": 0, "height": 0}


def _normalize_ax_bounds(frame: Any) -> dict[str, int | float]:
    if isinstance(frame, dict):
        return {
            "x": frame.get("x", 0),
            "y": frame.get("y", 0),
            "width": frame.get("width", 0),
            "height": frame.get("height", 0),
        }
    return {"x": 0, "y": 0, "width": 0, "height": 0}


def normalize_uia_node(raw: dict[str, Any]) -> dict[str, Any]:
    """Normalize a Windows UI Automation node dictionary to the canonical Recast UI node shape."""
    runtime_id = raw.get("RuntimeId")
    if isinstance(runtime_id, (list, tuple)):
        node_id = ".".join(str(part) for part in runtime_id)
    elif runtime_id is not None:
        node_id = str(runtime_id)
    else:
        node_id = str(raw.get("AutomationId") or raw.get("id") or "")

    children = [normalize_uia_node(child) for child in (raw.get("Children") or [])]
    return {
        "id": node_id,
        "role": _normalize_uia_role(raw.get("ControlTypeName")),
        "name": str(raw.get("Name") or ""),
        "automation_id": str(raw.get("AutomationId") or ""),
        "value": raw.get("Value"),
        "enabled": bool(raw.get("IsEnabled", True)),
        "focused": bool(raw.get("HasKeyboardFocus", False)),
        "bounds": _normalize_uia_bounds(raw.get("BoundingRectangle")),
        "children": children,
    }


def normalize_ax_node(raw: dict[str, Any], node_id: str) -> dict[str, Any]:
    """Normalize a macOS Accessibility (AX) node dictionary to the canonical Recast UI node shape."""
    name = raw.get("AXTitle")
    if name is None:
        name = raw.get("AXDescription") or raw.get("AXLabel") or ""

    children = [
        normalize_ax_node(child, node_id=f"{node_id}.{idx}")
        for idx, child in enumerate(raw.get("AXChildren") or [])
    ]
    return {
        "id": str(node_id),
        "role": _normalize_ax_role(raw.get("AXRole")),
        "name": str(name),
        "automation_id": str(raw.get("AXIdentifier") or ""),
        "value": raw.get("AXValue"),
        "enabled": bool(raw.get("AXEnabled", True)),
        "focused": bool(raw.get("AXFocused", False)),
        "bounds": _normalize_ax_bounds(raw.get("AXFrame")),
        "children": children,
    }


def _count_nodes(node: dict[str, Any]) -> int:
    return 1 + sum(_count_nodes(child) for child in node.get("children", []))


def _minimal_png_bytes() -> bytes:
    def _chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 6, 0, 0, 0)
    idat = zlib.compress(b"\x00\x00\x00\x00\x00")
    return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")


def _window_title_regex(title: str) -> str:
    return f".*{re.escape(str(title))}.*"


def _ax_attr(ax_mod: Any, elem: Any, key: str, default: Any = None) -> Any:
    err, val = ax_mod.AXUIElementCopyAttributeValue(elem, key, None)
    return val if err == 0 else default


def _unpack_ax_value(ax_mod: Any, raw_val: Any, type_names: tuple[str, ...], default_type: int) -> Any:
    if raw_val is None:
        return None
    val_type = default_type
    for name in type_names:
        if hasattr(ax_mod, name):
            val_type = getattr(ax_mod, name)
            break
    result = ax_mod.AXValueGetValue(raw_val, val_type, None)
    if isinstance(result, tuple) and len(result) == 2:
        ok, unpacked = result
        return unpacked if ok else None
    return result


def _extract_ax_frame(
    ax_mod: Any,
    elem: Any,
    attr_fn: Callable[[Any, str, Any], Any],
) -> dict[str, int | float]:
    """Extract {x, y, width, height} bounds from AXFrame or AXPosition + AXSize."""
    raw_frame = attr_fn(elem, "AXFrame", None)
    if isinstance(raw_frame, dict):
        return _normalize_ax_bounds(raw_frame)
    if raw_frame is not None:
        rect = _unpack_ax_value(ax_mod, raw_frame, ("kAXValueCGRectType", "kAXValueTypeCGRect"), 3)
        if rect is not None and hasattr(rect, "origin") and hasattr(rect, "size"):
            return {
                "x": rect.origin.x,
                "y": rect.origin.y,
                "width": rect.size.width,
                "height": rect.size.height,
            }

    raw_pos = attr_fn(elem, "AXPosition", None)
    raw_size = attr_fn(elem, "AXSize", None)
    pt = _unpack_ax_value(ax_mod, raw_pos, ("kAXValueCGPointType", "kAXValueTypeCGPoint"), 1)
    sz = _unpack_ax_value(ax_mod, raw_size, ("kAXValueCGSizeType", "kAXValueTypeCGSize"), 2)
    return {
        "x": getattr(pt, "x", 0) if pt is not None else 0,
        "y": getattr(pt, "y", 0) if pt is not None else 0,
        "width": getattr(sz, "width", 0) if sz is not None else 0,
        "height": getattr(sz, "height", 0) if sz is not None else 0,
    }


def _capture_live_uia_tree(params: dict[str, Any]) -> dict[str, Any]:
    try:
        from pywinauto import Desktop
    except ImportError as exc:
        raise BridgeError(
            "missing_dependency",
            "pywinauto is required for Windows UIA capture; install with pip install pywinauto",
        ) from exc

    desktop = Desktop(backend="uia")
    title = params.get("window_title")
    pid = params.get("pid")
    max_depth = int(params.get("max_depth", 8))

    if pid is not None:
        window = desktop.window(process=int(pid))
    elif title:
        window = desktop.window(title_re=_window_title_regex(str(title)))
    else:
        window = desktop.active()

    def _extract(elem: Any, depth: int) -> dict[str, Any]:
        info = elem.element_info
        rect = elem.rectangle()
        children = (
            [_extract(child, depth + 1) for child in elem.children()]
            if depth < max_depth
            else []
        )
        return normalize_uia_node(
            {
                "RuntimeId": getattr(info, "runtime_id", None),
                "ControlTypeName": getattr(info, "control_type", None) or "GroupControl",
                "Name": getattr(info, "name", ""),
                "AutomationId": getattr(info, "automation_id", ""),
                "Value": None,
                "IsEnabled": elem.is_enabled(),
                "HasKeyboardFocus": elem.has_keyboard_focus(),
                "BoundingRectangle": {
                    "left": rect.left,
                    "top": rect.top,
                    "right": rect.right,
                    "bottom": rect.bottom,
                },
                "Children": children,
            }
        )

    return _extract(window.wrapper_object(), 0)


def _capture_live_ax_tree(params: dict[str, Any]) -> dict[str, Any]:
    try:
        import ApplicationServices as ax  # type: ignore[import-not-found]
    except ImportError as exc:
        raise BridgeError(
            "missing_dependency",
            "pyobjc-framework-ApplicationServices is required for macOS AX capture",
        ) from exc

    pid = params.get("pid")
    if pid is None:
        raise BridgeError("invalid_params", "macOS AX capture requires 'pid'")
    max_depth = int(params.get("max_depth", 8))
    app_ref = ax.AXUIElementCreateApplication(int(pid))

    def _attr(elem: Any, key: str, default: Any = None) -> Any:
        return _ax_attr(ax, elem, key, default)

    def _extract(elem: Any, node_id: str, depth: int) -> dict[str, Any]:
        raw_children = _attr(elem, "AXChildren", []) if depth < max_depth else []
        raw_node = {
            "AXIdentifier": _attr(elem, "AXIdentifier", ""),
            "AXRole": _attr(elem, "AXRole", "AXGroup"),
            "AXTitle": _attr(elem, "AXTitle"),
            "AXDescription": _attr(elem, "AXDescription"),
            "AXValue": _attr(elem, "AXValue"),
            "AXEnabled": _attr(elem, "AXEnabled", True),
            "AXFocused": _attr(elem, "AXFocused", False),
            "AXFrame": _extract_ax_frame(ax, elem, _attr),
            "AXChildren": [],
        }
        normalized = normalize_ax_node(raw_node, node_id=node_id)
        normalized["children"] = [
            _extract(child, f"{node_id}.{idx}", depth + 1)
            for idx, child in enumerate(raw_children or [])
        ]
        return normalized

    return _extract(app_ref, "0", 0)


def snapshot_ui(params: dict[str, Any], vault_dir: Path) -> dict[str, Any]:
    """Capture or normalize a UI tree snapshot and persist it in the Vault."""
    if "raw_tree" in params:
        raw_tree = params["raw_tree"]
        if not isinstance(raw_tree, dict):
            raise BridgeError("invalid_params", "'raw_tree' must be an object")
        if "AXRole" in raw_tree:
            tree = normalize_ax_node(raw_tree, node_id=str(params.get("node_id", "0")))
        else:
            tree = normalize_uia_node(raw_tree)
    elif params.get("backend") == "stub":
        tree = normalize_uia_node(
            {
                "RuntimeId": "1.0",
                "ControlTypeName": "WindowControl",
                "Name": str(params.get("window_title") or "StubWindow"),
                "AutomationId": "mainWindow",
                "Value": None,
                "IsEnabled": True,
                "HasKeyboardFocus": True,
                "BoundingRectangle": {"left": 0, "top": 0, "right": 800, "bottom": 600},
                "Children": [],
            }
        )
    elif sys.platform == "win32":
        tree = _capture_live_uia_tree(params)
    elif sys.platform == "darwin":
        tree = _capture_live_ax_tree(params)
    else:
        raise BridgeError("unsupported_platform", f"live ui_tree unsupported on {sys.platform}")

    target_label = str(params.get("window_title") or params.get("target") or "ui")
    artifact = save_vault_artifact(
        vault_dir,
        "ui_trees",
        f"{safe_label(target_label, 'ui')}-tree.json",
        json.dumps(tree, indent=2).encode("utf-8"),
        "ui_tree",
    )
    return {
        "summary": {
            "node_count": _count_nodes(tree),
            "root_role": tree["role"],
            "root_name": tree["name"],
            "platform": sys.platform,
        },
        "vault_artifacts": [artifact],
    }


def capture_screenshot(params: dict[str, Any], vault_dir: Path) -> dict[str, Any]:
    """Capture a window/desktop screenshot PNG into the Vault."""
    target_label = str(params.get("window_title") or params.get("target") or "screenshot")
    if params.get("backend") == "stub":
        png_bytes = _minimal_png_bytes()
        width, height = 1, 1
    else:
        try:
            from PIL import ImageGrab
        except ImportError as exc:
            raise BridgeError(
                "missing_dependency",
                "pillow is required for screenshot capture; install with pip install pillow",
            ) from exc

        bbox = params.get("bbox")
        grab_bbox = tuple(int(v) for v in bbox) if isinstance(bbox, (list, tuple)) and len(bbox) == 4 else None
        image = ImageGrab.grab(bbox=grab_bbox)
        width, height = image.size
        buf = io.BytesIO()
        image.save(buf, format="PNG")
        png_bytes = buf.getvalue()

    artifact = save_vault_artifact(
        vault_dir,
        "screenshots",
        f"{safe_label(target_label, 'screenshot')}.png",
        png_bytes,
        "screenshot",
    )
    return {
        "summary": {"target": target_label, "width": width, "height": height},
        "vault_artifacts": [artifact],
    }


def interact_ui(params: dict[str, Any]) -> dict[str, Any]:
    """Perform a trust-gated UI interaction (click, set_value, focus, press_key)."""
    operation = str(params.get("operation") or params.get("interaction") or "click")
    if params.get("backend") == "stub":
        return {
            "summary": {
                "operation": operation,
                "automation_id": str(params.get("automation_id") or ""),
                "name": str(params.get("name") or ""),
                "performed": True,
            },
            "vault_artifacts": [],
        }

    if sys.platform == "win32":
        try:
            from pywinauto import Desktop
        except ImportError as exc:
            raise BridgeError(
                "missing_dependency",
                "pywinauto is required for Windows UI interaction",
            ) from exc
        desktop = Desktop(backend="uia")
        if params.get("pid") is not None:
            window = desktop.window(process=int(params["pid"]))
        elif params.get("window_title"):
            window = desktop.window(title_re=_window_title_regex(str(params["window_title"])))
        else:
            window = desktop.active()

        criteria: dict[str, Any] = {}
        if params.get("automation_id"):
            criteria["auto_id"] = str(params["automation_id"])
        if params.get("name"):
            criteria["title"] = str(params["name"])
        ctrl = window.child_window(**criteria) if criteria else window
        if operation == "click":
            ctrl.click_input()
        elif operation == "set_value":
            ctrl.set_edit_text(str(params.get("value", "")))
        elif operation == "focus":
            ctrl.set_focus()
        elif operation == "press_key":
            ctrl.type_keys(str(params.get("keys", "")))
        else:
            raise BridgeError("invalid_params", f"unsupported interaction: {operation}")
        return {
            "summary": {"operation": operation, "performed": True},
            "vault_artifacts": [],
        }

    if sys.platform == "darwin":
        return _interact_live_ax(params, operation)

    raise BridgeError("unsupported_platform", f"live ui_tree interact unsupported on {sys.platform}")


def _find_ax_target(
    ax_mod: Any,
    root: Any,
    *,
    automation_id: str | None,
    name: str | None,
    node_id: str | None,
    max_depth: int = 12,
) -> Any:
    if not automation_id and not name and not node_id:
        focused_win = _ax_attr(ax_mod, root, "AXFocusedWindow", None)
        return focused_win if focused_win is not None else root

    queue: deque[tuple[Any, str, int]] = deque([(root, "0", 0)])
    while queue:
        elem, cur_id, depth = queue.popleft()
        elem_aid = str(_ax_attr(ax_mod, elem, "AXIdentifier", "") or "")
        elem_name = str(
            _ax_attr(ax_mod, elem, "AXTitle", None)
            or _ax_attr(ax_mod, elem, "AXDescription", "")
            or ""
        )
        aid_ok = (automation_id is None) or (elem_aid == automation_id)
        name_ok = (name is None) or (elem_name == name)
        id_ok = (node_id is None) or (cur_id == node_id)
        if aid_ok and name_ok and id_ok:
            return elem
        if depth < max_depth:
            for idx, child in enumerate(_ax_attr(ax_mod, elem, "AXChildren", []) or []):
                queue.append((child, f"{cur_id}.{idx}", depth + 1))

    raise BridgeError("target_not_found", "matching macOS AX element not found")


def _interact_live_ax(
    params: dict[str, Any],
    operation: str,
    *,
    ax_mod: Any = None,
    quartz_mod: Any = None,
) -> dict[str, Any]:
    if ax_mod is None:
        try:
            import ApplicationServices as ax_mod  # type: ignore[import-not-found]
        except ImportError as exc:
            raise BridgeError(
                "missing_dependency",
                "pyobjc-framework-ApplicationServices is required for macOS AX interaction",
            ) from exc

    pid = params.get("pid")
    if pid is None:
        try:
            from AppKit import NSWorkspace  # type: ignore[import-not-found]

            front = NSWorkspace.sharedWorkspace().frontmostApplication()
            pid = int(front.processIdentifier()) if front is not None else None
        except ImportError:
            pid = None
    if pid is None:
        raise BridgeError("invalid_params", "macOS AX interaction requires 'pid'")

    app_ref = ax_mod.AXUIElementCreateApplication(int(pid))
    target_elem = _find_ax_target(
        ax_mod,
        app_ref,
        automation_id=str(params["automation_id"]) if params.get("automation_id") else None,
        name=str(params["name"]) if params.get("name") else None,
        node_id=str(params["node_id"]) if params.get("node_id") else None,
    )

    if operation == "click":
        err = ax_mod.AXUIElementPerformAction(target_elem, "AXPress")
        if err != 0:
            raise BridgeError("interaction_failed", f"AXPress failed with code {err}")
    elif operation == "set_value":
        err = ax_mod.AXUIElementSetAttributeValue(target_elem, "AXValue", str(params.get("value", "")))
        if err != 0:
            raise BridgeError("interaction_failed", f"AXValue set failed with code {err}")
    elif operation == "focus":
        err = ax_mod.AXUIElementSetAttributeValue(target_elem, "AXFocused", True)
        if err != 0:
            raise BridgeError("interaction_failed", f"AXFocused set failed with code {err}")
    elif operation == "press_key":
        if quartz_mod is None:
            try:
                import Quartz as quartz_mod  # type: ignore[import-not-found]
            except ImportError as exc:
                raise BridgeError(
                    "missing_dependency",
                    "pyobjc-framework-Quartz is required for macOS press_key interaction",
                ) from exc
        if params.get("automation_id") or params.get("name") or params.get("node_id"):
            ax_mod.AXUIElementSetAttributeValue(target_elem, "AXFocused", True)
        for ch in str(params.get("keys", "")):
            for key_down in (True, False):
                event = quartz_mod.CGEventCreateKeyboardEvent(None, 0, key_down)
                quartz_mod.CGEventKeyboardSetUnicodeString(event, len(ch), ch)
                quartz_mod.CGEventPost(quartz_mod.kCGHIDEventTap, event)
    else:
        raise BridgeError("invalid_params", f"unsupported interaction: {operation}")

    return {
        "summary": {"operation": operation, "performed": True},
        "vault_artifacts": [],
    }


def handle_action(action: str, params: dict[str, Any], vault_dir: Path) -> dict[str, Any]:
    if action == "snapshot":
        return snapshot_ui(params, vault_dir)
    if action == "screenshot":
        return capture_screenshot(params, vault_dir)
    if action == "interact":
        return interact_ui(params)
    raise BridgeError("unknown_action", f"unsupported ui_tree action: {action}")


if __name__ == "__main__":
    run_stdin_bridge(handle_action)
