"""Trust-gated Frida dynamic instrumentation bridge with hard timeouts and Vault trace persistence."""

from __future__ import annotations

import inspect
import json
import threading
import time
from pathlib import Path
from typing import Any, Callable

from recast_bridges.common import BridgeError, run_stdin_bridge, safe_label, save_vault_artifact

DEFAULT_TIMEOUT_SECS = 10.0
CLEANUP_JOIN_TIMEOUT_SECS = 1.0

TraceBackend = Callable[..., None]


def _default_frida_backend(
    params: dict[str, Any],
    emit: Callable[[dict[str, Any]], None],
    stop_event: threading.Event,
) -> None:
    try:
        import frida  # Lazy import so deterministic tests require no live Frida install.
    except ImportError as exc:
        raise BridgeError(
            "missing_dependency",
            "frida is required for live tracing; install with pip install frida",
        ) from exc

    target = params.get("target")
    if target is None:
        raise BridgeError("invalid_params", "frida_runner requires 'target'")

    hooks = params.get("hooks") or []
    spawn_mode = bool(params.get("spawn", False))
    device = frida.get_local_device()

    spawned_pid: int | None = None
    if spawn_mode:
        argv = [str(target), *[str(a) for a in (params.get("args") or [])]]
        spawned_pid = device.spawn(argv)
        session = device.attach(spawned_pid)
    else:
        session = device.attach(int(target) if isinstance(target, int) else str(target))

    script_lines = []
    for hook in hooks:
        symbol = hook.get("symbol")
        address = hook.get("address")
        if address:
            target_expr = f"ptr({json.dumps(str(address))})"
            label = str(address)
        elif symbol:
            target_expr = f"Module.findExportByName(null, {json.dumps(str(symbol))})"
            label = str(symbol)
        else:
            continue
        script_lines.append(
            f"""
            (function() {{
                var addr = {target_expr};
                if (addr) {{
                    Interceptor.attach(addr, {{
                        onEnter: function(args) {{
                            send({{ symbol: {json.dumps(label)}, event: "enter", args: [args[0].toString(), args[1].toString()] }});
                        }},
                        onLeave: function(retval) {{
                            send({{ symbol: {json.dumps(label)}, event: "leave", retval: retval.toString() }});
                        }}
                    }});
                }}
            }})();
            """
        )

    script = session.create_script("\n".join(script_lines))

    def _on_message(message: dict[str, Any], _data: Any) -> None:
        if message.get("type") == "send" and isinstance(message.get("payload"), dict):
            emit(message["payload"])

    script.on("message", _on_message)
    script.load()
    try:
        if spawned_pid is not None:
            device.resume(spawned_pid)
        while not stop_event.is_set():
            stop_event.wait(0.05)
    finally:
        try:
            script.unload()
        except Exception:
            pass
        try:
            session.detach()
        except Exception:
            pass
        if spawned_pid is not None:
            try:
                device.kill(spawned_pid)
            except Exception:
                pass


def run_trace(
    params: dict[str, Any],
    vault_dir: Path,
    backend: TraceBackend | None = None,
) -> dict[str, Any]:
    """Run Frida hooks under a hard timeout and store structured JSON events in the Vault."""
    timeout_secs = float(params.get("timeout_secs", DEFAULT_TIMEOUT_SECS))
    if timeout_secs <= 0:
        raise BridgeError("invalid_params", "'timeout_secs' must be > 0")

    target = str(params.get("target") or "target")
    hooks = list(params.get("hooks") or [])
    events: list[dict[str, Any]] = []
    lock = threading.Lock()
    stop_event = threading.Event()
    errors: list[BaseException] = []

    def emit(event: dict[str, Any]) -> None:
        with lock:
            if not stop_event.is_set():
                events.append(dict(event))

    accepts_stop_event = backend is None or len(inspect.signature(backend).parameters) >= 3

    def _runner() -> None:
        try:
            if backend is None:
                _default_frida_backend(params, emit, stop_event)
            elif accepts_stop_event:
                backend(params, emit, stop_event)
            else:
                backend(params, emit)
        except BaseException as exc:  # Capture backend errors for deterministic propagation.
            errors.append(exc)

    started = time.monotonic()
    worker = threading.Thread(target=_runner, daemon=True)
    worker.start()
    worker.join(timeout=timeout_secs)
    timed_out = worker.is_alive()
    stop_event.set()
    if timed_out and accepts_stop_event:
        worker.join(timeout=CLEANUP_JOIN_TIMEOUT_SECS)
    elapsed = time.monotonic() - started

    if errors and not timed_out:
        raise errors[0]

    with lock:
        events_snapshot = list(events)

    trace_doc = {
        "target": target,
        "hooks": hooks,
        "timeout_secs": timeout_secs,
        "timed_out": timed_out,
        "event_count": len(events_snapshot),
        "events": events_snapshot,
    }
    target_stem = Path(target).name or "target"
    artifact = save_vault_artifact(
        Path(vault_dir),
        "traces",
        f"{safe_label(target_stem, 'target')}-trace.json",
        json.dumps(trace_doc, indent=2).encode("utf-8"),
        "frida_trace",
    )
    return {
        "summary": {
            "target": target,
            "hook_count": len(hooks),
            "event_count": len(events_snapshot),
            "timed_out": timed_out,
            "duration_secs": round(elapsed, 4),
        },
        "vault_artifacts": [artifact],
    }


def handle_action(action: str, params: dict[str, Any], vault_dir: Path) -> dict[str, Any]:
    if action in {"trace", "run_trace"}:
        return run_trace(params, vault_dir)
    raise BridgeError("unknown_action", f"unsupported frida_runner action: {action}")


if __name__ == "__main__":
    run_stdin_bridge(handle_action)
