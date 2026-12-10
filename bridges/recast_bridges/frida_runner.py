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
DEFAULT_ARG_COUNT = 4
MAX_ARG_COUNT = 16
DEFAULT_DUMP_MAX_LEN = 4096
MAX_DUMP_LEN = 65536

TraceBackend = Callable[..., None]


def _normalize_hook_spec(hook: dict[str, Any]) -> dict[str, Any] | None:
    if not isinstance(hook, dict):
        raise BridgeError("invalid_params", "each hook entry must be an object")

    symbol = hook.get("symbol")
    address = hook.get("address")
    module = hook.get("module")
    offset = hook.get("offset")

    if not address and not symbol and not (module and offset is not None):
        return None

    arg_count = int(hook.get("arg_count", DEFAULT_ARG_COUNT))
    if arg_count < 0 or arg_count > MAX_ARG_COUNT:
        raise BridgeError(
            "invalid_params",
            f"hook 'arg_count' must be between 0 and {MAX_ARG_COUNT}",
        )

    raw_dumps = hook.get("dumps") or []
    if not isinstance(raw_dumps, list):
        raise BridgeError("invalid_params", "hook 'dumps' must be a list")

    dumps: list[dict[str, Any]] = []
    for idx, spec in enumerate(raw_dumps):
        if not isinstance(spec, dict):
            raise BridgeError("invalid_params", "each dump entry must be an object")
        ptr_expr = spec.get("ptr")
        if not isinstance(ptr_expr, str) or not ptr_expr.strip():
            raise BridgeError("invalid_params", "dump entry requires non-empty string 'ptr'")
        when = str(spec.get("when", "enter")).strip().lower()
        if when not in {"enter", "leave"}:
            raise BridgeError("invalid_params", f"dump 'when' must be 'enter' or 'leave' (got {when!r})")
        encoding = str(spec.get("encoding", "hex")).strip().lower()
        if encoding not in {"hex", "utf8", "utf16", "ascii"}:
            raise BridgeError(
                "invalid_params",
                f"dump 'encoding' must be hex, utf8, utf16, or ascii (got {encoding!r})",
            )
        max_len = int(spec.get("max_len", DEFAULT_DUMP_MAX_LEN))
        if max_len < 1 or max_len > MAX_DUMP_LEN:
            raise BridgeError(
                "invalid_params",
                f"dump 'max_len' must be between 1 and {MAX_DUMP_LEN}",
            )
        length = spec.get("len")
        if encoding == "hex" and length is None:
            raise BridgeError("invalid_params", "hex dump requires 'len' (integer or arg/register name)")
        dumps.append(
            {
                "name": str(spec.get("name") or f"dump_{idx}"),
                "when": when,
                "ptr": ptr_expr.strip(),
                "len": length,
                "max_len": max_len,
                "encoding": encoding,
            }
        )

    label = str(
        hook.get("label")
        or (f"{module}!{symbol}" if module and symbol else None)
        or (f"{module}+{offset}" if module and offset is not None else None)
        or symbol
        or address
    )
    return {
        "label": label,
        "symbol": str(symbol) if symbol is not None else None,
        "address": str(address) if address is not None else None,
        "module": str(module) if module is not None else None,
        "offset": str(offset) if offset is not None else None,
        "arg_count": arg_count,
        "capture_context": bool(hook.get("capture_context", True)),
        "dumps": dumps,
    }


def _build_frida_agent_script(hooks: list[dict[str, Any]], *, spawn_mode: bool = False) -> str:
    """Build a Frida 17+ (and Frida 16 compatible) JS agent script from declarative hooks."""
    normalized: list[dict[str, Any]] = []
    for raw in hooks:
        item = _normalize_hook_spec(raw)
        if item is not None:
            normalized.append(item)

    config_json = json.dumps({"hooks": normalized, "spawnMode": bool(spawn_mode)})
    return f"""
(function() {{
    const CONFIG = {config_json};

    function findModuleCaseInsensitive(name) {{
        if (!name) return null;
        let mod = Process.findModuleByName(name);
        if (mod) return mod;
        const lower = String(name).toLowerCase();
        const mods = Process.enumerateModules();
        for (let i = 0; i < mods.length; i++) {{
            if (mods[i].name.toLowerCase() === lower) {{
                return mods[i];
            }}
        }}
        return null;
    }}

    function resolveFromModule(mod, symbolName) {{
        if (!mod || !symbolName) return null;
        if (typeof mod.findExportByName === "function") {{
            const exp = mod.findExportByName(symbolName);
            if (exp) return exp;
        }}
        if (typeof mod.findSymbolByName === "function") {{
            const sym = mod.findSymbolByName(symbolName);
            if (sym) return sym;
        }}
        return null;
    }}

    function resolveGlobalSymbol(symbolName) {{
        if (typeof Module.findGlobalExportByName === "function") {{
            const addr = Module.findGlobalExportByName(symbolName);
            if (addr) return addr;
        }} else if (typeof Module.findExportByName === "function") {{
            const addr = Module.findExportByName(null, symbolName);
            if (addr) return addr;
        }}
        const mods = Process.enumerateModules();
        for (let i = 0; i < mods.length; i++) {{
            const found = resolveFromModule(mods[i], symbolName);
            if (found) return found;
        }}
        return null;
    }}

    function resolveHookAddress(spec, loadedModule) {{
        if (spec.address) {{
            return ptr(spec.address);
        }}
        if (spec.module) {{
            let mod = loadedModule;
            if (mod && mod.name.toLowerCase() !== spec.module.toLowerCase()) {{
                return null;
            }}
            if (!mod) {{
                mod = findModuleCaseInsensitive(spec.module);
            }}
            if (!mod) return null;
            if (spec.offset !== null && spec.offset !== undefined) {{
                return mod.base.add(ptr(spec.offset));
            }}
            return resolveFromModule(mod, spec.symbol);
        }}
        if (spec.symbol) {{
            if (loadedModule) {{
                return resolveFromModule(loadedModule, spec.symbol);
            }}
            return resolveGlobalSymbol(spec.symbol);
        }}
        return null;
    }}

    function captureRegisters(ctx) {{
        if (!ctx) return null;
        const out = {{}};
        const candidates = [
            "pc", "sp",
            "eax", "ebx", "ecx", "edx", "esi", "edi", "ebp",
            "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "r8", "r9", "r10", "r11",
            "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "fp", "lr"
        ];
        for (let i = 0; i < candidates.length; i++) {{
            const key = candidates[i];
            if (ctx[key] !== undefined && ctx[key] !== null) {{
                out[key] = ctx[key].toString();
            }}
        }}
        return out;
    }}

    function resolveValue(expr, args, ctx, retval, enterArgs, enterCtx) {{
        if (typeof expr === "number") {{
            return ptr(expr);
        }}
        const text = String(expr).trim();
        if (text === "retval") {{
            return retval !== undefined && retval !== null ? retval : null;
        }}
        const enterArgMatch = /^enter_arg(\\d+)$/.exec(text);
        if (enterArgMatch && enterArgs) {{
            const idx = parseInt(enterArgMatch[1], 10);
            return idx < enterArgs.length ? enterArgs[idx] : null;
        }}
        const enterRegMatch = /^enter_([a-zA-Z0-9]+)$/.exec(text);
        if (enterRegMatch && enterCtx && enterCtx[enterRegMatch[1]] !== undefined) {{
            return enterCtx[enterRegMatch[1]];
        }}
        const argMatch = /^arg(\\d+)$/.exec(text);
        if (argMatch && args) {{
            const idx = parseInt(argMatch[1], 10);
            return args[idx];
        }}
        if (ctx && ctx[text] !== undefined && ctx[text] !== null) {{
            return ctx[text];
        }}
        if (enterCtx && enterCtx[text] !== undefined && enterCtx[text] !== null) {{
            return enterCtx[text];
        }}
        if (/^0x[0-9a-fA-F]+$/.test(text) || /^\\d+$/.test(text)) {{
            return ptr(text);
        }}
        return null;
    }}

    function bytesToHex(buf) {{
        const view = new Uint8Array(buf);
        const parts = new Array(view.length);
        for (let i = 0; i < view.length; i++) {{
            parts[i] = view[i].toString(16).padStart(2, "0");
        }}
        return parts.join("");
    }}

    function performDump(dumpSpec, args, ctx, retval, enterArgs, enterCtx) {{
        try {{
            const address = resolveValue(dumpSpec.ptr, args, ctx, retval, enterArgs, enterCtx);
            if (!address || address.isNull()) {{
                return {{ ptr: address ? address.toString() : null, error: "null_pointer" }};
            }}
            let resolvedLen = null;
            if (dumpSpec.len !== null && dumpSpec.len !== undefined) {{
                if (typeof dumpSpec.len === "number") {{
                    resolvedLen = dumpSpec.len;
                }} else {{
                    const lenPtr = resolveValue(dumpSpec.len, args, ctx, retval, enterArgs, enterCtx);
                    if (!lenPtr) {{
                        return {{ ptr: address.toString(), error: "unresolved_length" }};
                    }}
                    resolvedLen = lenPtr.toUInt32 ? lenPtr.toUInt32() : parseInt(lenPtr.toString(), 16);
                }}
                if (!(resolvedLen >= 0)) {{
                    return {{ ptr: address.toString(), error: "invalid_length" }};
                }}
                const truncated = resolvedLen > dumpSpec.max_len;
                const readLen = Math.min(resolvedLen, dumpSpec.max_len);
                if (dumpSpec.encoding === "hex") {{
                    const raw = readLen > 0 ? address.readByteArray(readLen) : new ArrayBuffer(0);
                    return {{
                        ptr: address.toString(),
                        length: readLen,
                        requested_length: resolvedLen,
                        truncated: truncated,
                        encoding: "hex",
                        hex: raw ? bytesToHex(raw) : ""
                    }};
                }}
                if (dumpSpec.encoding === "utf8") {{
                    return {{
                        ptr: address.toString(),
                        length: readLen,
                        truncated: truncated,
                        encoding: "utf8",
                        text: readLen > 0 ? address.readUtf8String(readLen) : ""
                    }};
                }}
                if (dumpSpec.encoding === "utf16") {{
                    return {{
                        ptr: address.toString(),
                        length: readLen,
                        truncated: truncated,
                        encoding: "utf16",
                        text: readLen > 0 ? address.readUtf16String(readLen) : ""
                    }};
                }}
                return {{
                    ptr: address.toString(),
                    length: readLen,
                    truncated: truncated,
                    encoding: "ascii",
                    text: readLen > 0 ? address.readCString(readLen) : ""
                }};
            }}
            if (dumpSpec.encoding === "utf8") {{
                const s = address.readUtf8String();
                return {{ ptr: address.toString(), encoding: "utf8", text: s ? s.slice(0, dumpSpec.max_len) : "" }};
            }}
            if (dumpSpec.encoding === "utf16") {{
                const s = address.readUtf16String();
                return {{ ptr: address.toString(), encoding: "utf16", text: s ? s.slice(0, dumpSpec.max_len) : "" }};
            }}
            const s = address.readCString();
            return {{ ptr: address.toString(), encoding: "ascii", text: s ? s.slice(0, dumpSpec.max_len) : "" }};
        }} catch (err) {{
            return {{ error: String(err) }};
        }}
    }}

    function attachHook(spec, addr) {{
        const enterDumps = spec.dumps.filter(function(d) {{ return d.when === "enter"; }});
        const leaveDumps = spec.dumps.filter(function(d) {{ return d.when === "leave"; }});
        const needEnterStash = leaveDumps.length > 0;
        const maxArgIdx = Math.max(spec.arg_count, needEnterStash ? 8 : 0);

        Interceptor.attach(addr, {{
            onEnter: function(args) {{
                const capturedArgs = [];
                for (let i = 0; i < spec.arg_count; i++) {{
                    capturedArgs.push(args[i].toString());
                }}
                if (needEnterStash) {{
                    const stashed = [];
                    for (let i = 0; i < maxArgIdx; i++) {{
                        stashed.push(args[i]);
                    }}
                    this._recastEnterArgs = stashed;
                    this._recastEnterCtx = Object.assign({{}}, this.context);
                }}
                const payload = {{
                    symbol: spec.label,
                    event: "enter",
                    address: addr.toString(),
                    args: capturedArgs
                }};
                if (spec.capture_context) {{
                    payload.context = captureRegisters(this.context);
                }}
                if (enterDumps.length > 0) {{
                    const dumpsOut = {{}};
                    for (let i = 0; i < enterDumps.length; i++) {{
                        const d = enterDumps[i];
                        dumpsOut[d.name] = performDump(d, args, this.context, null, null, null);
                    }}
                    payload.dumps = dumpsOut;
                }}
                send(payload);
            }},
            onLeave: function(retval) {{
                const payload = {{
                    symbol: spec.label,
                    event: "leave",
                    address: addr.toString(),
                    retval: retval.toString()
                }};
                if (spec.capture_context) {{
                    payload.context = captureRegisters(this.context);
                }}
                if (leaveDumps.length > 0) {{
                    const dumpsOut = {{}};
                    for (let i = 0; i < leaveDumps.length; i++) {{
                        const d = leaveDumps[i];
                        dumpsOut[d.name] = performDump(
                            d,
                            this._recastEnterArgs || null,
                            this.context,
                            retval,
                            this._recastEnterArgs || null,
                            this._recastEnterCtx || null
                        );
                    }}
                    payload.dumps = dumpsOut;
                }}
                send(payload);
            }}
        }});
        send({{
            symbol: spec.label,
            event: "hook_attached",
            address: addr.toString(),
            module: spec.module || null
        }});
    }}

    const pending = [];
    for (let i = 0; i < CONFIG.hooks.length; i++) {{
        const spec = CONFIG.hooks[i];
        const addr = resolveHookAddress(spec, null);
        if (addr) {{
            attachHook(spec, addr);
        }} else {{
            pending.push(spec);
            send({{
                symbol: spec.label,
                event: "hook_pending",
                module: spec.module || null
            }});
        }}
    }}

    if (pending.length > 0 && typeof Process.attachModuleObserver === "function") {{
        const observer = Process.attachModuleObserver({{
            onAdded: function(mod) {{
                for (let i = pending.length - 1; i >= 0; i--) {{
                    const spec = pending[i];
                    const addr = resolveHookAddress(spec, mod);
                    if (addr) {{
                        pending.splice(i, 1);
                        attachHook(spec, addr);
                    }}
                }}
                if (pending.length === 0) {{
                    observer.detach();
                }}
            }}
        }});
    }}
}})();
"""


def _resolve_agent_script(params: dict[str, Any], hooks: list[dict[str, Any]], spawn_mode: bool) -> str:
    inline_script = params.get("script")
    script_path = params.get("script_path")
    if inline_script is not None and script_path is not None:
        raise BridgeError("invalid_params", "pass either 'script' or 'script_path', not both")
    if inline_script is not None:
        if not isinstance(inline_script, str) or not inline_script.strip():
            raise BridgeError("invalid_params", "'script' must be a non-empty string")
        return inline_script
    if script_path is not None:
        if not isinstance(script_path, str) or not script_path.strip():
            raise BridgeError("invalid_params", "'script_path' must be a non-empty string")
        path = Path(script_path)
        if not path.is_file():
            raise BridgeError("invalid_params", f"frida script_path not found: {path}")
        return path.read_text(encoding="utf-8")
    return _build_frida_agent_script(hooks, spawn_mode=spawn_mode)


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

    hooks = list(params.get("hooks") or [])
    spawn_mode = bool(params.get("spawn", False))
    agent_source = _resolve_agent_script(params, hooks, spawn_mode)

    device = frida.get_local_device()
    spawned_pid: int | None = None
    output_handler = None
    if spawn_mode:
        argv = [str(target), *[str(a) for a in (params.get("args") or [])]]
        # Isolate target stdio from the bridge's own JSON stdout pipe so console
        # targets never corrupt run_stdin_bridge output.
        spawned_pid = device.spawn(argv, stdio="pipe")

        def _on_output(pid: int, fd: int, data: bytes) -> None:
            if pid == spawned_pid and data:
                emit(
                    {
                        "event": "stdio",
                        "fd": fd,
                        "text": data[:MAX_DUMP_LEN].decode("utf-8", errors="replace"),
                    }
                )

        output_handler = _on_output
        try:
            device.on("output", output_handler)
        except Exception:
            output_handler = None
        session = device.attach(spawned_pid)
    else:
        session = device.attach(int(target) if isinstance(target, int) else str(target))

    script = session.create_script(agent_source)

    def _on_message(message: dict[str, Any], data: Any) -> None:
        msg_type = message.get("type")
        if msg_type == "send":
            payload = message.get("payload")
            event = dict(payload) if isinstance(payload, dict) else {"event": "send", "payload": payload}
            if isinstance(data, (bytes, bytearray)) and len(data) > 0:
                event["data_len"] = len(data)
                event["data_hex"] = bytes(data[:MAX_DUMP_LEN]).hex()
            emit(event)
        elif msg_type == "error":
            emit(
                {
                    "event": "script_error",
                    "description": str(message.get("description") or "frida script error"),
                    "stack": message.get("stack"),
                    "line": message.get("lineNumber"),
                }
            )

    script.on("message", _on_message)
    script.load()
    try:
        if spawned_pid is not None:
            device.resume(spawned_pid)
        while not stop_event.is_set():
            stop_event.wait(0.05)
    finally:
        if output_handler is not None:
            try:
                device.off("output", output_handler)
            except Exception:
                pass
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

    script_errors = sum(1 for ev in events_snapshot if ev.get("event") == "script_error")
    trace_doc = {
        "target": target,
        "hooks": hooks,
        "timeout_secs": timeout_secs,
        "timed_out": timed_out,
        "event_count": len(events_snapshot),
        "script_error_count": script_errors,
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
            "script_error_count": script_errors,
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
