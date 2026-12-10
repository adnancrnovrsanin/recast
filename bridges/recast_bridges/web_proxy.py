"""HAR contract parser and mitmproxy recording bridge for Recast web Targets."""

from __future__ import annotations

import base64
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
from collections import defaultdict
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qs, urlsplit

from recast_bridges.common import BridgeError, run_stdin_bridge, safe_label, save_vault_artifact

DEFAULT_RECORD_TIMEOUT_SECS = 15.0
MAX_SCHEMA_DEPTH = 6


def _infer_json_schema(value: Any, depth: int = 0) -> dict[str, Any]:
    if depth >= MAX_SCHEMA_DEPTH:
        return {"type": "any"}
    if value is None:
        return {"type": "null"}
    if isinstance(value, bool):
        return {"type": "boolean"}
    if isinstance(value, int):
        return {"type": "integer"}
    if isinstance(value, float):
        return {"type": "number"}
    if isinstance(value, str):
        return {"type": "string"}
    if isinstance(value, list):
        item_schema = _infer_json_schema(value[0], depth + 1) if value else {"type": "any"}
        return {"type": "array", "items": item_schema}
    if isinstance(value, dict):
        props = {
            str(key): _infer_json_schema(val, depth + 1)
            for key, val in sorted(value.items(), key=lambda item: str(item[0]))
        }
        return {"type": "object", "properties": props}
    return {"type": "string"}


def _decode_har_body(text: Any, encoding: str | None) -> Any:
    if not isinstance(text, str) or text == "":
        return None
    if encoding == "base64":
        try:
            raw = base64.b64decode(text).decode("utf-8", errors="replace")
        except Exception:
            return text
    else:
        raw = text
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return raw


def _collect_query_params(req: dict[str, Any], raw_query: str) -> dict[str, list[str]]:
    collected: dict[str, list[str]] = {}
    for key, vals in parse_qs(raw_query, keep_blank_values=True).items():
        collected[key] = list(vals)
    for item in req.get("queryString") or []:
        if isinstance(item, dict) and isinstance(item.get("name"), str):
            name = item["name"]
            val = str(item.get("value", ""))
            collected.setdefault(name, [])
            if val not in collected[name]:
                collected[name].append(val)
    return collected


def parse_har_to_contracts(har_doc: dict[str, Any], vault_dir: Path) -> dict[str, Any]:
    """Group HAR entries by (method, path) into HTTP contracts and golden fixtures in Vault."""
    if not isinstance(har_doc, dict) or not isinstance(har_doc.get("log"), dict):
        raise BridgeError("invalid_har", "HAR document must be a JSON object with a 'log' object")
    entries = har_doc["log"].get("entries")
    if not isinstance(entries, list):
        raise BridgeError("invalid_har", "HAR document 'log.entries' must be a list")

    grouped: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        req = entry.get("request") or {}
        resp = entry.get("response") or {}
        if not isinstance(req, dict) or not isinstance(resp, dict):
            continue
        method = str(req.get("method") or "GET").upper()
        parsed = urlsplit(str(req.get("url") or "/"))
        path = parsed.path or "/"
        grouped[(method, path)].append(entry)

    vault_root = Path(vault_dir)
    endpoints: list[dict[str, Any]] = []
    fixture_artifacts: list[dict[str, Any]] = []

    for method, path in sorted(grouped.keys()):
        group_entries = grouped[(method, path)]
        status_codes: set[int] = set()
        query_param_names: set[str] = set()
        req_mimes: set[str] = set()
        resp_mimes: set[str] = set()
        req_schema: dict[str, Any] | None = None
        resp_schema: dict[str, Any] | None = None
        samples: list[dict[str, Any]] = []

        for entry in group_entries:
            req = entry.get("request") or {}
            resp = entry.get("response") or {}
            parsed = urlsplit(str(req.get("url") or "/"))
            query_params = _collect_query_params(req, parsed.query)
            query_param_names.update(query_params.keys())

            post_data = req.get("postData") or {}
            if isinstance(post_data, dict):
                req_mime = post_data.get("mimeType")
                if isinstance(req_mime, str) and req_mime:
                    req_mimes.add(req_mime)
                req_body = _decode_har_body(post_data.get("text"), None)
            else:
                req_body = None
            if req_schema is None and isinstance(req_body, (dict, list)):
                req_schema = _infer_json_schema(req_body)

            status = int(resp.get("status", 0))
            if status > 0:
                status_codes.add(status)
            content = resp.get("content") or {}
            if isinstance(content, dict):
                resp_mime = content.get("mimeType")
                if isinstance(resp_mime, str) and resp_mime:
                    resp_mimes.add(resp_mime)
                resp_body = _decode_har_body(content.get("text"), content.get("encoding"))
            else:
                resp_body = None
            if resp_schema is None and isinstance(resp_body, (dict, list)):
                resp_schema = _infer_json_schema(resp_body)

            samples.append(
                {
                    "request": {
                        "method": method,
                        "path": path,
                        "query_params": query_params,
                        "body": req_body,
                    },
                    "response": {
                        "status": status,
                        "body": resp_body,
                    },
                }
            )

        fixture_doc = {"method": method, "path": path, "samples": samples}
        fixture_artifact = save_vault_artifact(
            vault_root,
            "web_fixtures",
            f"{safe_label(f'{method}_{path}', 'endpoint')}-golden.json",
            json.dumps(fixture_doc, indent=2).encode("utf-8"),
            "golden_fixture",
        )
        fixture_artifacts.append(fixture_artifact)

        endpoints.append(
            {
                "method": method,
                "path": path,
                "status_codes": sorted(status_codes),
                "query_params": sorted(query_param_names),
                "request_content_types": sorted(req_mimes),
                "response_content_types": sorted(resp_mimes),
                "request_schema": req_schema,
                "response_schema": resp_schema,
                "sample_count": len(samples),
                "golden_fixture_vault_path": fixture_artifact["vault_path"],
            }
        )

    contracts_artifact = save_vault_artifact(
        vault_root,
        "web_contracts",
        "http-contracts.json",
        json.dumps({"endpoints": endpoints}, indent=2).encode("utf-8"),
        "http_contracts",
    )

    return {
        "summary": {
            "entry_count": len(entries),
            "endpoint_count": len(endpoints),
            "golden_fixture_count": len(fixture_artifacts),
            "endpoints": endpoints,
        },
        "vault_artifacts": [contracts_artifact, *fixture_artifacts],
    }


def _default_mitmdump_runner(cmd: list[str], _har_path: Path, timeout_secs: float) -> bool:
    popen_kwargs: dict[str, Any] = {
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
    }
    if os.name == "nt":
        popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP

    proc = subprocess.Popen(cmd, **popen_kwargs)
    timed_out = False
    try:
        _, stderr = proc.communicate(timeout=timeout_secs)
    except subprocess.TimeoutExpired:
        timed_out = True
        graceful_sig = signal.CTRL_BREAK_EVENT if os.name == "nt" else signal.SIGINT
        try:
            proc.send_signal(graceful_sig)
            _, stderr = proc.communicate(timeout=3.0)
        except (OSError, ValueError, subprocess.TimeoutExpired):
            if proc.poll() is None:
                proc.terminate()
                try:
                    _, stderr = proc.communicate(timeout=3.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    _, stderr = proc.communicate()
            else:
                _, stderr = proc.communicate()

    if not timed_out and proc.returncode != 0:
        raise BridgeError(
            "proxy_capture_failed",
            f"mitmdump exited with code {proc.returncode}: {stderr.strip()}",
        )
    return timed_out


def _resolve_mitmdump_bin(mitmdump_bin: str) -> str | None:
    if mitmdump_bin == "mitmdump":
        exe_name = "mitmdump.exe" if os.name == "nt" else "mitmdump"
        sibling = Path(sys.executable).parent / exe_name
        if sibling.is_file():
            return str(sibling)
    return shutil.which(mitmdump_bin)


def _allocate_free_port(host: str) -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((host, 0))
        return int(sock.getsockname()[1])


def record_proxy_session(
    params: dict[str, Any],
    vault_dir: Path,
    runner: Callable[[list[str], Path, float], bool] | None = None,
) -> dict[str, Any]:
    """Run mitmdump under a hard timeout, archive the HAR in Vault, and emit HTTP contracts."""
    timeout_secs = float(params.get("timeout_secs", DEFAULT_RECORD_TIMEOUT_SECS))
    if timeout_secs <= 0:
        raise BridgeError("invalid_params", "'timeout_secs' must be > 0")

    listen_host = str(params.get("listen_host", "127.0.0.1"))
    listen_port = int(params.get("listen_port", 8080))
    if listen_port < 0 or listen_port > 65535:
        raise BridgeError("invalid_params", "'listen_port' must be between 0 and 65535")
    if listen_port == 0:
        listen_port = _allocate_free_port(listen_host)

    mode = str(params.get("mode") or "regular")
    if mode != "regular" and not mode.startswith("reverse:"):
        raise BridgeError("invalid_params", "'mode' must be 'regular' or 'reverse:<url>'")

    parse_contracts = bool(params.get("parse_contracts", True))

    mitmdump_bin = str(params.get("mitmdump_bin") or "mitmdump")
    resolved_mitmdump = _resolve_mitmdump_bin(mitmdump_bin)
    if runner is None:
        if resolved_mitmdump is None:
            raise BridgeError(
                "missing_dependency",
                f"{mitmdump_bin} is required for live web_proxy recording; install mitmproxy",
            )
        exec_bin = resolved_mitmdump
    else:
        exec_bin = resolved_mitmdump or mitmdump_bin

    vault_root = Path(vault_dir)
    with tempfile.TemporaryDirectory() as tmp_dir:
        har_path = Path(tmp_dir) / "session.har"
        # Schedule a clean in-process shutdown inside mitmdump so `hardump`
        # flushes reliably on Windows (where CTRL_BREAK_EVENT terminates
        # mitmdump with 0xC000013A before its `done` hook runs) and on Unix.
        addon_path = Path(tmp_dir) / "recast_autoshutdown.py"
        addon_path.write_text(
            "import asyncio\n"
            "from mitmproxy import ctx\n\n"
            "class _RecastAutoShutdown:\n"
            "    def running(self):\n"
            f"        asyncio.get_running_loop().call_later({timeout_secs!r}, ctx.master.shutdown)\n\n"
            "addons = [_RecastAutoShutdown()]\n",
            encoding="utf-8",
        )
        cmd = [
            exec_bin,
            "--listen-host",
            listen_host,
            "--listen-port",
            str(listen_port),
            "--set",
            f"hardump={har_path}",
            "-s",
            str(addon_path),
        ]
        if mode != "regular":
            cmd.extend(["--mode", mode])
        exec_runner = runner if runner is not None else _default_mitmdump_runner
        # Give the in-process addon time to flush and exit cleanly before the
        # outer process-kill safety net fires.
        runner_timeout = timeout_secs + 10.0 if runner is None else timeout_secs
        timed_out = bool(exec_runner(cmd, har_path, runner_timeout))
        if not har_path.is_file():
            raise BridgeError(
                "proxy_capture_failed",
                "mitmdump completed without producing a HAR capture file",
            )
        har_bytes = har_path.read_bytes()

    try:
        har_doc = json.loads(har_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BridgeError("invalid_har", f"captured HAR is not valid JSON: {exc}") from exc

    har_artifact = save_vault_artifact(
        vault_root,
        "web_har",
        "session.har",
        har_bytes,
        "har_capture",
    )
    if parse_contracts:
        parsed = parse_har_to_contracts(har_doc, vault_root)
        summary = dict(parsed["summary"])
        vault_artifacts = [*parsed["vault_artifacts"], har_artifact]
    else:
        if not isinstance(har_doc, dict) or not isinstance(har_doc.get("log"), dict):
            raise BridgeError("invalid_har", "HAR document must be a JSON object with a 'log' object")
        entries = har_doc["log"].get("entries")
        if not isinstance(entries, list):
            raise BridgeError("invalid_har", "HAR document 'log.entries' must be a list")
        summary = {"entry_count": len(entries)}
        vault_artifacts = [har_artifact]
    summary.update(
        {
            "listen_host": listen_host,
            "listen_port": listen_port,
            "timed_out": timed_out,
            "har_vault_path": har_artifact["vault_path"],
        }
    )
    return {
        "summary": summary,
        "vault_artifacts": vault_artifacts,
    }


def handle_action(action: str, params: dict[str, Any], vault_dir: Path) -> dict[str, Any]:
    if action == "parse_har":
        if "har_doc" in params:
            har_doc = params["har_doc"]
        elif "har_path" in params:
            har_path = Path(str(params["har_path"]))
            if not har_path.is_file():
                raise BridgeError("invalid_params", f"HAR file not found: {har_path}")
            try:
                har_doc = json.loads(har_path.read_text(encoding="utf-8"))
            except json.JSONDecodeError as exc:
                raise BridgeError("invalid_har", f"malformed HAR file: {exc}") from exc
        else:
            raise BridgeError("invalid_params", "parse_har requires 'har_doc' or 'har_path'")
        return parse_har_to_contracts(har_doc, vault_dir)

    if action in {"record", "record_proxy_session"}:
        return record_proxy_session(params, vault_dir)

    raise BridgeError("unknown_action", f"unsupported web_proxy action: {action}")


if __name__ == "__main__":
    run_stdin_bridge(handle_action)
