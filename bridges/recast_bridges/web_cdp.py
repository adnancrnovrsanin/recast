"""Playwright/CDP and lightweight stdlib HTTP page inspection bridge for Recast web and Electron Targets."""

from __future__ import annotations

import html
import http.cookiejar
import json
import os
import signal
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from recast_bridges.common import BridgeError, run_stdin_bridge, safe_label, save_vault_artifact

DEFAULT_TIMEOUT_SECS = 30.0
DEFAULT_STARTUP_TIMEOUT_SECS = 15.0


class _HtmlSnapshotParser(HTMLParser):
    """Extract page title and a lightweight semantic accessibility tree from HTML."""

    _VOID_TAGS = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"}
    _ROLE_MAP = {
        "a": "link",
        "aside": "complementary",
        "button": "button",
        "footer": "contentinfo",
        "form": "form",
        "h1": "heading",
        "h2": "heading",
        "h3": "heading",
        "h4": "heading",
        "h5": "heading",
        "h6": "heading",
        "header": "banner",
        "input": "textbox",
        "li": "listitem",
        "main": "main",
        "nav": "navigation",
        "ol": "list",
        "section": "region",
        "select": "combobox",
        "textarea": "textbox",
        "ul": "list",
    }

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.title: str = ""
        self._in_title = False
        self._stack: list[dict[str, Any]] = [
            {"role": "WebArea", "name": "", "children": []}
        ]
        self._pushed_tags: list[str | None] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_lower = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if tag_lower == "title":
            self._in_title = True
            return

        role = attr_map.get("role") or self._ROLE_MAP.get(tag_lower)
        if role is None:
            if tag_lower not in self._VOID_TAGS:
                self._pushed_tags.append(None)
            return

        if tag_lower == "input":
            input_type = attr_map.get("type", "text").lower()
            if input_type in {"submit", "button", "reset"}:
                role = "button"
            elif input_type == "checkbox":
                role = "checkbox"
            elif input_type == "radio":
                role = "radio"

        name = (
            attr_map.get("aria-label")
            or attr_map.get("title")
            or attr_map.get("alt")
            or attr_map.get("value")
            or attr_map.get("name")
            or ""
        )
        node: dict[str, Any] = {"role": role, "name": name, "children": []}
        if tag_lower in {"h1", "h2", "h3", "h4", "h5", "h6"}:
            node["level"] = int(tag_lower[1])
        self._stack[-1]["children"].append(node)
        if tag_lower not in self._VOID_TAGS:
            self._stack.append(node)
            self._pushed_tags.append(tag_lower)

    def handle_endtag(self, tag: str) -> None:
        tag_lower = tag.lower()
        if tag_lower == "title":
            self._in_title = False
            return
        if self._pushed_tags:
            pushed = self._pushed_tags.pop()
            if pushed is not None and len(self._stack) > 1:
                self._stack.pop()

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title += data
            return
        text = " ".join(data.split())
        if text and len(self._stack) > 1 and not self._stack[-1]["name"]:
            self._stack[-1]["name"] = text

    def build_tree(self) -> dict[str, Any]:
        root = self._stack[0]
        root["name"] = self.title.strip()
        return root


def _validate_url(raw_url: Any) -> str:
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise BridgeError("invalid_params", "web_cdp requires a non-empty 'url'")
    parsed = urlsplit(raw_url.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise BridgeError("invalid_params", f"invalid http(s) url: {raw_url!r}")
    return raw_url.strip()


def _extract_charset(content_type: str | None) -> str:
    if not content_type:
        return "utf-8"
    for part in content_type.split(";"):
        part = part.strip()
        if part.lower().startswith("charset="):
            return part.split("=", 1)[1].strip().strip('"') or "utf-8"
    return "utf-8"


def _capture_http(url: str, timeout_secs: float, capture_storage: bool) -> dict[str, Any]:
    cookie_jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPCookieProcessor(cookie_jar),
    )
    req = urllib.request.Request(url, headers={"User-Agent": "Recast-WebCDP/0.1"})
    try:
        with opener.open(req, timeout=timeout_secs) as resp:
            status_code = int(resp.getcode() or 200)
            final_url = str(resp.geturl() or url)
            html_bytes = resp.read()
            charset = _extract_charset(resp.headers.get("Content-Type"))
    except urllib.error.HTTPError as exc:
        status_code = int(exc.code)
        final_url = str(exc.geturl() or url)
        html_bytes = exc.read()
        charset = _extract_charset(exc.headers.get("Content-Type") if exc.headers else None)
    except urllib.error.URLError as exc:
        raise BridgeError("navigation_failed", f"failed to fetch {url}: {exc.reason}") from exc

    html_text = html_bytes.decode(charset, errors="replace")
    parser = _HtmlSnapshotParser()
    parser.feed(html_text)
    parser.close()

    cookies = (
        [
            {
                "name": cookie.name,
                "value": cookie.value,
                "domain": cookie.domain,
                "path": cookie.path,
                "secure": bool(cookie.secure),
            }
            for cookie in cookie_jar
        ]
        if capture_storage
        else []
    )
    return {
        "final_url": final_url,
        "status_code": status_code,
        "title": parser.title.strip(),
        "html_bytes": html_bytes,
        "ax_tree": parser.build_tree(),
        "screenshot_bytes": None,
        "cookies": cookies,
        "local_storage": {},
    }


def _extract_playwright_ax_tree(page: Any) -> Any:
    accessibility = getattr(page, "accessibility", None)
    if accessibility is not None and hasattr(accessibility, "snapshot"):
        snap = accessibility.snapshot()
        if snap is not None:
            return snap
    try:
        body = page.locator("body")
        if hasattr(body, "aria_snapshot"):
            return {"role": "WebArea", "aria_snapshot": body.aria_snapshot()}
    except Exception:
        pass
    return page.evaluate(
        "() => ({ role: 'WebArea', name: document.title || '', text_length: (document.body && document.body.innerText || '').length })"
    )


def _capture_playwright(
    url: str,
    params: dict[str, Any],
    timeout_secs: float,
    capture_storage: bool,
) -> dict[str, Any]:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:
        raise BridgeError(
            "missing_dependency",
            "playwright is required for live web_cdp inspection; install with pip install playwright",
        ) from exc

    headless = bool(params.get("headless", True))
    wait_until = str(params.get("wait_until", "load"))
    full_page = bool(params.get("full_page", False))
    timeout_ms = int(timeout_secs * 1000)

    viewport = params.get("viewport")
    context_kwargs: dict[str, Any] = {}
    if isinstance(viewport, dict) and "width" in viewport and "height" in viewport:
        context_kwargs["viewport"] = {
            "width": int(viewport["width"]),
            "height": int(viewport["height"]),
        }

    with sync_playwright() as pw:
        try:
            browser = pw.chromium.launch(headless=headless)
        except BridgeError:
            raise
        except Exception as exc:
            msg = str(exc)
            lower = msg.lower()
            if any(
                needle in lower
                for needle in (
                    "executable doesn't exist",
                    "playwright install",
                    "browser has not been found",
                    "failed to launch",
                )
            ):
                raise BridgeError(
                    "missing_dependency",
                    f"playwright chromium browser is unavailable; run 'python -m playwright install chromium': {msg}",
                ) from exc
            raise BridgeError("navigation_failed", f"playwright launch failed: {msg}") from exc
        try:
            context = browser.new_context(**context_kwargs)
            page = context.new_page()
            resp = page.goto(url, wait_until=wait_until, timeout=timeout_ms)
            status_code = int(resp.status) if resp is not None else 0
            final_url = str(page.url or url)
            title = str(page.title() or "")
            html_bytes = page.content().encode("utf-8")
            ax_tree = _extract_playwright_ax_tree(page)
            screenshot_bytes = page.screenshot(full_page=full_page)
            cookies = context.cookies() if capture_storage else []
            local_storage = (
                page.evaluate("() => Object.assign({}, window.localStorage)")
                if capture_storage
                else {}
            )
        except BridgeError:
            raise
        except Exception as exc:
            raise BridgeError("navigation_failed", f"playwright navigation failed: {exc}") from exc
        finally:
            browser.close()

    return {
        "final_url": final_url,
        "status_code": status_code,
        "title": title,
        "html_bytes": html_bytes,
        "ax_tree": ax_tree,
        "screenshot_bytes": screenshot_bytes,
        "cookies": cookies,
        "local_storage": local_storage if isinstance(local_storage, dict) else {},
    }


def _parse_positive_float(params: dict[str, Any], key: str, default: float) -> float:
    raw = params.get(key)
    if raw is None:
        return default
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise BridgeError("invalid_params", f"'{key}' must be a positive number")
    val = float(raw)
    if val <= 0:
        raise BridgeError("invalid_params", f"'{key}' must be > 0")
    return val


def _save_capture_artifacts(
    vault_root: Path,
    stem: str,
    captured: dict[str, Any],
    capture_storage: bool,
    *,
    subdirs: dict[str, str],
) -> list[dict[str, Any]]:
    artifacts = [
        save_vault_artifact(
            vault_root,
            subdirs["dom"],
            f"{stem}-dom.html",
            captured["html_bytes"],
            "dom_snapshot",
        ),
        save_vault_artifact(
            vault_root,
            subdirs["ax"],
            f"{stem}-ax.json",
            json.dumps(captured["ax_tree"], indent=2).encode("utf-8"),
            "ax_tree",
        ),
    ]
    if captured["screenshot_bytes"] is not None:
        artifacts.append(
            save_vault_artifact(
                vault_root,
                subdirs["screenshot"],
                f"{stem}-viewport.png",
                captured["screenshot_bytes"],
                "screenshot",
            )
        )
    if capture_storage:
        storage_doc = {
            "url": captured["final_url"],
            "cookies": captured["cookies"],
            "local_storage": captured["local_storage"],
        }
        artifacts.append(
            save_vault_artifact(
                vault_root,
                subdirs["storage"],
                f"{stem}-storage.json",
                json.dumps(storage_doc, indent=2).encode("utf-8"),
                "web_storage",
            )
        )
    return artifacts


def inspect_page(
    params: dict[str, Any],
    vault_dir: Path,
    backend: str | None = None,
) -> dict[str, Any]:
    """Capture DOM HTML, accessibility tree, screenshot, and storage into the Vault."""
    url = _validate_url(params.get("url"))
    selected_backend = backend if backend is not None else params.get("backend", "auto")
    if selected_backend not in {"auto", "playwright", "http"}:
        raise BridgeError("invalid_params", f"unsupported web_cdp backend: {selected_backend!r}")

    timeout_secs = _parse_positive_float(params, "timeout_secs", DEFAULT_TIMEOUT_SECS)
    capture_storage = bool(params.get("capture_storage", True))
    if selected_backend == "http":
        used_backend = "http"
        captured = _capture_http(url, timeout_secs, capture_storage)
    elif selected_backend == "playwright":
        used_backend = "playwright"
        captured = _capture_playwright(url, params, timeout_secs, capture_storage)
    else:
        try:
            captured = _capture_playwright(url, params, timeout_secs, capture_storage)
            used_backend = "playwright"
        except BridgeError as exc:
            if exc.error_code != "missing_dependency":
                raise
            used_backend = "http"
            captured = _capture_http(url, timeout_secs, capture_storage)

    parsed_final = urlsplit(captured["final_url"])
    stem = safe_label(f"{parsed_final.netloc}_{parsed_final.path or 'root'}", "page")
    vault_root = Path(vault_dir)
    artifacts = _save_capture_artifacts(
        vault_root,
        stem,
        captured,
        capture_storage,
        subdirs={
            "dom": "web_dom",
            "ax": "web_ax",
            "screenshot": "screenshots",
            "storage": "web_storage",
        },
    )

    return {
        "summary": {
            "url": captured["final_url"],
            "status_code": captured["status_code"],
            "title": captured["title"],
            "backend": used_backend,
            "cookie_count": len(captured["cookies"]),
            "local_storage_keys": sorted(captured["local_storage"].keys()),
            "artifact_count": len(artifacts),
        },
        "vault_artifacts": artifacts,
    }


def _fetch_cdp_json(
    opener: urllib.request.OpenerDirector,
    url: str,
    timeout_secs: float,
    *,
    allow_404: bool = False,
) -> Any:
    req = urllib.request.Request(url, headers={"User-Agent": "Recast-WebCDP/0.1"})
    try:
        with opener.open(req, timeout=timeout_secs) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        if allow_404 and exc.code == 404:
            return None
        raise BridgeError("navigation_failed", f"CDP endpoint {url} returned HTTP {exc.code}") from exc
    except (urllib.error.URLError, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        raise BridgeError("navigation_failed", f"failed to reach CDP endpoint {url}: {reason}") from exc

    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise BridgeError("navigation_failed", f"invalid JSON from CDP endpoint {url}: {exc}") from exc


def _pick_cdp_page_target(targets: list[Any]) -> dict[str, Any]:
    dict_targets = [t for t in targets if isinstance(t, dict)]
    for target in dict_targets:
        if target.get("type") == "page":
            return target
    if dict_targets:
        return dict_targets[0]
    raise BridgeError("navigation_failed", "no Electron page targets returned by CDP /json/list")


def _capture_electron_http(
    http_base: str,
    timeout_secs: float,
    capture_storage: bool,
) -> dict[str, Any]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    version_info = _fetch_cdp_json(
        opener,
        f"{http_base}/json/version",
        timeout_secs,
        allow_404=True,
    )
    if version_info is not None and not isinstance(version_info, dict):
        version_info = {"raw": version_info}

    targets_raw = _fetch_cdp_json(opener, f"{http_base}/json/list", timeout_secs)
    if not isinstance(targets_raw, list):
        raise BridgeError("navigation_failed", "CDP /json/list did not return a JSON array")

    target = _pick_cdp_page_target(targets_raw)
    target_title = str(target.get("title") or "").strip()
    target_url = str(target.get("url") or "").strip()

    parsed_target = urlsplit(target_url) if target_url else None
    if parsed_target is not None and parsed_target.scheme in {"http", "https"} and parsed_target.netloc:
        captured = _capture_http(target_url, timeout_secs, capture_storage)
        if target_title:
            captured["title"] = target_title
    else:
        escaped_title = html.escape(target_title)
        html_bytes = (
            f"<!doctype html><html><head><title>{escaped_title}</title></head>"
            "<body></body></html>"
        ).encode("utf-8")
        captured = {
            "final_url": target_url or http_base,
            "status_code": 0,
            "title": target_title,
            "html_bytes": html_bytes,
            "ax_tree": {"role": "WebArea", "name": target_title, "children": []},
            "screenshot_bytes": None,
            "cookies": [],
            "local_storage": {},
        }

    captured["version_info"] = version_info or {}
    captured["targets"] = targets_raw
    return captured


def _pick_playwright_page(browser: Any) -> tuple[Any, Any]:
    pages: list[tuple[Any, Any]] = []
    for context in getattr(browser, "contexts", []):
        for page in getattr(context, "pages", []):
            pages.append((context, page))
    for context, page in pages:
        page_url = str(getattr(page, "url", "") or "")
        if not page_url.startswith("devtools://"):
            return context, page
    if pages:
        return pages[0]
    raise BridgeError("navigation_failed", "no Electron renderer pages found via connect_over_cdp")


def _capture_electron_playwright(
    cdp_url: str,
    http_base: str,
    params: dict[str, Any],
    timeout_secs: float,
    capture_storage: bool,
) -> dict[str, Any]:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:
        raise BridgeError(
            "missing_dependency",
            "playwright is required for live electron_cdp inspection; install with pip install playwright",
        ) from exc

    full_page = bool(params.get("full_page", False))
    timeout_ms = int(timeout_secs * 1000)

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    version_info: dict[str, Any] = {}
    targets: list[Any] = []
    try:
        fetched_ver = _fetch_cdp_json(opener, f"{http_base}/json/version", min(timeout_secs, 3.0), allow_404=True)
        if isinstance(fetched_ver, dict):
            version_info = fetched_ver
        fetched_targets = _fetch_cdp_json(opener, f"{http_base}/json/list", min(timeout_secs, 3.0), allow_404=True)
        if isinstance(fetched_targets, list):
            targets = fetched_targets
    except BridgeError:
        pass

    with sync_playwright() as pw:
        try:
            browser = pw.chromium.connect_over_cdp(cdp_url, timeout=timeout_ms)
        except BridgeError:
            raise
        except Exception as exc:
            msg = str(exc)
            lower = msg.lower()
            if any(
                needle in lower
                for needle in (
                    "executable doesn't exist",
                    "playwright install",
                    "browser has not been found",
                )
            ):
                raise BridgeError(
                    "missing_dependency",
                    f"playwright browser support is unavailable: {msg}",
                ) from exc
            raise BridgeError("navigation_failed", f"playwright connect_over_cdp failed: {msg}") from exc
        try:
            context, page = _pick_playwright_page(browser)
            final_url = str(page.url or cdp_url)
            title = str(page.title() or "")
            html_bytes = page.content().encode("utf-8")
            ax_tree = _extract_playwright_ax_tree(page)
            screenshot_bytes = page.screenshot(full_page=full_page)
            cookies = context.cookies() if capture_storage else []
            local_storage = (
                page.evaluate("() => Object.assign({}, window.localStorage)")
                if capture_storage
                else {}
            )
        except BridgeError:
            raise
        except Exception as exc:
            raise BridgeError("navigation_failed", f"electron_cdp capture failed: {exc}") from exc
        finally:
            browser.close()

    return {
        "final_url": final_url,
        "status_code": 200,
        "title": title,
        "html_bytes": html_bytes,
        "ax_tree": ax_tree,
        "screenshot_bytes": screenshot_bytes,
        "cookies": cookies,
        "local_storage": local_storage if isinstance(local_storage, dict) else {},
        "version_info": version_info,
        "targets": targets,
    }


def _allocate_ephemeral_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _terminate_process_tree(proc: subprocess.Popen[Any]) -> None:
    if proc.poll() is not None:
        try:
            proc.wait(timeout=1.0)
        except subprocess.TimeoutExpired:
            pass
        return

    if os.name == "nt":
        kwargs: dict[str, Any] = {"capture_output": True, "text": True, "check": False}
        if hasattr(subprocess, "CREATE_NO_WINDOW"):
            kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
        try:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                timeout=5.0,
                **kwargs,
            )
        except (OSError, subprocess.SubprocessError):
            pass
        if proc.poll() is None:
            try:
                proc.kill()
            except OSError:
                pass
        try:
            proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            pass
        return

    try:
        pgid = os.getpgid(proc.pid)
        os.killpg(pgid, signal.SIGTERM)
        try:
            proc.wait(timeout=2.0)
            return
        except subprocess.TimeoutExpired:
            os.killpg(pgid, signal.SIGKILL)
            proc.wait(timeout=5.0)
            return
    except (ProcessLookupError, PermissionError, OSError, subprocess.TimeoutExpired):
        pass

    if proc.poll() is None:
        try:
            proc.kill()
            proc.wait(timeout=5.0)
        except (OSError, subprocess.TimeoutExpired):
            pass


def _read_stderr_tail(stderr_file: Any) -> str:
    try:
        stderr_file.flush()
        stderr_file.seek(0)
        raw = stderr_file.read(4096)
        return raw.decode("utf-8", errors="replace").strip()
    except OSError:
        return ""


def _wait_for_cdp_ready(
    proc: subprocess.Popen[Any],
    http_base: str,
    startup_timeout_secs: float,
    stderr_file: Any,
) -> dict[str, Any]:
    deadline = time.monotonic() + startup_timeout_secs
    version_url = f"{http_base}/json/version"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    last_err: str | None = None

    while True:
        rc = proc.poll()
        if rc is not None:
            stderr_tail = _read_stderr_tail(stderr_file)
            suffix = f": {stderr_tail}" if stderr_tail else ""
            raise BridgeError(
                "launch_failed",
                f"Electron target exited prematurely with code {rc}{suffix}",
            )

        try:
            remaining = max(0.2, min(1.0, deadline - time.monotonic()))
            req = urllib.request.Request(version_url, headers={"User-Agent": "Recast-WebCDP/0.1"})
            with opener.open(req, timeout=remaining) as resp:
                if int(resp.getcode() or 200) == 200:
                    data = json.loads(resp.read().decode("utf-8", errors="replace"))
                    if isinstance(data, dict):
                        return data
        except (urllib.error.URLError, json.JSONDecodeError, OSError, ValueError) as exc:
            last_err = str(exc)

        if time.monotonic() >= deadline:
            raise BridgeError(
                "launch_failed",
                f"Electron CDP endpoint {version_url} did not become ready within {startup_timeout_secs}s"
                + (f" ({last_err})" if last_err else ""),
            )
        time.sleep(0.05)


def _capture_electron_with_backend(
    selected_backend: str,
    cdp_url: str,
    http_base: str,
    params: dict[str, Any],
    timeout_secs: float,
    capture_storage: bool,
) -> tuple[str, dict[str, Any]]:
    if selected_backend == "http":
        return "http", _capture_electron_http(http_base, timeout_secs, capture_storage)
    if selected_backend == "playwright":
        return "playwright", _capture_electron_playwright(
            cdp_url, http_base, params, timeout_secs, capture_storage
        )
    try:
        return "playwright", _capture_electron_playwright(
            cdp_url, http_base, params, timeout_secs, capture_storage
        )
    except BridgeError as exc:
        if exc.error_code != "missing_dependency":
            raise
        return "http", _capture_electron_http(http_base, timeout_secs, capture_storage)


def _resolve_electron_attach_endpoint(params: dict[str, Any]) -> tuple[str, str, int | None]:
    raw_url = params.get("cdp_url")
    raw_port = params.get("cdp_port")

    if raw_url is not None and str(raw_url).strip():
        if not isinstance(raw_url, str):
            raise BridgeError("invalid_params", "'cdp_url' must be a string")
        cleaned = raw_url.strip().rstrip("/")
        parsed = urlsplit(cleaned)
        if parsed.scheme not in {"http", "https", "ws", "wss"} or not parsed.netloc:
            raise BridgeError("invalid_params", f"invalid Electron CDP URL: {raw_url!r}")
        if parsed.scheme in {"ws", "wss"}:
            http_scheme = "https" if parsed.scheme == "wss" else "http"
            http_base = f"{http_scheme}://{parsed.netloc}"
        else:
            http_base = cleaned
        return cleaned, http_base, parsed.port

    if raw_port is not None:
        if isinstance(raw_port, bool) or not isinstance(raw_port, int) or not (1 <= raw_port <= 65535):
            raise BridgeError("invalid_params", "'cdp_port' must be an integer between 1 and 65535")
        host = params.get("cdp_host", "127.0.0.1")
        if not isinstance(host, str) or not host.strip() or any(c in host for c in "/\\ \t\r\n"):
            raise BridgeError("invalid_params", "'cdp_host' must be a valid hostname")
        base = f"http://{host.strip()}:{raw_port}"
        return base, base, raw_port

    raise BridgeError("invalid_params", "electron_cdp attach requires 'cdp_url' or 'cdp_port'")


def inspect_electron_cdp(params: dict[str, Any], vault_dir: Path) -> dict[str, Any]:
    """Attach to or launch an Electron Target with CDP and capture DOM, AX tree, screenshot, and storage."""
    selected_backend = params.get("backend", "auto")
    if selected_backend not in {"auto", "playwright", "http"}:
        raise BridgeError("invalid_params", f"unsupported electron_cdp backend: {selected_backend!r}")

    timeout_secs = _parse_positive_float(params, "timeout_secs", DEFAULT_TIMEOUT_SECS)
    startup_timeout_secs = _parse_positive_float(
        params, "startup_timeout_secs", DEFAULT_STARTUP_TIMEOUT_SECS
    )

    launch_raw = params.get("launch", False)
    if not isinstance(launch_raw, bool):
        raise BridgeError("invalid_params", "'launch' must be a boolean")
    capture_storage = bool(params.get("capture_storage", True))

    if launch_raw:
        executable = params.get("executable")
        if not isinstance(executable, str) or not executable.strip():
            raise BridgeError("invalid_params", "electron_cdp launch requires a non-empty 'executable'")
        extra_args = params.get("args", [])
        if not isinstance(extra_args, list) or not all(isinstance(a, str) for a in extra_args):
            raise BridgeError("invalid_params", "'args' must be a list of strings")

        mode = "launch"
        cdp_port: int | None = _allocate_ephemeral_port()
        cdp_url = f"http://127.0.0.1:{cdp_port}"
        http_base = cdp_url
        cmd = [executable.strip(), *extra_args, f"--remote-debugging-port={cdp_port}"]

        popen_kwargs: dict[str, Any] = {
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.DEVNULL,
        }
        if os.name == "nt":
            flags = subprocess.CREATE_NEW_PROCESS_GROUP
            if hasattr(subprocess, "CREATE_NO_WINDOW"):
                flags |= subprocess.CREATE_NO_WINDOW
            popen_kwargs["creationflags"] = flags
        else:
            popen_kwargs["start_new_session"] = True

        stderr_file = tempfile.TemporaryFile()
        proc: subprocess.Popen[Any] | None = None
        try:
            try:
                proc = subprocess.Popen(cmd, stderr=stderr_file, **popen_kwargs)
            except OSError as exc:
                raise BridgeError("launch_failed", f"failed to launch '{executable}': {exc}") from exc

            ready_version = _wait_for_cdp_ready(proc, http_base, startup_timeout_secs, stderr_file)
            used_backend, captured = _capture_electron_with_backend(
                selected_backend, cdp_url, http_base, params, timeout_secs, capture_storage
            )
            if not captured.get("version_info"):
                captured["version_info"] = ready_version
        finally:
            if proc is not None:
                _terminate_process_tree(proc)
            stderr_file.close()
    else:
        mode = "attach"
        cdp_url, http_base, cdp_port = _resolve_electron_attach_endpoint(params)
        used_backend, captured = _capture_electron_with_backend(
            selected_backend, cdp_url, http_base, params, timeout_secs, capture_storage
        )

    stem = safe_label(captured["title"] or f"electron_{cdp_port or 'cdp'}", "electron")
    vault_root = Path(vault_dir)

    cdp_meta = {
        "mode": mode,
        "cdp_url": cdp_url,
        "cdp_port": cdp_port,
        "version": captured.get("version_info", {}),
        "targets": captured.get("targets", []),
    }
    artifacts = [
        save_vault_artifact(
            vault_root,
            "electron",
            f"{stem}-cdp.json",
            json.dumps(cdp_meta, indent=2).encode("utf-8"),
            "electron_cdp",
        ),
        *_save_capture_artifacts(
            vault_root,
            stem,
            captured,
            capture_storage,
            subdirs={
                "dom": "electron",
                "ax": "electron",
                "screenshot": "electron",
                "storage": "electron",
            },
        ),
    ]

    return {
        "summary": {
            "mode": mode,
            "backend": used_backend,
            "cdp_url": cdp_url,
            "cdp_port": cdp_port,
            "url": captured["final_url"],
            "status_code": captured["status_code"],
            "title": captured["title"],
            "target_count": len(captured.get("targets", [])),
            "cookie_count": len(captured["cookies"]),
            "local_storage_keys": sorted(captured["local_storage"].keys()),
            "artifact_count": len(artifacts),
        },
        "vault_artifacts": artifacts,
    }


def _sync_playwright() -> Any:
    """The single lazy import seam for Playwright; returns the `sync_playwright()` context manager."""
    from playwright.sync_api import sync_playwright

    return sync_playwright()


DEFAULT_HAR_RECORD_TIMEOUT_SECS = 3600.0


def _launch_chromium(pw: Any, headless: bool) -> Any:
    try:
        return pw.chromium.launch(headless=headless)
    except BridgeError:
        raise
    except Exception as exc:
        msg = str(exc)
        lower = msg.lower()
        if any(
            needle in lower
            for needle in (
                "executable doesn't exist",
                "playwright install",
                "browser has not been found",
                "failed to launch",
            )
        ):
            raise BridgeError(
                "missing_dependency",
                f"playwright chromium browser is unavailable; run 'python -m playwright install chromium': {msg}",
            ) from exc
        raise BridgeError("navigation_failed", f"playwright launch failed: {msg}") from exc


def record_har_session(params: dict[str, Any], vault_dir: Path) -> dict[str, Any]:
    """Open `url` in Chromium with HAR recording and wait for the page to close or the timeout."""
    url = _validate_url(params.get("url"))
    timeout_secs = _parse_positive_float(params, "timeout_secs", DEFAULT_HAR_RECORD_TIMEOUT_SECS)
    headless = bool(params.get("headless", False))
    try:
        playwright_cm = _sync_playwright()
    except ImportError as exc:
        raise BridgeError(
            "missing_dependency",
            "playwright is required for har_record; install with pip install playwright",
        ) from exc

    timed_out = False
    with tempfile.TemporaryDirectory() as tmp_dir:
        har_path = Path(tmp_dir) / "session.har"
        with playwright_cm as pw:
            browser = _launch_chromium(pw, headless)
            try:
                context = browser.new_context(record_har_path=str(har_path), record_har_content="embed")
                try:
                    page = context.new_page()
                    page.goto(url)
                    page.wait_for_event("close", timeout=int(timeout_secs * 1000))
                except BridgeError:
                    raise
                except Exception as exc:
                    if type(exc).__name__ == "TimeoutError":
                        timed_out = True
                    elif "closed" not in str(exc).lower():
                        raise BridgeError("navigation_failed", f"har_record failed: {exc}") from exc
                finally:
                    try:
                        context.close()
                    except Exception:
                        pass
            finally:
                try:
                    browser.close()
                except Exception:
                    pass
        if not har_path.is_file():
            raise BridgeError("har_record_failed", "the browser session produced no HAR file")
        har_bytes = har_path.read_bytes()

    try:
        har_doc = json.loads(har_bytes.decode("utf-8"))
        entries = har_doc["log"]["entries"]
        if not isinstance(entries, list):
            raise TypeError("entries is not a list")
    except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError) as exc:
        raise BridgeError("invalid_har", f"recorded HAR is not a valid HAR document: {exc}") from exc

    artifact = save_vault_artifact(Path(vault_dir), "web_har", "session.har", har_bytes, "har_capture")
    return {
        "summary": {
            "har_vault_path": artifact["vault_path"],
            "entry_count": len(entries),
            "timed_out": timed_out,
        },
        "vault_artifacts": [artifact],
    }


def handle_action(action: str, params: dict[str, Any], vault_dir: Path) -> dict[str, Any]:
    if action in {"inspect", "inspect_page", "web_cdp"}:
        return inspect_page(params, vault_dir)
    if action == "har_record":
        return record_har_session(params, vault_dir)
    if action == "electron_cdp":
        return inspect_electron_cdp(params, vault_dir)
    raise BridgeError("unknown_action", f"unsupported web_cdp action: {action}")


if __name__ == "__main__":
    run_stdin_bridge(handle_action)
