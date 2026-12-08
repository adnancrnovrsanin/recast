"""Playwright/CDP and lightweight stdlib HTTP page inspection bridge for Recast web Targets."""

from __future__ import annotations

import http.cookiejar
import json
import urllib.error
import urllib.request
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from recast_bridges.common import BridgeError, run_stdin_bridge, safe_label, save_vault_artifact

DEFAULT_TIMEOUT_SECS = 30.0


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

    timeout_secs = float(params.get("timeout_secs", DEFAULT_TIMEOUT_SECS))
    if timeout_secs <= 0:
        raise BridgeError("invalid_params", "'timeout_secs' must be > 0")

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

    artifacts = [
        save_vault_artifact(
            vault_root,
            "web_dom",
            f"{stem}-dom.html",
            captured["html_bytes"],
            "dom_snapshot",
        ),
        save_vault_artifact(
            vault_root,
            "web_ax",
            f"{stem}-ax.json",
            json.dumps(captured["ax_tree"], indent=2).encode("utf-8"),
            "ax_tree",
        ),
    ]
    if captured["screenshot_bytes"] is not None:
        artifacts.append(
            save_vault_artifact(
                vault_root,
                "screenshots",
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
                "web_storage",
                f"{stem}-storage.json",
                json.dumps(storage_doc, indent=2).encode("utf-8"),
                "web_storage",
            )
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


def handle_action(action: str, params: dict[str, Any], vault_dir: Path) -> dict[str, Any]:
    if action in {"inspect", "inspect_page", "web_cdp"}:
        return inspect_page(params, vault_dir)
    raise BridgeError("unknown_action", f"unsupported web_cdp action: {action}")


if __name__ == "__main__":
    run_stdin_bridge(handle_action)
