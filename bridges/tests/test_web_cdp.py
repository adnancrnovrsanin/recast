import json
import os
import sqlite3
import subprocess
import sys
import urllib.request
from pathlib import Path

import pytest

from recast_bridges import web_cdp
from recast_bridges.common import BridgeError
from recast_bridges.web_cdp import inspect_page


def _run_web_cdp_cli(payload: dict) -> tuple[int, dict]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1])
    proc = subprocess.run(
        [sys.executable, "-m", "recast_bridges.web_cdp"],
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    return proc.returncode, json.loads(proc.stdout)


def test_web_cdp_captures_local_http_sqlite_fixture_into_vault(tmp_path: Path):
    fdir = Path(__file__).resolve().parents[2] / "fixtures/local_http_sqlite"
    proc = subprocess.Popen(
        [
            sys.executable,
            str(fdir / "server.py"),
            "--db",
            str(tmp_path / "shop.sqlite"),
            "--seed",
            str(fdir / "seed.sql"),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        ready = proc.stdout.readline().strip()
        assert ready.startswith("READY http://127.0.0.1:")
        out = inspect_page(
            {"url": ready.split(" ", 1)[1], "capture_storage": True},
            tmp_path / ".recast/vault",
            backend="http",
        )
        assert out["summary"]["status_code"] == 200 and "Fixture Shop" in out["summary"]["title"]
        assert any(a["kind"] == "dom_snapshot" for a in out["vault_artifacts"])
        assert all((tmp_path / a["vault_path"]).is_file() for a in out["vault_artifacts"])
    finally:
        proc.terminate()
        proc.wait(timeout=5)


def test_web_cdp_cli_honors_params_backend_and_captures_cookies_and_ax_tree(tmp_path: Path):
    fdir = Path(__file__).resolve().parents[2] / "fixtures/local_http_sqlite"
    proc = subprocess.Popen(
        [
            sys.executable,
            str(fdir / "server.py"),
            "--db",
            str(tmp_path / "shop.sqlite"),
            "--seed",
            str(fdir / "seed.sql"),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        ready = proc.stdout.readline().strip()
        url = ready.split(" ", 1)[1]
        vault = tmp_path / ".recast/vault"

        code, res = _run_web_cdp_cli(
            {
                "action": "inspect",
                "params": {"url": url, "backend": "http", "capture_storage": True},
                "vault_dir": str(vault),
            }
        )
        assert code == 0 and res["ok"] is True
        assert res["summary"]["backend"] == "http"
        assert res["summary"]["cookie_count"] == 1
        kinds = {a["kind"] for a in res["vault_artifacts"]}
        assert {"dom_snapshot", "ax_tree", "web_storage"}.issubset(kinds)

        storage_art = next(a for a in res["vault_artifacts"] if a["kind"] == "web_storage")
        storage_doc = json.loads((tmp_path / storage_art["vault_path"]).read_text(encoding="utf-8"))
        assert storage_doc["cookies"][0]["name"] == "fixture_session"

        code, bad = _run_web_cdp_cli({"action": "unknown", "params": {}, "vault_dir": str(vault)})
        assert code == 2 and bad["ok"] is False and bad["error_code"] == "unknown_action"
    finally:
        proc.terminate()
        proc.wait(timeout=5)


def test_local_http_sqlite_checkout_mutates_sqlite_db(tmp_path: Path):
    fdir = Path(__file__).resolve().parents[2] / "fixtures/local_http_sqlite"
    db_path = tmp_path / "shop.sqlite"
    proc = subprocess.Popen(
        [
            sys.executable,
            str(fdir / "server.py"),
            "--db",
            str(db_path),
            "--seed",
            str(fdir / "seed.sql"),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        ready = proc.stdout.readline().strip()
        url = ready.split(" ", 1)[1]
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

        with opener.open(f"{url}/api/products", timeout=5) as resp:
            products = json.loads(resp.read().decode("utf-8"))["items"]
        assert len(products) == 3 and products[0]["stock"] == 10

        req = urllib.request.Request(
            f"{url}/api/checkout",
            data=json.dumps({"product_id": 1, "qty": 2}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with opener.open(req, timeout=5) as resp:
            assert resp.status == 201
            order = json.loads(resp.read().decode("utf-8"))
        assert order["total_cents"] == 398
        assert order["remaining_stock"] == 8

        with sqlite3.connect(db_path) as conn:
            stock = conn.execute("SELECT stock FROM products WHERE id = 1").fetchone()[0]
            order_count = conn.execute("SELECT COUNT(*) FROM orders").fetchone()[0]
        assert stock == 8 and order_count == 1
    finally:
        proc.terminate()
        proc.wait(timeout=5)


def test_web_cdp_defaults_to_auto_and_falls_back_to_http_when_playwright_missing(
    tmp_path: Path, monkeypatch
):
    import builtins

    import pytest
    from recast_bridges.common import BridgeError

    fdir = Path(__file__).resolve().parents[2] / "fixtures/local_http_sqlite"
    proc = subprocess.Popen(
        [
            sys.executable,
            str(fdir / "server.py"),
            "--db",
            str(tmp_path / "shop.sqlite"),
            "--seed",
            str(fdir / "seed.sql"),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    real_import = builtins.__import__

    def no_playwright_import(name, *args, **kwargs):
        if name == "playwright" or name.startswith("playwright."):
            raise ImportError("playwright disabled in test")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", no_playwright_import)
    try:
        ready = proc.stdout.readline().strip()
        url = ready.split(" ", 1)[1]
        vault = tmp_path / ".recast/vault"

        # Omitted backend ("auto") falls back to http and succeeds.
        out = inspect_page({"url": url}, vault)
        assert out["summary"]["backend"] == "http"
        assert out["summary"]["status_code"] == 200
        assert any(a["kind"] == "dom_snapshot" for a in out["vault_artifacts"])

        # Explicit backend="playwright" still fails cleanly with missing_dependency.
        with pytest.raises(BridgeError) as exc_info:
            inspect_page({"url": url, "backend": "playwright"}, vault)
        assert exc_info.value.error_code == "missing_dependency"
    finally:
        proc.terminate()
        proc.wait(timeout=5)


def test_web_cdp_falls_back_to_http_when_playwright_chromium_binary_missing(
    tmp_path: Path, monkeypatch
):
    import types

    import pytest
    from recast_bridges.common import BridgeError

    fdir = Path(__file__).resolve().parents[2] / "fixtures/local_http_sqlite"
    proc = subprocess.Popen(
        [
            sys.executable,
            str(fdir / "server.py"),
            "--db",
            str(tmp_path / "shop.sqlite"),
            "--seed",
            str(fdir / "seed.sql"),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    class FakeChromium:
        def launch(self, headless: bool = True):
            raise RuntimeError(
                "BrowserType.launch: Executable doesn't exist at C:\\ms-playwright\\chromium\\chrome.exe\n"
                "Please run the following command to download new browsers: playwright install"
            )

    class FakePlaywrightCtx:
        def __enter__(self):
            return types.SimpleNamespace(chromium=FakeChromium())

        def __exit__(self, exc_type, exc, tb):
            return False

    fake_pkg = types.ModuleType("playwright")
    fake_sync_api = types.ModuleType("playwright.sync_api")
    fake_sync_api.sync_playwright = lambda: FakePlaywrightCtx()
    monkeypatch.setitem(sys.modules, "playwright", fake_pkg)
    monkeypatch.setitem(sys.modules, "playwright.sync_api", fake_sync_api)

    try:
        ready = proc.stdout.readline().strip()
        url = ready.split(" ", 1)[1]
        vault = tmp_path / ".recast/vault"

        # Default backend="auto" falls back cleanly to http when Chromium browser binary is missing.
        out = inspect_page({"url": url}, vault)
        assert out["summary"]["backend"] == "http"
        assert out["summary"]["status_code"] == 200

        # Explicit backend="playwright" maps missing browser binary to missing_dependency.
        with pytest.raises(BridgeError) as exc_info:
            inspect_page({"url": url, "backend": "playwright"}, vault)
        assert exc_info.value.error_code == "missing_dependency"
        assert "playwright install chromium" in exc_info.value.message
    finally:
        proc.terminate()
        proc.wait(timeout=5)


def _is_pid_running(pid: int) -> bool:
    if os.name == "nt":
        import ctypes

        kernel32 = ctypes.windll.kernel32
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        STILL_ACTIVE = 259
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            return False
        try:
            exit_code = ctypes.c_ulong()
            if kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)) == 0:
                return False
            return exit_code.value == STILL_ACTIVE
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def test_electron_cdp_attach_falls_back_to_http_when_playwright_missing(
    tmp_path: Path, monkeypatch
):
    import builtins
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    from recast_bridges.web_cdp import handle_action

    class FakeElectronCdpHandler(BaseHTTPRequestHandler):
        def log_message(self, _format: str, *_args) -> None:
            return

        def do_GET(self) -> None:
            port = self.server.server_port
            if self.path == "/json/version":
                body = json.dumps(
                    {
                        "Browser": "Electron/31.0.0",
                        "Protocol-Version": "1.3",
                        "webSocketDebuggerUrl": f"ws://127.0.0.1:{port}/devtools/browser/fake",
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path == "/json/list":
                body = json.dumps(
                    [
                        {
                            "id": "page-1",
                            "type": "page",
                            "title": "Electron Notes",
                            "url": f"http://127.0.0.1:{port}/app",
                            "webSocketDebuggerUrl": f"ws://127.0.0.1:{port}/devtools/page/1",
                        }
                    ]
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path == "/app":
                body = (
                    b"<!doctype html><html><head><title>Electron Notes</title></head>"
                    b"<body><h1>Notes</h1><button>New Note</button></body></html>"
                )
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), FakeElectronCdpHandler)
    port = server.server_port
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    real_import = builtins.__import__

    def no_playwright_import(name, *args, **kwargs):
        if name == "playwright" or name.startswith("playwright."):
            raise ImportError("playwright disabled in test")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", no_playwright_import)
    try:
        out = handle_action(
            "electron_cdp",
            {"cdp_port": port, "backend": "auto"},
            tmp_path / ".recast/vault",
        )
        assert out["summary"]["mode"] == "attach"
        assert out["summary"]["backend"] == "http"
        assert out["summary"]["title"] == "Electron Notes"
        assert out["vault_artifacts"]
        assert all(
            a["vault_path"].startswith(".recast/vault/electron/")
            and (tmp_path / a["vault_path"]).is_file()
            for a in out["vault_artifacts"]
        )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_electron_cdp_launch_uses_ephemeral_port_and_cleans_up_child(tmp_path: Path):
    import time

    import pytest
    from recast_bridges.common import BridgeError
    from recast_bridges.web_cdp import handle_action

    pid_file = tmp_path / "child.pid"
    script = tmp_path / "fake_electron.py"
    script.write_text(
        "\n".join(
            [
                "import json, os, sys",
                "from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer",
                "from pathlib import Path",
                "port = None",
                "for arg in sys.argv[1:]:",
                "    if arg.startswith('--remote-debugging-port='):",
                "        port = int(arg.split('=', 1)[1])",
                "assert port and port > 0",
                f"Path({repr(str(pid_file))}).write_text(str(os.getpid()), encoding='utf-8')",
                "class Handler(BaseHTTPRequestHandler):",
                "    def log_message(self, *_args): return",
                "    def do_GET(self):",
                "        if self.path == '/json/version':",
                "            self.send_response(200)",
                "            self.send_header('Content-Type', 'application/json')",
                "            self.end_headers()",
                "            self.wfile.write(json.dumps({'Browser': 'Electron/31.0.0'}).encode())",
                "            return",
                "        if self.path == '/json/list':",
                "            self.send_response(200)",
                "            self.send_header('Content-Type', 'application/json')",
                "            self.end_headers()",
                "            self.wfile.write(json.dumps([{'id': '1', 'type': 'page', 'title': 'Launched App', 'url': f'http://127.0.0.1:{port}/app'}]).encode())",
                "            return",
                "        if self.path == '/app':",
                "            self.send_response(200)",
                "            self.send_header('Content-Type', 'text/html')",
                "            self.end_headers()",
                "            self.wfile.write(b'<html><title>Launched App</title><body>hi</body></html>')",
                "            return",
                "        self.send_response(404)",
                "        self.end_headers()",
                "ThreadingHTTPServer(('127.0.0.1', port), Handler).serve_forever()",
            ]
        ),
        encoding="utf-8",
    )

    crash_script = tmp_path / "crash_electron.py"
    crash_script.write_text("import sys; sys.stderr.write('boom\\n'); sys.exit(42)\n", encoding="utf-8")

    vault = tmp_path / ".recast/vault"
    out = handle_action(
        "electron_cdp",
        {
            "launch": True,
            "executable": sys.executable,
            "args": [str(script)],
            "backend": "http",
            "startup_timeout_secs": 5,
        },
        vault,
    )
    assert out["summary"]["mode"] == "launch" and out["summary"]["cdp_port"] > 0
    assert out["summary"]["title"] == "Launched App"
    assert all(
        a["vault_path"].startswith(".recast/vault/electron/")
        and (tmp_path / a["vault_path"]).is_file()
        for a in out["vault_artifacts"]
    )

    child_pid = int(pid_file.read_text(encoding="utf-8").strip())
    deadline = time.monotonic() + 2.0
    while _is_pid_running(child_pid) and time.monotonic() < deadline:
        time.sleep(0.05)
    assert not _is_pid_running(child_pid)

    with pytest.raises(BridgeError) as exc_info:
        handle_action(
            "electron_cdp",
            {
                "launch": True,
                "executable": sys.executable,
                "args": [str(crash_script)],
                "backend": "http",
                "startup_timeout_secs": 5,
            },
            vault,
        )
    assert exc_info.value.error_code == "launch_failed"


def test_electron_cdp_playwright_connect_and_param_validation(tmp_path: Path, monkeypatch):
    import types

    import pytest
    from recast_bridges.common import BridgeError
    from recast_bridges.web_cdp import handle_action

    seen_urls: list[str] = []
    closed = {"flag": False}

    class FakePage:
        url = "file:///app/index.html"

        def title(self):
            return "Fake Electron"

        def content(self):
            return "<html><title>Fake Electron</title><body><button>Run</button></body></html>"

        class accessibility:
            @staticmethod
            def snapshot():
                return {"role": "WebArea", "name": "Fake Electron", "children": []}

        def screenshot(self, full_page: bool = False):
            assert full_page is False
            return b"\x89PNG\r\n\x1a\nFAKE"

        def evaluate(self, _expr: str):
            return {"theme": "dark"}

    class FakeContext:
        pages = [FakePage()]

        def cookies(self):
            return [{"name": "sid", "value": "123"}]

    class FakeBrowser:
        contexts = [FakeContext()]

        def close(self):
            closed["flag"] = True

    class FakeChromium:
        def connect_over_cdp(self, cdp_url: str, timeout: int = 30000):
            seen_urls.append(cdp_url)
            assert timeout > 0
            return FakeBrowser()

    class FakePlaywrightCtx:
        def __enter__(self):
            return types.SimpleNamespace(chromium=FakeChromium())

        def __exit__(self, exc_type, exc, tb):
            return False

    fake_pkg = types.ModuleType("playwright")
    fake_sync_api = types.ModuleType("playwright.sync_api")
    fake_sync_api.sync_playwright = lambda: FakePlaywrightCtx()
    monkeypatch.setitem(sys.modules, "playwright", fake_pkg)
    monkeypatch.setitem(sys.modules, "playwright.sync_api", fake_sync_api)

    vault = tmp_path / ".recast/vault"
    out = handle_action(
        "electron_cdp",
        {"cdp_url": "http://127.0.0.1:9333/", "backend": "playwright"},
        vault,
    )
    assert seen_urls == ["http://127.0.0.1:9333"]
    assert closed["flag"] is True
    assert out["summary"]["mode"] == "attach"
    assert out["summary"]["backend"] == "playwright"
    assert out["summary"]["title"] == "Fake Electron"
    assert out["summary"]["local_storage_keys"] == ["theme"]
    assert any(a["kind"] == "screenshot" for a in out["vault_artifacts"])
    assert all(
        a["vault_path"].startswith(".recast/vault/electron/")
        and (tmp_path / a["vault_path"]).is_file()
        for a in out["vault_artifacts"]
    )

    with pytest.raises(BridgeError) as bad_exc:
        handle_action("electron_cdp", {}, vault)
    assert bad_exc.value.error_code == "invalid_params"


class FakePlaywright:
    """Stands in for `sync_playwright()`: records the context kwargs and writes the HAR on `context.close()`."""

    def __init__(self, har_text: str, wait_error: Exception | None = None) -> None:
        self.har_text = har_text
        self.wait_error = wait_error
        self.context_kwargs: dict = {}
        self.visited: list[str] = []
        self.launch_kwargs: dict = {}
        outer = self

        class Page:
            def goto(self, url, **_kw):
                outer.visited.append(url)

            def wait_for_event(self, event, timeout=None):
                if outer.wait_error is not None:
                    raise outer.wait_error

        class Context:
            def __init__(self, kwargs):
                self.kwargs = kwargs

            def new_page(self):
                return Page()

            def close(self):
                Path(self.kwargs["record_har_path"]).write_text(outer.har_text, encoding="utf-8")

        class Browser:
            def new_context(self, **kwargs):
                outer.context_kwargs = kwargs
                return Context(kwargs)

            def close(self):
                pass

        class Chromium:
            def launch(self, **kwargs):
                outer.launch_kwargs = kwargs
                return Browser()

        self.chromium = Chromium()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


def test_har_record_saves_har_and_reports_entries(tmp_path, monkeypatch):
    fake = FakePlaywright(har_text='{"log":{"entries":[{"request":{}},{"request":{}}]}}')
    monkeypatch.setattr(web_cdp, "_sync_playwright", lambda: fake)
    out = web_cdp.handle_action("har_record", {"url": "http://127.0.0.1:41000", "timeout_secs": 1}, tmp_path)
    assert out["summary"]["entry_count"] == 2
    assert fake.context_kwargs["record_har_content"] == "embed"
    assert out["summary"]["har_vault_path"].endswith("session.har")
    assert out["summary"]["timed_out"] is False
    assert fake.launch_kwargs == {"headless": False}
    assert fake.visited == ["http://127.0.0.1:41000"]
    assert out["vault_artifacts"][0]["kind"] == "har_capture"


def test_har_record_reports_a_timeout_and_still_saves_the_har(tmp_path, monkeypatch):
    class TimeoutError(Exception):  # Playwright's own class is also named TimeoutError
        pass

    fake = FakePlaywright(har_text='{"log":{"entries":[]}}', wait_error=TimeoutError("Timeout 1000ms exceeded"))
    monkeypatch.setattr(web_cdp, "_sync_playwright", lambda: fake)
    out = web_cdp.handle_action("har_record", {"url": "https://example.test/", "timeout_secs": 1, "headless": True}, tmp_path)
    assert out["summary"]["timed_out"] is True
    assert fake.launch_kwargs == {"headless": True}


def test_har_record_rejects_non_http_url(tmp_path):
    with pytest.raises(BridgeError) as exc:
        web_cdp.handle_action("har_record", {"url": "file:///etc/passwd"}, tmp_path)
    assert exc.value.error_code == "invalid_params"


def test_har_record_without_playwright_is_missing_dependency(tmp_path, monkeypatch):
    def missing():
        raise ImportError("No module named playwright")

    monkeypatch.setattr(web_cdp, "_sync_playwright", missing)
    with pytest.raises(BridgeError) as exc:
        web_cdp.handle_action("har_record", {"url": "http://127.0.0.1:41000"}, tmp_path)
    assert exc.value.error_code == "missing_dependency"
