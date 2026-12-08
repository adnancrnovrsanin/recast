import json
import os
import sqlite3
import subprocess
import sys
import urllib.request
from pathlib import Path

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
