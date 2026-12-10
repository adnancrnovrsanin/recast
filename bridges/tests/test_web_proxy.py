import json
import os
import signal
import subprocess
import sys
from pathlib import Path

from recast_bridges import web_proxy
from recast_bridges.web_proxy import (
    _default_mitmdump_runner,
    parse_har_to_contracts,
    record_proxy_session,
)


def _run_web_proxy_cli(payload: dict) -> tuple[int, dict]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1])
    proc = subprocess.run(
        [sys.executable, "-m", "recast_bridges.web_proxy"],
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    return proc.returncode, json.loads(proc.stdout)


def test_har_parser_emits_http_contracts_and_golden_fixtures(tmp_path: Path):
    har = {
        "log": {
            "version": "1.2",
            "entries": [
                {
                    "request": {
                        "method": "GET",
                        "url": "http://127.0.0.1:8080/api/products?q=apple",
                    },
                    "response": {
                        "status": 200,
                        "content": {
                            "mimeType": "application/json",
                            "text": json.dumps({"items": [{"id": 1}]}),
                        },
                    },
                },
                {
                    "request": {
                        "method": "POST",
                        "url": "http://127.0.0.1:8080/api/basket",
                        "postData": {"text": json.dumps({"product_id": 1, "qty": 2})},
                    },
                    "response": {
                        "status": 201,
                        "content": {
                            "mimeType": "application/json",
                            "text": json.dumps({"total_cents": 398}),
                        },
                    },
                },
            ],
        }
    }
    out = parse_har_to_contracts(har, tmp_path / ".recast/vault")
    eps = {(e["method"], e["path"]): e for e in out["summary"]["endpoints"]}
    assert ("GET", "/api/products") in eps and eps[("POST", "/api/basket")]["status_codes"] == [201]
    assert (tmp_path / out["vault_artifacts"][0]["vault_path"]).is_file()


def test_web_proxy_cli_parse_har_and_error_exit_codes(tmp_path: Path):
    har = {
        "log": {
            "version": "1.2",
            "entries": [
                {
                    "request": {
                        "method": "GET",
                        "url": "http://127.0.0.1:8080/api/products?q=apple",
                    },
                    "response": {
                        "status": 200,
                        "content": {
                            "mimeType": "application/json",
                            "text": json.dumps({"items": [{"id": 1, "name": "Apple"}]}),
                        },
                    },
                }
            ],
        }
    }
    har_file = tmp_path / "sample.har"
    har_file.write_text(json.dumps(har), encoding="utf-8")
    vault = tmp_path / ".recast/vault"

    code, out = _run_web_proxy_cli(
        {"action": "parse_har", "params": {"har_path": str(har_file)}, "vault_dir": str(vault)}
    )
    assert code == 0 and out["ok"] is True
    assert out["summary"]["endpoint_count"] == 1
    assert out["summary"]["endpoints"][0]["query_params"] == ["q"]
    assert all((tmp_path / a["vault_path"]).is_file() for a in out["vault_artifacts"])

    code, bad_har = _run_web_proxy_cli(
        {"action": "parse_har", "params": {"har_doc": {}}, "vault_dir": str(vault)}
    )
    assert code == 2 and bad_har["ok"] is False and bad_har["error_code"] == "invalid_har"

    code, bad_action = _run_web_proxy_cli(
        {"action": "unknown", "params": {}, "vault_dir": str(vault)}
    )
    assert code == 2 and bad_action["ok"] is False and bad_action["error_code"] == "unknown_action"


def test_record_proxy_session_archives_har_and_emits_contracts(tmp_path: Path):
    def fake_runner(cmd: list[str], har_path: Path, timeout_secs: float) -> bool:
        assert "--listen-port" in cmd and timeout_secs == 2.0
        har_doc = {
            "log": {
                "version": "1.2",
                "entries": [
                    {
                        "request": {
                            "method": "POST",
                            "url": "http://127.0.0.1:8080/api/checkout",
                            "postData": {"text": json.dumps({"product_id": 1, "qty": 1})},
                        },
                        "response": {
                            "status": 201,
                            "content": {
                                "mimeType": "application/json",
                                "text": json.dumps({"order_id": 1, "total_cents": 199}),
                            },
                        },
                    }
                ],
            }
        }
        har_path.write_text(json.dumps(har_doc), encoding="utf-8")
        return True

    out = record_proxy_session(
        {"listen_port": 8089, "timeout_secs": 2.0},
        tmp_path / ".recast/vault",
        runner=fake_runner,
    )
    assert out["summary"]["timed_out"] is True
    assert out["summary"]["endpoint_count"] == 1
    kinds = {a["kind"] for a in out["vault_artifacts"]}
    assert kinds == {"http_contracts", "golden_fixture", "har_capture"}
    assert (tmp_path / out["summary"]["har_vault_path"]).is_file()


def test_default_mitmdump_runner_graceful_shutdown_flushes_output_on_timeout(
    tmp_path: Path, monkeypatch
):
    out_file = tmp_path / "flushed.har"
    child_code = (
        "import os, signal, sys, time\n"
        "from pathlib import Path\n"
        "out = Path(sys.argv[1])\n"
        "stop = False\n"
        "def on_sig(_signum, _frame):\n"
        "    global stop\n"
        "    stop = True\n"
        "sig = signal.SIGBREAK if os.name == 'nt' else signal.SIGINT\n"
        "signal.signal(sig, on_sig)\n"
        "while not stop:\n"
        "    time.sleep(0.02)\n"
        "out.write_text('{\"log\": {\"version\": \"1.2\", \"entries\": []}}', encoding='utf-8')\n"
    )

    recorded_kwargs = []
    recorded_signals = []
    real_popen = subprocess.Popen

    class SpyPopen(real_popen):
        def __init__(self, *args, **kwargs):
            recorded_kwargs.append(kwargs)
            super().__init__(*args, **kwargs)

        def send_signal(self, sig):
            recorded_signals.append(sig)
            return super().send_signal(sig)

    monkeypatch.setattr(web_proxy.subprocess, "Popen", SpyPopen)

    timed_out = _default_mitmdump_runner(
        [sys.executable, "-c", child_code, str(out_file)],
        out_file,
        timeout_secs=0.25,
    )

    assert timed_out is True
    if os.name == "nt":
        assert recorded_kwargs[0].get("creationflags", 0) & subprocess.CREATE_NEW_PROCESS_GROUP
        assert recorded_signals == [signal.CTRL_BREAK_EVENT]
    else:
        assert recorded_signals == [signal.SIGINT]
    assert out_file.is_file() and json.loads(out_file.read_text(encoding="utf-8"))["log"]["version"] == "1.2"


def test_record_proxy_session_resolves_mitmdump_sibling_to_sys_executable(
    tmp_path: Path, monkeypatch
):
    venv_dir = tmp_path / "recast_venv" / ("Scripts" if os.name == "nt" else "bin")
    venv_dir.mkdir(parents=True)
    fake_py = venv_dir / ("python.exe" if os.name == "nt" else "python")
    fake_py.write_bytes(b"")
    fake_mitmdump = venv_dir / ("mitmdump.exe" if os.name == "nt" else "mitmdump")
    fake_mitmdump.write_bytes(b"")

    monkeypatch.setenv("PATH", "")
    monkeypatch.setattr(sys, "executable", str(fake_py))

    seen_cmds: list[list[str]] = []

    def fake_default_runner(cmd: list[str], har_path: Path, timeout_secs: float) -> bool:
        seen_cmds.append(cmd)
        har_path.write_text(
            json.dumps({"log": {"version": "1.2", "entries": []}}),
            encoding="utf-8",
        )
        return False

    monkeypatch.setattr(web_proxy, "_default_mitmdump_runner", fake_default_runner)

    out = record_proxy_session({}, tmp_path / ".recast/vault", runner=None)
    assert out["summary"]["endpoint_count"] == 0
    assert seen_cmds and seen_cmds[0][0] == str(fake_mitmdump)


def test_reverse_mode_and_auto_port(tmp_path):
    seen = {}

    def runner(cmd, har_path, timeout):
        seen["cmd"] = cmd
        har_path.write_text('{"log":{"entries":[]}}')
        return False

    out = web_proxy.record_proxy_session(
        {"mode": "reverse:http://127.0.0.1:41000", "listen_port": 0, "timeout_secs": 1}, tmp_path, runner=runner
    )
    assert "--mode" in seen["cmd"] and "reverse:http://127.0.0.1:41000" in seen["cmd"]
    assert out["summary"]["listen_port"] > 0
    assert seen["cmd"][seen["cmd"].index("--listen-port") + 1] == str(out["summary"]["listen_port"])


def test_regular_mode_adds_no_mode_flag(tmp_path):
    seen = {}

    def runner(cmd, har_path, timeout):
        seen["cmd"] = cmd
        har_path.write_text('{"log":{"entries":[]}}')
        return False

    web_proxy.record_proxy_session({"listen_port": 8123, "timeout_secs": 1}, tmp_path, runner=runner)
    assert "--mode" not in seen["cmd"]


def test_unknown_mode_is_rejected(tmp_path):
    import pytest
    from recast_bridges.common import BridgeError

    with pytest.raises(BridgeError) as exc:
        web_proxy.record_proxy_session({"mode": "socks5", "timeout_secs": 1}, tmp_path, runner=lambda *a: False)
    assert exc.value.error_code == "invalid_params"


def test_record_proxy_session_skips_contracts_when_parse_contracts_false(tmp_path: Path):
    sentinel = "SENTINEL_PROXY_9F3A"

    def fake_runner(cmd: list[str], har_path: Path, timeout_secs: float) -> bool:
        har_doc = {
            "log": {
                "version": "1.2",
                "entries": [
                    {
                        "request": {
                            "method": "POST",
                            "url": "http://127.0.0.1:8080/api/login",
                            "postData": {"text": json.dumps({"password": sentinel})},
                        },
                        "response": {
                            "status": 200,
                            "content": {
                                "mimeType": "application/json",
                                "text": json.dumps({"accessToken": sentinel}),
                            },
                        },
                    },
                    {
                        "request": {"method": "GET", "url": "http://127.0.0.1:8080/api/orders"},
                        "response": {
                            "status": 200,
                            "content": {"mimeType": "application/json", "text": json.dumps({"items": []})},
                        },
                    },
                ],
            }
        }
        har_path.write_text(json.dumps(har_doc), encoding="utf-8")
        return True

    vault = tmp_path / ".recast/vault"
    out = record_proxy_session(
        {"listen_port": 8089, "timeout_secs": 2.0, "parse_contracts": False},
        vault,
        runner=fake_runner,
    )
    assert out["summary"]["timed_out"] is True
    assert out["summary"]["entry_count"] == 2
    assert out["summary"]["har_vault_path"].startswith(".recast/vault/web_har/")
    assert (tmp_path / out["summary"]["har_vault_path"]).is_file()
    assert [a["kind"] for a in out["vault_artifacts"]] == ["har_capture"]
    assert not (vault / "web_fixtures").exists()
    assert not (vault / "web_contracts").exists()


def test_record_proxy_session_attaches_autoshutdown_addon(tmp_path: Path):
    captured: dict[str, object] = {}

    def fake_runner(cmd: list[str], har_path: Path, timeout_secs: float) -> bool:
        captured["cmd"] = list(cmd)
        idx = cmd.index("-s")
        addon_file = Path(cmd[idx + 1])
        captured["addon_text"] = addon_file.read_text(encoding="utf-8")
        har_path.write_text('{"log":{"entries":[]}}', encoding="utf-8")
        return False

    out = record_proxy_session(
        {"listen_port": 8091, "timeout_secs": 3.5, "parse_contracts": False},
        tmp_path / ".recast/vault",
        runner=fake_runner,
    )
    assert out["summary"]["entry_count"] == 0
    assert "-s" in captured["cmd"]
    addon_text = str(captured["addon_text"])
    assert "ctx.master.shutdown" in addon_text
    assert "3.5" in addon_text

