import json
import os
import subprocess
import sys
from pathlib import Path

from recast_bridges.web_proxy import parse_har_to_contracts, record_proxy_session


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
