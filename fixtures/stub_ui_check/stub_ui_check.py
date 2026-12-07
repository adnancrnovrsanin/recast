import argparse
import json
import sys
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description="Stub ui_check_cmd for contract tests")
    parser.add_argument("--input", required=True, help="Path to UiCheckRequest JSON")
    args = parser.parse_args()

    try:
        req = json.loads(Path(args.input).read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"failed to read request JSON: {exc}", file=sys.stderr)
        return 2

    if not isinstance(req, dict) or req.get("schema_version") != 1:
        print("invalid or unsupported schema_version", file=sys.stderr)
        return 2

    rubric = req.get("rubric")
    if not isinstance(rubric, dict):
        print("missing rubric object in request", file=sys.stderr)
        return 2

    mode = rubric.get("mode")
    if mode == "pass":
        print(
            json.dumps(
                {
                    "schema_version": 1,
                    "passed": True,
                    "score": 1.0,
                    "summary": "stub ui check passed",
                    "findings": [],
                }
            )
        )
        return 0
    if mode == "mismatch":
        print(
            json.dumps(
                {
                    "schema_version": 1,
                    "passed": False,
                    "score": 0.4,
                    "summary": "stub ui check mismatch",
                    "findings": [
                        {
                            "id": "ui-mismatch-1",
                            "severity": "error",
                            "region": "main",
                            "expected": "baseline",
                            "actual": "candidate",
                            "hint": "align layout",
                        }
                    ],
                }
            )
        )
        return 1
    if mode == "error":
        print("stub ui check simulated runtime error", file=sys.stderr)
        return 2
    if mode == "malformed":
        print("{not-valid-json")
        return 0

    print(f"unknown rubric mode: {mode!r}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
