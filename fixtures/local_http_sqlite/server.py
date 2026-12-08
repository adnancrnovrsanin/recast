"""Deterministic local HTTP + SQLite fixture server for Recast Stage 1 tests."""

from __future__ import annotations

import argparse
import contextlib
import html
import json
import sqlite3
import sys
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit


def _init_db(db_path: Path, seed_path: Path) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    seed_sql = seed_path.read_text(encoding="utf-8")
    with contextlib.closing(sqlite3.connect(db_path)) as conn:
        conn.executescript(seed_sql)
        conn.commit()


def _make_handler(db_path: Path, db_lock: threading.Lock) -> type[BaseHTTPRequestHandler]:
    class FixtureShopHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return None

        def _send_bytes(
            self,
            status_code: int,
            content_type: str,
            body: bytes,
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            self.send_response(status_code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            if extra_headers:
                for key, val in extra_headers.items():
                    self.send_header(key, val)
            self.end_headers()
            self.wfile.write(body)

        def _send_json(self, status_code: int, payload: dict[str, Any]) -> None:
            self._send_bytes(
                status_code,
                "application/json; charset=utf-8",
                json.dumps(payload).encode("utf-8"),
            )

        def do_GET(self) -> None:
            path = urlsplit(self.path).path or "/"
            if path == "/":
                with db_lock, contextlib.closing(sqlite3.connect(db_path)) as conn:
                    rows = conn.execute(
                        "SELECT id, name, price_cents, stock FROM products ORDER BY id"
                    ).fetchall()
                items_html = "".join(
                    f'<li data-product-id="{pid}">{html.escape(name)} - '
                    f"${price_cents / 100:.2f} (stock: {stock})</li>"
                    for pid, name, price_cents, stock in rows
                )
                doc = (
                    "<!doctype html>\n"
                    '<html lang="en">\n'
                    "<head><meta charset=\"utf-8\"><title>Fixture Shop</title></head>\n"
                    "<body>\n"
                    "  <main>\n"
                    "    <h1>Fixture Shop</h1>\n"
                    f"    <ul id=\"products\">{items_html}</ul>\n"
                    "    <form action=\"/api/checkout\" method=\"post\">\n"
                    "      <label for=\"product_id\">Product ID</label>\n"
                    "      <input id=\"product_id\" name=\"product_id\" type=\"number\" value=\"1\">\n"
                    "      <label for=\"qty\">Quantity</label>\n"
                    "      <input id=\"qty\" name=\"qty\" type=\"number\" value=\"1\">\n"
                    "      <button type=\"submit\">Checkout</button>\n"
                    "    </form>\n"
                    "  </main>\n"
                    "</body>\n"
                    "</html>\n"
                )
                self._send_bytes(
                    200,
                    "text/html; charset=utf-8",
                    doc.encode("utf-8"),
                    extra_headers={"Set-Cookie": "fixture_session=shop-v1; Path=/; HttpOnly"},
                )
                return

            if path == "/api/products":
                with db_lock, contextlib.closing(sqlite3.connect(db_path)) as conn:
                    rows = conn.execute(
                        "SELECT id, name, price_cents, stock FROM products ORDER BY id"
                    ).fetchall()
                items = [
                    {
                        "id": pid,
                        "name": name,
                        "price_cents": price_cents,
                        "stock": stock,
                    }
                    for pid, name, price_cents, stock in rows
                ]
                self._send_json(200, {"items": items})
                return

            self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:
            path = urlsplit(self.path).path or "/"
            if path != "/api/checkout":
                self._send_json(404, {"error": "not_found"})
                return

            try:
                content_length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(400, {"error": "invalid_content_length"})
                return

            raw_body = self.rfile.read(content_length) if content_length > 0 else b"{}"
            try:
                body = json.loads(raw_body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._send_json(400, {"error": "invalid_json"})
                return

            if not isinstance(body, dict):
                self._send_json(400, {"error": "invalid_payload"})
                return

            product_id = body.get("product_id")
            qty = body.get("qty")
            if (
                not isinstance(product_id, int)
                or isinstance(product_id, bool)
                or not isinstance(qty, int)
                or isinstance(qty, bool)
                or qty <= 0
            ):
                self._send_json(400, {"error": "invalid_product_or_qty"})
                return

            now = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
            with db_lock, contextlib.closing(sqlite3.connect(db_path)) as conn:
                row = conn.execute(
                    "SELECT price_cents, stock FROM products WHERE id = ?",
                    (product_id,),
                ).fetchone()
                if row is None:
                    self._send_json(404, {"error": "product_not_found"})
                    return
                price_cents, stock = int(row[0]), int(row[1])
                if stock < qty:
                    self._send_json(409, {"error": "insufficient_stock", "stock": stock})
                    return

                total_cents = price_cents * qty
                new_stock = stock - qty
                conn.execute(
                    "UPDATE products SET stock = ? WHERE id = ?",
                    (new_stock, product_id),
                )
                cur = conn.execute(
                    "INSERT INTO orders (product_id, qty, total_cents, created_at) VALUES (?, ?, ?, ?)",
                    (product_id, qty, total_cents, now),
                )
                order_id = cur.lastrowid
                conn.commit()

            self._send_json(
                201,
                {
                    "order_id": order_id,
                    "product_id": product_id,
                    "qty": qty,
                    "total_cents": total_cents,
                    "remaining_stock": new_stock,
                },
            )

    return FixtureShopHandler


class _Server(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Recast local HTTP + SQLite fixture server")
    parser.add_argument("--db", required=True, type=Path)
    parser.add_argument("--seed", required=True, type=Path)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=0)
    args = parser.parse_args(argv)

    _init_db(args.db, args.seed)
    db_lock = threading.Lock()
    server = _Server((args.host, args.port), _make_handler(args.db, db_lock))
    port = server.server_address[1]
    sys.stdout.write(f"READY http://{args.host}:{port}\n")
    sys.stdout.flush()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
