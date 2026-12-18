"""Local HTTP server & REST API for the Password Strength Analyzer.

Uses only the Python standard library so it runs anywhere with zero pip installs.
"""

from __future__ import annotations

import json
import mimetypes
import os
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.parse import parse_qs, urlparse

from analyzer import (
    analyze_password,
    build_crypto_demo,
    generate_passphrase,
    generate_password,
    suggest_alternatives,
)
from analyzer.db import PasswordHistoryDB

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
MAX_BODY_BYTES = 64 * 1024  # 64 KB safety cap


def create_handler(db: PasswordHistoryDB):
    """Build a request handler class bound to a specific PasswordHistoryDB."""

    class AnalyzerRequestHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            # Keep logs concise and never log request bodies (passwords).
            print(f"[HTTP] {self.address_string()} - {format % args}")

        def _send_json(self, payload: Dict[str, Any], status: int = HTTPStatus.OK) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def _send_error_json(self, message: str, status: int = HTTPStatus.BAD_REQUEST) -> None:
            self._send_json({"error": message}, status=status)

        def _read_json_body(self) -> Optional[Dict[str, Any]]:
            length_header = self.headers.get("Content-Length")
            if not length_header:
                return {}
            try:
                length = int(length_header)
            except ValueError:
                self._send_error_json("Invalid Content-Length header.")
                return None

            if length < 0 or length > MAX_BODY_BYTES:
                self._send_error_json("Request body too large.", HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
                return None

            raw = self.rfile.read(length) if length > 0 else b"{}"
            try:
                data = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._send_error_json("Invalid JSON payload.")
                return None

            if not isinstance(data, dict):
                self._send_error_json("JSON body must be an object.")
                return None
            return data

        def _serve_static(self, rel_path: str) -> None:
            if rel_path in ("", "/"):
                target = STATIC_DIR / "index.html"
            else:
                safe_rel = rel_path.lstrip("/")
                target = (STATIC_DIR / safe_rel).resolve()
                # Prevent path traversal outside STATIC_DIR
                if not str(target).startswith(str(STATIC_DIR.resolve())):
                    self._send_error_json("Forbidden", HTTPStatus.FORBIDDEN)
                    return

            if not target.is_file():
                self._send_error_json("Not found", HTTPStatus.NOT_FOUND)
                return

            content_type, _ = mimetypes.guess_type(str(target))
            if target.suffix == ".js":
                content_type = "application/javascript; charset=utf-8"
            elif target.suffix == ".css":
                content_type = "text/css; charset=utf-8"
            elif target.suffix == ".html":
                content_type = "text/html; charset=utf-8"
            elif target.suffix == ".svg":
                content_type = "image/svg+xml"
            elif not content_type:
                content_type = "application/octet-stream"

            data = target.read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:;",
            )
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            query = parse_qs(parsed.query)

            if path == "/api/health":
                stats = db.get_stats()
                self._send_json({"status": "ok", "database": stats})
                return

            if path == "/api/vault/history":
                username = (query.get("user", ["demo_user"])[0] or "demo_user").strip()
                history = db.get_history(username)
                self._send_json({
                    "username": username.lower() or "demo_user",
                    "count": len(history),
                    "entries": history,
                    "stats": db.get_stats(),
                })
                return

            self._serve_static(path)

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            data = self._read_json_body()
            if data is None:
                return

            if path == "/api/analyze":
                password = data.get("password", "")
                if not isinstance(password, str):
                    self._send_error_json("'password' must be a string.")
                    return

                username = str(data.get("username", "") or "")
                check_db = bool(data.get("check_db", True))
                include_suggestions = bool(data.get("include_suggestions", True))
                include_crypto = bool(data.get("include_crypto", True))

                reuse_match = None
                reused_flag: Optional[bool] = None
                if check_db and password:
                    reuse_match = db.check_reuse(username or "demo_user", password)
                    reused_flag = reuse_match is not None

                analysis = analyze_password(password, username=username, reused=reused_flag)
                response: Dict[str, Any] = {
                    "analysis": analysis,
                    "reuse_match": reuse_match,
                }
                if include_suggestions:
                    response["alternatives"] = suggest_alternatives(password, count=3)
                if include_crypto:
                    response["crypto"] = build_crypto_demo(password)

                self._send_json(response)
                return

            if path == "/api/generate":
                mode = str(data.get("mode", "random")).lower()
                if mode == "passphrase":
                    pw = generate_passphrase(
                        word_count=int(data.get("word_count", 4)),
                        separator=str(data.get("separator", "-"))[:2] or "-",
                        capitalize=bool(data.get("capitalize", True)),
                        include_number=bool(data.get("include_number", True)),
                        include_symbol=bool(data.get("include_symbol", True)),
                    )
                else:
                    pw = generate_password(
                        length=int(data.get("length", 16)),
                        use_lower=bool(data.get("use_lower", True)),
                        use_upper=bool(data.get("use_upper", True)),
                        use_digits=bool(data.get("use_digits", True)),
                        use_symbols=bool(data.get("use_symbols", True)),
                        exclude_ambiguous=bool(data.get("exclude_ambiguous", False)),
                    )
                evaluation = analyze_password(pw)
                self._send_json({
                    "password": pw,
                    "mode": mode,
                    "analysis": evaluation,
                })
                return

            if path == "/api/vault/save":
                password = data.get("password", "")
                if not isinstance(password, str) or not password:
                    self._send_error_json("Please enter a non-empty password to save.")
                    return

                username = str(data.get("username", "demo_user") or "demo_user")
                analysis = analyze_password(password, username=username)
                result = db.save_password(
                    username=username,
                    password=password,
                    strength_score=int(analysis["score"]),
                    strength_label=str(analysis["rating"]),
                    entropy_bits=float(analysis["effective_entropy_bits"]),
                )
                status = HTTPStatus.CREATED if result["saved"] else HTTPStatus.CONFLICT
                result["history"] = db.get_history(username)
                result["stats"] = db.get_stats()
                self._send_json(result, status=status)
                return

            self._send_error_json("Unknown API endpoint.", HTTPStatus.NOT_FOUND)

        def do_DELETE(self) -> None:
            parsed = urlparse(self.path)
            query = parse_qs(parsed.query)

            if parsed.path == "/api/vault/clear":
                username = (query.get("user", ["demo_user"])[0] or "demo_user").strip()
                deleted = db.clear_history(username)
                self._send_json({
                    "cleared": True,
                    "username": username.lower() or "demo_user",
                    "deleted_count": deleted,
                    "stats": db.get_stats(),
                })
                return

            self._send_error_json("Unknown API endpoint.", HTTPStatus.NOT_FOUND)

    return AnalyzerRequestHandler


def create_server(host: str = "127.0.0.1", port: int = 8000, db_path: Optional[Path | str] = None) -> ThreadingHTTPServer:
    """Create and configure the threaded HTTP server."""
    db = PasswordHistoryDB(db_path=db_path)
    handler = create_handler(db)
    return ThreadingHTTPServer((host, port), handler)


def main() -> None:
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "8000"))
    server = create_server(host=host, port=port)
    print("=" * 60)
    print("  Password Strength Analyzer & Cryptography Lab")
    print(f"  Running locally at: http://{host}:{port}")
    print("  Press Ctrl+C to stop.")
    print("=" * 60)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down server...")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
