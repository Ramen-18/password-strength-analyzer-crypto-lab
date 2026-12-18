"""SQLite persistence layer for salted password history & reuse prevention."""

from __future__ import annotations

import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

from .crypto_utils import hash_password, parse_hash_metadata, verify_password

DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent / "data" / "password_history.db"
MAX_HISTORY_CHECK = 20


class PasswordHistoryDB:
    """Stores salted scrypt password hashes in SQLite to prevent password reuse."""

    def __init__(self, db_path: Optional[Path | str] = None) -> None:
        self.db_path = Path(db_path) if db_path else DEFAULT_DB_PATH
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with closing(self._connect()) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS password_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL,
                    password_hash TEXT NOT NULL,
                    strength_score INTEGER NOT NULL,
                    strength_label TEXT NOT NULL,
                    entropy_bits REAL NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_password_history_user
                ON password_history (username, id DESC)
                """
            )
            conn.commit()

    @staticmethod
    def _normalize_user(username: str) -> str:
        clean = (username or "").strip().lower()
        return clean if clean else "demo_user"

    def check_reuse(
        self,
        username: str,
        password: str,
        limit: int = MAX_HISTORY_CHECK,
    ) -> Optional[Dict[str, object]]:
        """Return matching history record metadata if password was used before."""
        if not password:
            return None

        user = self._normalize_user(username)
        with closing(self._connect()) as conn:
            rows = conn.execute(
                """
                SELECT id, password_hash, strength_score, strength_label, created_at
                FROM password_history
                WHERE username = ?
                ORDER BY id DESC
                LIMIT ?
                """,
                (user, limit),
            ).fetchall()

        for row in rows:
            if verify_password(password, row["password_hash"]):
                return {
                    "id": row["id"],
                    "matched_at": row["created_at"],
                    "strength_label": row["strength_label"],
                    "strength_score": row["strength_score"],
                }
        return None

    def save_password(
        self,
        username: str,
        password: str,
        strength_score: int,
        strength_label: str,
        entropy_bits: float,
    ) -> Dict[str, object]:
        """Reject reused passwords; otherwise store a new salted scrypt hash."""
        user = self._normalize_user(username)
        match = self.check_reuse(user, password)
        if match is not None:
            return {
                "saved": False,
                "reason": "reused",
                "message": (
                    f"Password reuse blocked: matches an entry saved on "
                    f"{match['matched_at'][:19].replace('T', ' ')} UTC."
                ),
                "match": match,
            }

        pw_hash = hash_password(password)
        created_at = datetime.now(timezone.utc).isoformat()

        with closing(self._connect()) as conn:
            cursor = conn.execute(
                """
                INSERT INTO password_history (
                    username, password_hash, strength_score, strength_label, entropy_bits, created_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (user, pw_hash, int(strength_score), strength_label, float(entropy_bits), created_at),
            )
            entry_id = cursor.lastrowid
            conn.commit()

        return {
            "saved": True,
            "message": "Salted scrypt hash saved to history database (no plaintext stored).",
            "entry": {
                "id": entry_id,
                "username": user,
                "strength_score": int(strength_score),
                "strength_label": strength_label,
                "entropy_bits": round(float(entropy_bits), 1),
                "created_at": created_at,
                **parse_hash_metadata(pw_hash),
            },
        }

    def get_history(self, username: str, limit: int = 25) -> List[Dict[str, object]]:
        """Return safe hash metadata for a user's stored password history."""
        user = self._normalize_user(username)
        with closing(self._connect()) as conn:
            rows = conn.execute(
                """
                SELECT id, username, password_hash, strength_score, strength_label, entropy_bits, created_at
                FROM password_history
                WHERE username = ?
                ORDER BY id DESC
                LIMIT ?
                """,
                (user, limit),
            ).fetchall()

        results: List[Dict[str, object]] = []
        for row in rows:
            results.append({
                "id": row["id"],
                "username": row["username"],
                "strength_score": row["strength_score"],
                "strength_label": row["strength_label"],
                "entropy_bits": round(float(row["entropy_bits"]), 1),
                "created_at": row["created_at"],
                **parse_hash_metadata(row["password_hash"]),
            })
        return results

    def clear_history(self, username: str) -> int:
        """Delete stored password history for a specific user."""
        user = self._normalize_user(username)
        with closing(self._connect()) as conn:
            cursor = conn.execute(
                "DELETE FROM password_history WHERE username = ?",
                (user,),
            )
            conn.commit()
            return cursor.rowcount

    def get_stats(self) -> Dict[str, int]:
        """Return aggregate counts across the history database."""
        with closing(self._connect()) as conn:
            total_entries = conn.execute(
                "SELECT COUNT(*) FROM password_history"
            ).fetchone()[0]
            total_users = conn.execute(
                "SELECT COUNT(DISTINCT username) FROM password_history"
            ).fetchone()[0]
        return {"total_entries": total_entries, "total_users": total_users}
