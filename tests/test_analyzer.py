"""Unit and API integration tests for Password Strength Analyzer."""

from __future__ import annotations

import json
import sqlite3
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from contextlib import closing
from pathlib import Path

from analyzer import (
    analyze_password,
    build_crypto_demo,
    generate_passphrase,
    generate_password,
    hash_password,
    suggest_alternatives,
    verify_password,
)
from analyzer.db import PasswordHistoryDB
from analyzer.generator import AMBIGUOUS_CHARS
from app import create_server


class TestAnalyzerEngine(unittest.TestCase):
    def test_empty_password(self) -> None:
        res = analyze_password("")
        self.assertTrue(res["empty"])
        self.assertEqual(res["score"], 0)
        self.assertEqual(res["rating"], "Empty")

    def test_common_and_leetspeak_passwords_are_very_weak(self) -> None:
        for pw in ("password123", "123456", "P@ssw0rd"):
            res = analyze_password(pw)
            self.assertLessEqual(res["score"], 18, f"Expected low score for {pw}")
            self.assertEqual(res["rating"], "Very Weak")
            self.assertTrue(any("common" in w.lower() for w in res["warnings"]))

    def test_keyboard_sequence_repeat_and_date_detection(self) -> None:
        res = analyze_password("Qwerty1234aaaa2025!")
        joined = " ".join(res["warnings"]).lower()
        self.assertIn("keyboard", joined)
        self.assertIn("sequential", joined)
        self.assertIn("repeated", joined)
        self.assertIn("year or date", joined)

    def test_username_overlap_flagged(self) -> None:
        res = analyze_password("AliceSuper!92", username="alice.smith")
        self.assertTrue(res["context_overlap"])
        self.assertTrue(any("alice" in w.lower() for w in res["warnings"]))

    def test_strong_random_and_passphrase_score_high(self) -> None:
        strong = analyze_password("xR9#kL2$vP7!qW4@mN")
        self.assertGreaterEqual(strong["score"], 85)
        self.assertEqual(strong["rating"], "Very Strong")
        self.assertGreater(strong["effective_entropy_bits"], 80)

        phrase = analyze_password("Canyon-Velvet47-Orbit-Beacon!")
        self.assertGreaterEqual(phrase["score"], 85)

    def test_reused_flag_caps_score(self) -> None:
        res = analyze_password("xR9#kL2$vP7!qW4@mN", reused=True)
        self.assertTrue(res["reused"])
        self.assertLessEqual(res["score"], 25)
        self.assertTrue(any("reuse" in w.lower() for w in res["warnings"]))

    def test_shannon_entropy_increases_with_variety(self) -> None:
        low = analyze_password("aaaaaaaaaaaa")
        high = analyze_password("aB3$eF7*iJ9!")
        self.assertGreater(high["shannon_entropy_per_char"], low["shannon_entropy_per_char"])


class TestGenerator(unittest.TestCase):
    def test_random_password_constraints(self) -> None:
        pw = generate_password(
            length=22,
            use_lower=True,
            use_upper=True,
            use_digits=True,
            use_symbols=True,
            exclude_ambiguous=True,
        )
        self.assertEqual(len(pw), 22)
        self.assertTrue(any(c.islower() for c in pw))
        self.assertTrue(any(c.isupper() for c in pw))
        self.assertTrue(any(c.isdigit() for c in pw))
        self.assertTrue(any(not c.isalnum() for c in pw))
        self.assertFalse(any(c in AMBIGUOUS_CHARS for c in pw))

    def test_passphrase_generation(self) -> None:
        phrase = generate_passphrase(word_count=5, separator="_", include_number=True, include_symbol=True)
        self.assertEqual(len(phrase.split("_")), 5)
        self.assertTrue(any(c.isdigit() for c in phrase))
        self.assertTrue(phrase[-1] in "!@#$%&*?")

    def test_suggest_alternatives_are_strong(self) -> None:
        alts = suggest_alternatives("password", count=3)
        self.assertEqual(len(alts), 3)
        for alt in alts:
            self.assertGreaterEqual(alt["score"], 85)


class TestCryptoAndDB(unittest.TestCase):
    def test_scrypt_salting_and_verification(self) -> None:
        h1 = hash_password("MyStr0ng!Pass")
        h2 = hash_password("MyStr0ng!Pass")
        self.assertNotEqual(h1, h2, "Unique random salts must produce different hashes")
        self.assertTrue(h1.startswith("scrypt$"))
        self.assertTrue(verify_password("MyStr0ng!Pass", h1))
        self.assertTrue(verify_password("MyStr0ng!Pass", h2))
        self.assertFalse(verify_password("WrongPass!", h1))
        self.assertFalse(verify_password("MyStr0ng!Pass", "invalid$hash"))

    def test_crypto_demo_output(self) -> None:
        demo = build_crypto_demo("DemoPass!2026")
        self.assertEqual(len(demo["unsalted_sha256"]), 64)
        self.assertEqual(len(demo["salted_sha256"]), 64)
        self.assertNotEqual(demo["unsalted_sha256"], demo["salted_sha256"])
        self.assertTrue(demo["scrypt_hash"].startswith("scrypt$"))

    def test_sqlite_history_prevents_reuse_and_hides_plaintext(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "history.db"
            db = PasswordHistoryDB(db_path=db_path)

            secret_pw = "Unique!Vault#Password99"
            first = db.save_password("alice", secret_pw, 92, "Very Strong", 110.5)
            self.assertTrue(first["saved"])

            # Reuse blocked for same user
            second = db.save_password("alice", secret_pw, 92, "Very Strong", 110.5)
            self.assertFalse(second["saved"])
            self.assertEqual(second["reason"], "reused")
            self.assertIsNotNone(db.check_reuse("alice", secret_pw))

            # Different user is isolated
            self.assertIsNone(db.check_reuse("bob", secret_pw))

            # Ensure plaintext is never stored in SQLite
            with closing(sqlite3.connect(str(db_path))) as conn:
                rows = conn.execute("SELECT password_hash FROM password_history").fetchall()
            self.assertEqual(len(rows), 1)
            self.assertNotIn(secret_pw, rows[0][0])
            self.assertTrue(rows[0][0].startswith("scrypt$"))

            # Clear removes entries
            self.assertEqual(db.clear_history("alice"), 1)
            self.assertEqual(len(db.get_history("alice")), 0)


class TestHTTPAPI(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        cls.db_path = Path(cls._tmp.name) / "api_test.db"
        cls.server = create_server(host="127.0.0.1", port=0, db_path=cls.db_path)
        cls.port = cls.server.server_address[1]
        cls.base = f"http://127.0.0.1:{cls.port}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)
        cls._tmp.cleanup()

    def _request(self, method: str, path: str, body: dict | None = None):
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Content-Type": "application/json"} if body is not None else {}
        req = urllib.request.Request(f"{self.base}{path}", data=data, headers=headers, method=method)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req, timeout=5) as resp:
                raw = resp.read().decode("utf-8")
                return resp.status, json.loads(raw) if resp.headers.get("Content-Type", "").startswith("application/json") else raw
        except urllib.error.HTTPError as err:
            raw = err.read().decode("utf-8")
            return err.code, json.loads(raw) if raw.startswith("{") else raw

    def test_full_api_lifecycle(self) -> None:
        status, health = self._request("GET", "/api/health")
        self.assertEqual(status, 200, f"Unexpected health response: {health}")
        self.assertEqual(health["status"], "ok")

        # Serve index page
        status, html = self._request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("Password Strength Analyzer", html)

        # Generate password
        status, gen = self._request("POST", "/api/generate", {"mode": "random", "length": 18})
        self.assertEqual(status, 200)
        pw = gen["password"]
        self.assertEqual(len(pw), 18)

        # Save to vault -> 201 Created
        status, saved = self._request("POST", "/api/vault/save", {"username": "tester", "password": pw})
        self.assertEqual(status, 201)
        self.assertTrue(saved["saved"])

        # Re-save same password -> 409 Conflict
        status, dup = self._request("POST", "/api/vault/save", {"username": "tester", "password": pw})
        self.assertEqual(status, 409)
        self.assertFalse(dup["saved"])

        # Analyze detects reuse against DB
        status, analyzed = self._request("POST", "/api/analyze", {"username": "tester", "password": pw})
        self.assertEqual(status, 200)
        self.assertTrue(analyzed["analysis"]["reused"])
        self.assertEqual(len(analyzed["alternatives"]), 3)
        self.assertTrue(analyzed["crypto"]["scrypt_hash"].startswith("scrypt$"))

        # Clear history
        status, cleared = self._request("DELETE", "/api/vault/clear?user=tester")
        self.assertEqual(status, 200)
        self.assertEqual(cleared["deleted_count"], 1)

        # History now empty
        status, hist = self._request("GET", "/api/vault/history?user=tester")
        self.assertEqual(status, 200)
        self.assertEqual(hist["count"], 0)


if __name__ == "__main__":
    unittest.main()
