"""Command-line interface for the Password Strength Analyzer."""

from __future__ import annotations

import argparse
import getpass
import sys

from analyzer import (
    analyze_password,
    build_crypto_demo,
    suggest_alternatives,
)
from analyzer.db import PasswordHistoryDB


def print_report(password: str, username: str, save: bool, show_crypto: bool) -> None:
    db = PasswordHistoryDB()
    match = db.check_reuse(username, password)
    result = analyze_password(password, username=username, reused=match is not None)

    bar_len = 28
    filled = int(round((result["score"] / 100) * bar_len))
    bar = "#" * filled + "-" * (bar_len - filled)

    print("\n" + "=" * 62)
    print("  PASSWORD STRENGTH REPORT")
    print("=" * 62)
    print(f"  Score            : {result['score']} / 100  [{bar}]  {result['rating']}")
    print(f"  Length           : {result['length']} chars ({result['unique_chars']} unique, {int(result['unique_ratio']*100)}%)")
    print(f"  Effective Entropy: {result['effective_entropy_bits']} bits (Raw pool: {result['pool_entropy_bits']} bits)")
    print(f"  Shannon Entropy  : {result['shannon_entropy_total']} bits ({result['shannon_entropy_per_char']} bits/char)")
    print(f"  Reused (DB)      : {'YES — MATCHES PREVIOUS PASSWORD' if result['reused'] else 'No (Unique)'}")

    if result["warnings"]:
        print("\n  Warnings:")
        for w in result["warnings"]:
            print(f"    [!] {w}")

    print("\n  Checks:")
    for c in result["checks"]:
        mark = "PASS" if c["passed"] else "FAIL"
        print(f"    [{mark}] {c['label']} ({c['detail']})")

    print("\n  Estimated Crack Times:")
    for ct in result["crack_times"]:
        print(f"    - {ct['scenario']:<22}: {ct['duration']} ({ct['rate']})")

    print("\n  Suggestions:")
    for s in result["suggestions"]:
        print(f"    * {s}")

    print("\n  Stronger Alternatives:")
    for alt in suggest_alternatives(password, count=3):
        print(f"    - {alt['type']:<32}: {alt['password']}  ({alt['score']}/100, {alt['entropy_bits']} bits)")

    if show_crypto:
        demo = build_crypto_demo(password)
        print("\n  Cryptography Demo:")
        print(f"    Unsalted SHA-256 : {demo['unsalted_sha256']}")
        print(f"    Salt (128-bit)   : {demo['salted_sha256_salt']}")
        print(f"    Salted SHA-256   : {demo['salted_sha256']}")
        print(f"    Salted scrypt    : {demo['scrypt_hash']}")

    if save:
        saved = db.save_password(
            username=username,
            password=password,
            strength_score=int(result["score"]),
            strength_label=str(result["rating"]),
            entropy_bits=float(result["effective_entropy_bits"]),
        )
        print(f"\n  Vault Action     : {saved['message']}")

    print("=" * 62 + "\n")


def main() -> int:
    parser = argparse.ArgumentParser(description="Evaluate password strength from the terminal.")
    parser.add_argument("password", nargs="?", help="Password to evaluate (omit for hidden prompt).")
    parser.add_argument("--user", default="demo_user", help="Username context for personal-info & reuse checks.")
    parser.add_argument("--save", action="store_true", help="Save salted scrypt hash to SQLite history if unique.")
    parser.add_argument("--crypto", action="store_true", help="Print SHA-256 vs salted scrypt demo hashes.")
    args = parser.parse_args()

    password = args.password
    if password is None:
        password = getpass.getpass("Enter password to analyze (hidden): ")

    if not password:
        print("Error: password cannot be empty.", file=sys.stderr)
        return 1

    print_report(password, username=args.user, save=args.save, show_crypto=args.crypto)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
