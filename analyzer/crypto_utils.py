"""Cryptography helpers for password hashing, verification, and education."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from typing import Dict, Optional

# OWASP-friendly interactive scrypt parameters using Python's stdlib hashlib.scrypt
SCRYPT_N = 16384  # CPU/memory cost parameter (2^14)
SCRYPT_R = 8      # Block size
SCRYPT_P = 1      # Parallelization factor
SCRYPT_DKLEN = 32 # 256-bit derived key
SALT_BYTES = 16   # 128-bit cryptographic random salt


def generate_salt(length: int = SALT_BYTES) -> bytes:
    """Return cryptographically secure random salt bytes."""
    return secrets.token_bytes(length)


def hash_password(
    password: str,
    salt: Optional[bytes] = None,
    n: int = SCRYPT_N,
    r: int = SCRYPT_R,
    p: int = SCRYPT_P,
    dklen: int = SCRYPT_DKLEN,
) -> str:
    """Hash a password using salted scrypt and return a PHC-style string.

    Format: scrypt$n$r$p$<salt_b64>$<digest_b64>
    """
    if salt is None:
        salt = generate_salt()

    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=n,
        r=r,
        p=p,
        dklen=dklen,
        maxmem=64 * 1024 * 1024,
    )
    salt_b64 = base64.b64encode(salt).decode("ascii")
    digest_b64 = base64.b64encode(digest).decode("ascii")
    return f"scrypt${n}${r}${p}${salt_b64}${digest_b64}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a password against a stored scrypt hash in constant time."""
    try:
        parts = stored_hash.split("$")
        if len(parts) != 6 or parts[0] != "scrypt":
            return False

        n = int(parts[1])
        r = int(parts[2])
        p = int(parts[3])
        salt = base64.b64decode(parts[4].encode("ascii"))
        expected_digest = base64.b64decode(parts[5].encode("ascii"))

        candidate_digest = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=n,
            r=r,
            p=p,
            dklen=len(expected_digest),
            maxmem=64 * 1024 * 1024,
        )
        # Constant-time comparison prevents timing side-channel attacks.
        return hmac.compare_digest(candidate_digest, expected_digest)
    except (ValueError, TypeError):
        return False


def parse_hash_metadata(stored_hash: str) -> Dict[str, object]:
    """Return safe, display-ready metadata parsed from a stored scrypt hash."""
    parts = stored_hash.split("$")
    if len(parts) != 6 or parts[0] != "scrypt":
        return {"algorithm": "unknown", "preview": stored_hash[:18] + "..."}

    _, n, r, p, salt_b64, digest_b64 = parts
    return {
        "algorithm": "scrypt",
        "params": f"N={n}, r={r}, p={p}",
        "salt_preview": salt_b64[:12] + "...",
        "digest_preview": digest_b64[:16] + "...",
    }


def build_crypto_demo(password: str) -> Dict[str, object]:
    """Build educational hash comparisons for the Cryptography Lab view.

    Note: We never persist the plaintext password. For quick live feedback while
    typing, the demo returns unsalted SHA-256 (to illustrate rainbow-table risk),
    salted SHA-256, and a real salted scrypt KDF hash.
    """
    if not password:
        return {
            "unsalted_sha256": "",
            "salted_sha256": "",
            "salted_sha256_salt": "",
            "scrypt_hash": "",
            "scrypt_params": f"N={SCRYPT_N}, r={SCRYPT_R}, p={SCRYPT_P}, dklen={SCRYPT_DKLEN}",
            "salt_bits": SALT_BYTES * 8,
            "comparison_method": "hmac.compare_digest (constant-time)",
        }

    raw = password.encode("utf-8")
    salt = generate_salt()
    salt_hex = salt.hex()

    unsalted_sha256 = hashlib.sha256(raw).hexdigest()
    salted_sha256 = hashlib.sha256(salt + raw).hexdigest()
    scrypt_hash = hash_password(password, salt=salt)

    return {
        "unsalted_sha256": unsalted_sha256,
        "salted_sha256": salted_sha256,
        "salted_sha256_salt": salt_hex,
        "scrypt_hash": scrypt_hash,
        "scrypt_params": f"N={SCRYPT_N}, r={SCRYPT_R}, p={SCRYPT_P}, dklen={SCRYPT_DKLEN}",
        "salt_bits": SALT_BYTES * 8,
        "comparison_method": "hmac.compare_digest (constant-time)",
    }
