"""Core password strength evaluation engine."""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Dict, List, Optional, Tuple

# Curated list of commonly breached / weak base passwords & words.
COMMON_PASSWORDS = {
    "password", "password1", "password123", "passw0rd", "p@ssword", "p@ssw0rd",
    "123456", "1234567", "12345678", "123456789", "1234567890", "0123456789",
    "654321", "987654321", "111111", "000000", "222222", "123123", "123321",
    "qwerty", "qwerty123", "qwertyuiop", "azerty", "asdfgh", "asdfghjkl",
    "zxcvbn", "zxcvbnm", "admin", "admin123", "administrator", "root", "toor",
    "letmein", "welcome", "welcome1", "monkey", "dragon", "master", "sunshine",
    "princess", "football", "baseball", "superman", "batman", "trustno1",
    "iloveyou", "love", "lovely", "secret", "shadow", "michael", "charlie",
    "andrew", "jessica", "login", "guest", "test", "testing", "demo", "sample",
    "default", "changeme", "access", "security", "cyber", "hacker", "india",
    "india123", "starwars", "pokemon", "minecraft", "naruto", "coffee",
    "cookie", "butter", "flower", "summer", "winter", "spring", "autumn",
    "hello", "hello123", "abc123", "abcd1234", "qazwsx", "1qaz2wsx", "1q2w3e4r",
    "pass", "pass123", "pwd", "temp", "temp123", "user", "user123",
    "company", "office", "internet", "computer", "network", "system",
    "freedom", "forever", "whatever", "nothing", "something", "anything",
    "ninja", "mustang", "pepper", "ginger", "buster", "jordan", "thomas",
}

COMMON_WORDS = {
    "password", "admin", "welcome", "letmein", "qwerty", "iloveyou", "secret",
    "dragon", "monkey", "master", "sunshine", "football", "baseball", "login",
    "hello", "world", "india", "summer", "winter", "spring", "autumn",
    "system", "office", "coffee", "cookie", "shadow", "flower", "prince",
    "princess", "hacker", "security", "testing", "default", "changeme",
    "super", "happy", "lucky", "angel", "star", "moon", "home", "work",
    "love", "life", "good", "best", "cool", "fire", "king", "queen",
}

KEYBOARD_ROWS = (
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "1234567890",
    "!@#$%^&*()",
    "qazwsxedcrfvtgbyhnujmikolp",
)

LEET_MAP = str.maketrans({
    "@": "a",
    "4": "a",
    "8": "b",
    "(": "c",
    "3": "e",
    "6": "g",
    "9": "g",
    "#": "h",
    "!": "i",
    "1": "l",
    "0": "o",
    "$": "s",
    "5": "s",
    "7": "t",
    "+": "t",
    "2": "z",
})


def _normalize_leet(text: str) -> str:
    """Convert common leetspeak substitutions back to ASCII letters."""
    return text.lower().translate(LEET_MAP)


def _find_keyboard_sequences(password: str, min_len: int = 4) -> List[str]:
    """Detect horizontal or common keyboard walks (forward and reverse)."""
    lowered = password.lower()
    found: List[str] = []
    seen = set()

    for row in KEYBOARD_ROWS:
        variants = (row, row[::-1])
        for variant in variants:
            for start in range(len(variant) - min_len + 1):
                chunk = variant[start : start + min_len]
                if chunk in lowered and chunk not in seen:
                    found.append(chunk)
                    seen.add(chunk)
                    if len(found) >= 3:
                        return found
    return found


def _find_sequential_runs(password: str, min_len: int = 4) -> List[str]:
    """Detect ascending or descending alphanumeric runs like abcd or 4321."""
    found: List[str] = []
    seen = set()
    length = len(password)
    if length < min_len:
        return found

    lowered = password.lower()
    i = 0
    while i <= length - min_len:
        if not lowered[i].isalnum():
            i += 1
            continue

        step = ord(lowered[i + 1]) - ord(lowered[i])
        if step in (1, -1) and lowered[i + 1].isalnum():
            j = i + 2
            while (
                j < length
                and lowered[j].isalnum()
                and ord(lowered[j]) - ord(lowered[j - 1]) == step
                and ((lowered[j].isdigit() and lowered[j - 1].isdigit())
                     or (lowered[j].isalpha() and lowered[j - 1].isalpha()))
            ):
                j += 1
            if (j - i) >= min_len:
                segment = password[i:j]
                key = segment.lower()
                if key not in seen:
                    found.append(segment)
                    seen.add(key)
                i = j
                continue
        i += 1

    return found


def _find_repeats(password: str) -> List[str]:
    """Detect repeated single characters (aaa+) or repeated chunks (abcabc)."""
    issues: List[str] = []
    for match in re.finditer(r"(.)\1{2,}", password):
        issues.append(match.group(0))
        if len(issues) >= 2:
            break

    chunk_match = re.search(r"(.{2,6})\1+", password.lower())
    if chunk_match:
        snippet = chunk_match.group(0)
        if snippet not in issues:
            issues.append(snippet)

    return issues


def _find_date_patterns(password: str) -> List[str]:
    """Detect 4-digit years (1950-2039) or compact date patterns like 12051999."""
    matches: List[str] = []
    for match in re.finditer(r"(?<!\d)(?:19[5-9]\d|20[0-3]\d)(?!\d)", password):
        val = match.group(0)
        if val not in matches:
            matches.append(val)
    if re.search(r"(?:0[1-9]|[12]\d|3[01])(?:0[1-9]|1[0-2])(?:19|20)?\d{2}", password):
        if "date-like digits" not in matches:
            matches.append("date-like digits")
    return matches[:2]


def _shannon_entropy_per_char(password: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not password:
        return 0.0
    counts = Counter(password)
    length = len(password)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _character_pool_size(password: str) -> Tuple[int, Dict[str, int]]:
    """Compute alphabet pool size and character category counts."""
    counts = {
        "lowercase": sum(1 for c in password if c.islower() and c.isascii()),
        "uppercase": sum(1 for c in password if c.isupper() and c.isascii()),
        "digits": sum(1 for c in password if c.isdigit() and c.isascii()),
        "symbols": sum(1 for c in password if c.isascii() and not c.isalnum()),
        "unicode": sum(1 for c in password if not c.isascii()),
    }
    pool = 0
    if counts["lowercase"] > 0:
        pool += 26
    if counts["uppercase"] > 0:
        pool += 26
    if counts["digits"] > 0:
        pool += 10
    if counts["symbols"] > 0:
        pool += 33
    if counts["unicode"] > 0:
        pool += 100
    return pool, counts


def _format_duration(seconds: float) -> str:
    """Format crack time estimates into human-readable units."""
    if seconds < 0.001:
        return "Instant (< 1 ms)"
    if seconds < 1:
        return f"{seconds * 1000:.0f} ms"
    if seconds < 60:
        return f"{seconds:.1f} seconds"
    minutes = seconds / 60
    if minutes < 60:
        return f"{minutes:.1f} minutes"
    hours = minutes / 60
    if hours < 24:
        return f"{hours:.1f} hours"
    days = hours / 24
    if days < 365:
        return f"{days:.1f} days"
    years = days / 365.25
    if years < 1_000:
        return f"{years:.1f} years"
    if years < 1_000_000:
        return f"{years / 1_000:.1f} thousand years"
    if years < 1_000_000_000:
        return f"{years / 1_000_000:.1f} million years"
    if years < 1_000_000_000_000:
        return f"{years / 1_000_000_000:.1f} billion years"
    return "Centuries beyond universe age"


def _estimate_crack_times(effective_entropy_bits: float) -> List[Dict[str, str]]:
    """Estimate average brute-force crack time (0.5 * 2^H / rate) for 4 scenarios."""
    # Cap exponent to avoid overflow while remaining astronomically large.
    capped_bits = min(effective_entropy_bits, 200.0)
    avg_guesses = 0.5 * (2.0 ** capped_bits)

    scenarios = [
        ("Online (rate-limited)", "10 guesses / sec", 10.0, "Login form with lockout / throttling"),
        ("Online (unthrottled)", "1,000 guesses / sec", 1_000.0, "Endpoint without rate limiting"),
        ("Offline (slow KDF)", "10,000 guesses / sec", 10_000.0, "Leaked DB hashed with scrypt / bcrypt / Argon2"),
        ("Offline (fast GPU)", "100 billion guesses / sec", 1e11, "Leaked DB hashed with raw SHA-256 / MD5"),
    ]

    results = []
    for name, rate_label, rate, description in scenarios:
        seconds = avg_guesses / rate
        results.append({
            "scenario": name,
            "rate": rate_label,
            "duration": _format_duration(seconds),
            "description": description,
            "seconds_log10": round(math.log10(max(seconds, 1e-6)), 2),
        })
    return results


def _rating_from_score(score: int) -> Tuple[str, str]:
    """Map numeric 0-100 score to (label, color_key)."""
    if score < 25:
        return "Very Weak", "very-weak"
    if score < 45:
        return "Weak", "weak"
    if score < 65:
        return "Fair", "fair"
    if score < 85:
        return "Strong", "strong"
    return "Very Strong", "very-strong"


def analyze_password(
    password: str,
    username: str = "",
    reused: Optional[bool] = None,
) -> Dict[str, object]:
    """Evaluate password strength, complexity, uniqueness, entropy, and guidance."""
    if not password:
        return {
            "empty": True,
            "score": 0,
            "rating": "Empty",
            "rating_key": "empty",
            "length": 0,
            "unique_chars": 0,
            "unique_ratio": 0.0,
            "pool_size": 0,
            "pool_entropy_bits": 0.0,
            "effective_entropy_bits": 0.0,
            "shannon_entropy_per_char": 0.0,
            "shannon_entropy_total": 0.0,
            "counts": {
                "lowercase": 0,
                "uppercase": 0,
                "digits": 0,
                "symbols": 0,
                "unicode": 0,
            },
            "checks": [],
            "warnings": [],
            "suggestions": [
                "Start typing a password or use the Generator tab to create a strong one.",
                "Aim for at least 12–16 characters mixing letters, numbers, and symbols (or a 4+ word passphrase).",
            ],
            "crack_times": [],
            "reused": bool(reused) if reused is not None else False,
            "context_overlap": False,
        }

    length = len(password)
    lowered = password.lower()
    leet_norm = _normalize_leet(password)
    pool_size, counts = _character_pool_size(password)
    unique_chars = len(set(password))
    unique_ratio = round(unique_chars / length, 2)

    shannon_per_char = _shannon_entropy_per_char(password)
    shannon_total = shannon_per_char * length
    pool_entropy = length * math.log2(pool_size) if pool_size > 0 else 0.0

    # --- Uniqueness & Pattern Analysis ---
    warnings: List[str] = []
    suggestions: List[str] = []
    penalty = 0
    entropy_penalty = 0.0

    is_exact_common = lowered in COMMON_PASSWORDS or leet_norm in COMMON_PASSWORDS
    matched_words = sorted(
        {
            word
            for word in COMMON_WORDS
            if len(word) >= 4 and (word in lowered or word in leet_norm)
        },
        key=len,
        reverse=True,
    )
    if is_exact_common:
        warnings.append("This is a widely known common password (easily guessed by dictionary attacks).")
        penalty += 45
        entropy_penalty += pool_entropy * 0.72
    elif matched_words:
        top_word = matched_words[0]
        warnings.append(f"Contains a common dictionary word or pattern ('{top_word}').")
        # Less severe on very long passphrases
        if length < 16:
            penalty += 18
            entropy_penalty += 14.0
        else:
            penalty += 6
            entropy_penalty += 6.0

    keyboard_seqs = _find_keyboard_sequences(password)
    if keyboard_seqs:
        warnings.append(f"Contains keyboard walk pattern: {', '.join(repr(s) for s in keyboard_seqs)}.")
        penalty += 16
        entropy_penalty += 12.0 * len(keyboard_seqs)

    seq_runs = _find_sequential_runs(password)
    if seq_runs:
        warnings.append(f"Contains sequential characters: {', '.join(repr(s) for s in seq_runs)}.")
        penalty += 14
        entropy_penalty += 10.0 * len(seq_runs)

    repeats = _find_repeats(password)
    if repeats:
        warnings.append(f"Contains repeated characters or substrings: {', '.join(repr(s) for s in repeats)}.")
        penalty += 12
        entropy_penalty += 8.0 * len(repeats)

    dates = _find_date_patterns(password)
    if dates:
        warnings.append(f"Contains a likely year or date pattern ({', '.join(dates)}).")
        penalty += 8
        entropy_penalty += 6.0

    context_overlap = False
    clean_user = username.strip().lower()
    if clean_user:
        user_tokens = [tok for tok in re.split(r"[^a-z0-9]+", clean_user) if len(tok) >= 3]
        for tok in user_tokens:
            if tok in lowered or tok in leet_norm:
                context_overlap = True
                warnings.append(f"Contains personal/username token ('{tok}'), making targeted guessing easier.")
                penalty += 22
                entropy_penalty += 14.0
                break

    if unique_ratio < 0.55 and length >= 6:
        warnings.append(f"Low character uniqueness ({int(unique_ratio * 100)}% unique characters).")
        penalty += 10
        entropy_penalty += 8.0

    if reused is True:
        warnings.append("Password Reuse Detected: This exact password matches a previous entry in the history database.")
        penalty += 40

    # --- Base Score Computation (0-100) ---
    # Length (up to 40 pts)
    if length < 6:
        length_score = length * 2
    elif length < 8:
        length_score = 12 + (length - 6) * 4
    elif length < 12:
        length_score = 20 + (length - 8) * 3
    elif length < 16:
        length_score = 32 + (length - 12) * 1.5
    else:
        length_score = min(40.0, 38.0 + (length - 16) * 0.5)

    # Character variety (up to 28 pts)
    classes_present = sum(
        1 for key in ("lowercase", "uppercase", "digits", "symbols") if counts[key] > 0
    )
    if counts["unicode"] > 0:
        classes_present = min(4, classes_present + 1)

    variety_score = classes_present * 6
    if classes_present == 4:
        variety_score += 4

    # Uniqueness / character spread (up to 12 pts)
    uniqueness_score = min(12.0, unique_ratio * 12.0)

    # Effective entropy bonus (up to 20 pts)
    effective_entropy = max(1.0, pool_entropy - entropy_penalty)
    if is_exact_common:
        effective_entropy = min(effective_entropy, 14.0)
    entropy_score = min(20.0, effective_entropy / 4.2)

    raw_score = length_score + variety_score + uniqueness_score + entropy_score - penalty
    score = int(max(0, min(100, round(raw_score))))

    # Hard caps for critical failures
    if length < 6:
        score = min(score, 22)
    if is_exact_common:
        score = min(score, 18)
    if reused is True:
        score = min(score, 25)

    rating, rating_key = _rating_from_score(score)

    # --- Actionable Suggestions ---
    if length < 12:
        suggestions.append("Increase length to at least 12–16 characters (length is the biggest boost to entropy).")
    elif length < 16 and score < 85:
        suggestions.append("Extending past 16 characters adds dramatic resistance against offline GPU cracking.")

    if counts["uppercase"] == 0:
        suggestions.append("Add uppercase letters (A–Z) to expand the character pool.")
    if counts["lowercase"] == 0:
        suggestions.append("Add lowercase letters (a–z) to expand the character pool.")
    if counts["digits"] == 0:
        suggestions.append("Include a few non-sequential digits (0–9).")
    if counts["symbols"] == 0 and counts["unicode"] == 0:
        suggestions.append("Include special symbols (e.g., !, #, %, &, _) or consider a 4-word passphrase with separators.")
    if is_exact_common or matched_words:
        suggestions.append("Replace common words or well-known passwords with unpredictable random words or characters.")
    if keyboard_seqs or seq_runs:
        suggestions.append("Break up keyboard walks (like 'qwerty') and sequences (like '1234' or 'abcd').")
    if repeats:
        suggestions.append("Avoid repeating the same character or chunk multiple times.")
    if dates:
        suggestions.append("Avoid predictable years or birthdays; attackers test date ranges first.")
    if context_overlap:
        suggestions.append("Remove your username or personal details from the password.")
    if reused is True:
        suggestions.append("Never reuse an old password — pick one of the freshly generated alternatives below.")
    if not suggestions:
        suggestions.append("Great job! Store this password in a reputable password manager and enable 2FA where available.")

    # --- Structured Checklist ---
    checks = [
        {"id": "length_8", "label": "Minimum 8 characters", "passed": length >= 8, "detail": f"{length} chars"},
        {"id": "length_12", "label": "Recommended 12+ characters", "passed": length >= 12, "detail": f"{length} chars"},
        {"id": "lowercase", "label": "Lowercase letters (a-z)", "passed": counts["lowercase"] > 0, "detail": f"{counts['lowercase']}"},
        {"id": "uppercase", "label": "Uppercase letters (A-Z)", "passed": counts["uppercase"] > 0, "detail": f"{counts['uppercase']}"},
        {"id": "digits", "label": "Numbers (0-9)", "passed": counts["digits"] > 0, "detail": f"{counts['digits']}"},
        {"id": "symbols", "label": "Special symbols (!@#$...)", "passed": (counts["symbols"] + counts["unicode"]) > 0, "detail": f"{counts['symbols'] + counts['unicode']}"},
        {"id": "no_common", "label": "Not a common password / word", "passed": not is_exact_common and (not matched_words or length >= 16), "detail": "Safe" if (not is_exact_common and (not matched_words or length >= 16)) else "Flagged"},
        {"id": "no_patterns", "label": "No keyboard walks or sequences", "passed": not keyboard_seqs and not seq_runs and not repeats, "detail": "Clean" if (not keyboard_seqs and not seq_runs and not repeats) else "Pattern found"},
        {"id": "uniqueness", "label": "Good character uniqueness (>= 55%)", "passed": unique_ratio >= 0.55, "detail": f"{int(unique_ratio * 100)}%"},
    ]
    if clean_user:
        checks.append({
            "id": "no_context",
            "label": "No username/personal info inside",
            "passed": not context_overlap,
            "detail": "Clean" if not context_overlap else "Overlap",
        })
    if reused is not None:
        checks.append({
            "id": "not_reused",
            "label": "Unique vs password history DB",
            "passed": not reused,
            "detail": "Unique" if not reused else "REUSED",
        })

    return {
        "empty": False,
        "score": score,
        "rating": rating,
        "rating_key": rating_key,
        "length": length,
        "unique_chars": unique_chars,
        "unique_ratio": unique_ratio,
        "pool_size": pool_size,
        "pool_entropy_bits": round(pool_entropy, 1),
        "effective_entropy_bits": round(effective_entropy, 1),
        "shannon_entropy_per_char": round(shannon_per_char, 2),
        "shannon_entropy_total": round(shannon_total, 1),
        "counts": counts,
        "checks": checks,
        "warnings": warnings,
        "suggestions": suggestions,
        "crack_times": _estimate_crack_times(effective_entropy),
        "reused": bool(reused) if reused is not None else False,
        "context_overlap": context_overlap,
    }
