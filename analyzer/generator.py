"""Cryptographically secure password & passphrase generator."""

from __future__ import annotations

import secrets
import string
from typing import Dict, List

from .engine import analyze_password

AMBIGUOUS_CHARS = set("Il1O0|`'\"")

# Curated Diceware-inspired word list (all distinct, clean, easy to type).
WORD_LIST = [
    "anchor", "arctic", "arrow", "aspen", "atlas", "aurora", "autumn", "badge",
    "bamboo", "beacon", "bison", "blaze", "boulder", "breeze", "bridge", "bronze",
    "cactus", "canyon", "carbon", "cascade", "castle", "cedar", "cipher", "citadel",
    "clover", "cobalt", "comet", "compass", "condor", "copper", "coral", "cosmos",
    "crater", "crimson", "crystal", "cypress", "dagger", "dawn", "delta", "desert",
    "dolphin", "dragon", "drift", "dune", "eclipse", "ember", "emerald", "engine",
    "falcon", "feather", "ferry", "fjord", "flame", "flint", "forest", "fossil",
    "frost", "galaxy", "garnet", "geyser", "glacier", "granite", "grove", "harbor",
    "harvest", "hawk", "hazel", "horizon", "indigo", "island", "ivory", "jaguar",
    "jasper", "jungle", "kayak", "kernel", "kestrel", "kinetic", "knight", "lagoon",
    "lantern", "laurel", "ledger", "lemon", "lichen", "lilac", "linden", "lotus",
    "lunar", "magnet", "mango", "maple", "marble", "meadow", "meteor", "mirage",
    "monarch", "mosaic", "moss", "nebula", "nectar", "nimbus", "nomad", "north",
    "nova", "nutmeg", "oak", "oasis", "obsidian", "ocean", "olive", "onyx",
    "opal", "orbit", "orchid", "osprey", "otter", "oxygen", "paddle", "panther",
    "papaya", "pebble", "pelican", "pepper", "phantom", "phoenix", "pine", "planet",
    "plasma", "plover", "plum", "polar", "prairie", "prism", "pulse", "puma",
    "quartz", "quiver", "radar", "raven", "redwood", "reef", "relay", "ridge",
    "ripple", "river", "rocket", "ruby", "saddle", "safari", "saffron", "sage",
    "salmon", "sapphire", "saturn", "scarlet", "scroll", "sequoia", "shadow", "shield",
    "sierra", "signal", "silver", "skyline", "slate", "solar", "sonar", "sparrow",
    "sphere", "spice", "spruce", "star", "steel", "stone", "storm", "stream",
    "summit", "sunset", "swift", "symbol", "taiga", "tango", "tempest", "terra",
    "thistle", "thunder", "tiger", "timber", "topaz", "torch", "trail", "tundra",
    "turbine", "turtle", "twilight", "umber", "unicorn", "valley", "vapor", "vector",
    "velvet", "vertex", "vessel", "violet", "voyage", "walnut", "wave", "willow",
    "wizard", "wolf", "wrench", "yarrow", "zenith", "zephyr", "zinc", "zodiac",
]

SAFE_SYMBOLS = "!@#$%^&*-_+=?"


def generate_password(
    length: int = 16,
    use_lower: bool = True,
    use_upper: bool = True,
    use_digits: bool = True,
    use_symbols: bool = True,
    exclude_ambiguous: bool = False,
) -> str:
    """Generate a cryptographically secure random password using `secrets`."""
    length = max(8, min(64, int(length)))

    pools: List[str] = []
    if use_lower:
        pools.append(string.ascii_lowercase)
    if use_upper:
        pools.append(string.ascii_uppercase)
    if use_digits:
        pools.append(string.digits)
    if use_symbols:
        pools.append(SAFE_SYMBOLS)

    if not pools:
        pools = [string.ascii_lowercase, string.ascii_uppercase, string.digits, SAFE_SYMBOLS]

    if exclude_ambiguous:
        cleaned = []
        for p in pools:
            filtered = "".join(ch for ch in p if ch not in AMBIGUOUS_CHARS)
            if filtered:
                cleaned.append(filtered)
        pools = cleaned or pools

    # Guarantee at least one character from each selected category
    chars = [secrets.choice(pool) for pool in pools]
    combined = "".join(pools)

    while len(chars) < length:
        chars.append(secrets.choice(combined))

    # Cryptographically secure Fisher-Yates shuffle
    for i in range(len(chars) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        chars[i], chars[j] = chars[j], chars[i]

    return "".join(chars[:length])


def generate_passphrase(
    word_count: int = 4,
    separator: str = "-",
    capitalize: bool = True,
    include_number: bool = True,
    include_symbol: bool = True,
) -> str:
    """Generate a memorable high-entropy Diceware-style passphrase."""
    word_count = max(3, min(8, int(word_count)))
    chosen = [secrets.choice(WORD_LIST) for _ in range(word_count)]

    if capitalize:
        chosen = [word.capitalize() for word in chosen]

    if include_number:
        num = str(secrets.randbelow(90) + 10)  # 2-digit number
        idx = secrets.randbelow(len(chosen))
        chosen[idx] = f"{chosen[idx]}{num}"

    phrase = separator.join(chosen)
    if include_symbol:
        phrase += secrets.choice("!@#$%&*?")

    return phrase


def suggest_alternatives(base_password: str = "", count: int = 3) -> List[Dict[str, object]]:
    """Suggest stronger password alternatives (random + memorable + hybrid)."""
    suggestions: List[Dict[str, object]] = []

    # 1. Balanced strong random password (16 chars)
    rand_16 = generate_password(length=16, use_lower=True, use_upper=True, use_digits=True, use_symbols=True)
    eval_16 = analyze_password(rand_16)
    suggestions.append({
        "type": "Strong Random (16 chars)",
        "password": rand_16,
        "score": eval_16["score"],
        "rating": eval_16["rating"],
        "entropy_bits": eval_16["effective_entropy_bits"],
    })

    # 2. High-entropy random password (20 chars, no ambiguous chars for easier reading)
    rand_20 = generate_password(
        length=20,
        use_lower=True,
        use_upper=True,
        use_digits=True,
        use_symbols=True,
        exclude_ambiguous=True,
    )
    eval_20 = analyze_password(rand_20)
    suggestions.append({
        "type": "Ultra-Strong (20 chars, clear)",
        "password": rand_20,
        "score": eval_20["score"],
        "rating": eval_20["rating"],
        "entropy_bits": eval_20["effective_entropy_bits"],
    })

    # 3. Memorable Diceware-style passphrase (4 words + number + symbol)
    phrase = generate_passphrase(word_count=4, separator="-", capitalize=True, include_number=True, include_symbol=True)
    eval_phrase = analyze_password(phrase)
    suggestions.append({
        "type": "Memorable Passphrase (4 words)",
        "password": phrase,
        "score": eval_phrase["score"],
        "rating": eval_phrase["rating"],
        "entropy_bits": eval_phrase["effective_entropy_bits"],
    })

    # 4. Optional extra hybrid if caller wants more than 3
    if count >= 4:
        phrase_5 = generate_passphrase(word_count=5, separator=".", capitalize=True, include_number=True, include_symbol=True)
        eval_p5 = analyze_password(phrase_5)
        suggestions.append({
            "type": "Long Passphrase (5 words)",
            "password": phrase_5,
            "score": eval_p5["score"],
            "rating": eval_p5["rating"],
            "entropy_bits": eval_p5["effective_entropy_bits"],
        })

    return suggestions[:count]
