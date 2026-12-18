# Password Strength Analyzer & Cryptography Lab

A full-featured, local-first **Password Strength Analyzer** built with Python (zero external dependencies) and an interactive dark-mode web UI. Evaluates password length, complexity, uniqueness, entropy, and crack resistance, suggests stronger CSPRNG-generated alternatives, prevents password reuse via a **SQLite database storing salted `scrypt` hashes**, and includes a live **Cryptography Lab**.

---

## Key Features

### 1. Password Strength Evaluation
- **0–100 Score & 5-Tier Rating:** `Very Weak`, `Weak`, `Fair`, `Strong`, `Very Strong`.
- **Length & Complexity Checks:** Lowercase, uppercase, digits, symbols, Unicode/extended characters, and unique character ratio.
- **Uniqueness & Pattern Detection:**
  - Curated common/breached passwords list with **leetspeak normalization** (e.g., `P@ssw0rd` → `password`).
  - Keyboard walk detection (`qwerty`, `asdf`, `1234`, forward & reverse).
  - Sequential alphanumeric runs (`abcd`, `9876`, etc.).
  - Repeated characters (`aaa`) and repeated substrings (`abcabc`).
  - Date/year patterns (`1999`, `2025`, compact `DDMMYYYY`).
  - Optional **username/context overlap check** to flag personal information inside passwords.
- **Entropy Calculations:**
  - Combinatorial pool entropy: `H = L * log2(R)`
  - Effective entropy (penalized for detected patterns & common words)
  - Shannon entropy (bits per character and total)
- **Brute-Force Crack-Time Estimates:** Across 4 attacker models — Online rate-limited, Online unthrottled, Offline slow KDF (`scrypt`/`bcrypt`/`Argon2`), and Offline fast GPU (`SHA-256`/`MD5`).

### 2. Stronger Password Alternatives & Generator
- Uses Python's OS-backed **CSPRNG (`secrets` module)** — never predictable `random`.
- **Random Password Mode:** Configurable length (8–48), character sets, and ambiguous-character exclusion (`I`, `l`, `1`, `O`, `0`).
- **Memorable Passphrase Mode:** Diceware-style word lists with configurable word count, separator, capitalization, number, and symbol.
- **Smart Alternatives:** Three instant one-click stronger alternatives shown right inside the Analyzer.

### 3. Password Reuse Prevention Vault (SQLite DB)
- Persists password history in SQLite (`data/password_history.db`) using **parameterized queries** (prevents SQL injection).
- **Zero plaintext stored:** Only PHC-style salted `scrypt` hashes (`scrypt$16384$8$1$<salt_b64>$<digest_b64>`).
- **Per-password random 128-bit salt** via `secrets.token_bytes(16)`.
- **Constant-time verification** via `hmac.compare_digest()` to prevent timing side-channel attacks.
- Blocks saving or flags analyzing any password that matches a previous entry for that user.

### 4. Interactive Cryptography Lab
- Side-by-side live comparison of the entered password hashed with:
  1. **Unsalted SHA-256** (demonstrates rainbow-table risk)
  2. **Salted SHA-256** (click *Generate New Salt* to watch digests change completely)
  3. **Salted `scrypt` KDF** (memory-hard standard used by the vault)
- Concise reference cards covering Entropy, Salting, CSPRNG vs PRNG, and Constant-Time Comparison.

### 5. Command-Line Interface (CLI)
- Full terminal reporting via `cli.py` for quick scripting or headless checks.

---

## Project Structure

```text
.
├── app.py                  # Threaded HTTP server + REST API + static file hosting
├── cli.py                  # Interactive/argument-based command-line analyzer
├── analyzer/
│   ├── __init__.py
│   ├── engine.py           # Strength scoring, pattern detection, entropy, crack times
│   ├── generator.py        # CSPRNG password & Diceware passphrase generator
│   ├── crypto_utils.py     # Salted scrypt hashing, constant-time verify, crypto demo
│   └── db.py               # SQLite password history & reuse prevention layer
├── static/
│   ├── index.html          # Responsive 4-tab web interface
│   ├── styles.css          # Dark-mode security dashboard styling
│   └── app.js              # Vanilla JS client logic (zero external CDNs)
├── tests/
│   └── test_analyzer.py    # Unit & API integration tests (unittest)
├── .gitignore
└── README.md
```

---

## Quick Start

**Requirements:** Python 3.9+ (uses **only the Python standard library** — no `pip install` needed!)

### Run the Web App
```bash
python app.py
```
Then open **http://127.0.0.1:8000** in your browser.

### Run the CLI
```bash
# Hidden interactive prompt (recommended)
python cli.py --user alice --crypto --save

# Or pass a test password directly
python cli.py "Qwerty2025!" --user alice --crypto
```

### Run the Tests
```bash
python -m unittest discover -s tests -v
```

---

## REST API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET`  | `/api/health` | Server & SQLite DB health stats |
| `POST` | `/api/analyze` | Analyze password (`password`, `username`, `check_db`, `include_suggestions`, `include_crypto`) |
| `POST` | `/api/generate` | Generate random password or memorable passphrase |
| `POST` | `/api/vault/save` | Check reuse and store salted `scrypt` hash (`201 Created` or `409 Conflict`) |
| `GET`  | `/api/vault/history?user=...` | View stored hash metadata (no plaintext) |
| `DELETE` | `/api/vault/clear?user=...` | Clear stored password history for a user |

---

## Security & Privacy Notes
- Runs **100% locally** (`127.0.0.1`) with strict `Content-Security-Policy` and `X-Content-Type-Options: nosniff` headers.
- Request bodies (passwords) are **never logged**.
- SQLite database stores **only salted `scrypt` hashes** and metadata; `data/*.db` is excluded via `.gitignore`.
- This project is intended for **password hygiene education and learning cryptography fundamentals** — do not enter real production passwords into demo environments.
