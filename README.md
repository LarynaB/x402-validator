# x402 Payment-Requirements Validator

> **Live Web App:** **[https://arcanumfleet.tech/x402-validator](https://arcanumfleet.tech/x402-validator)** · **Release Build:** **[v1.0.0](https://github.com/LarynaB/x402-validator/releases/tag/v1.0.0)**

**Competition:** Code Olympics Winter Championship 2026  
**Discipline:** **Precision**

A zero-dependency Python standard-library validator for HTTP `402 Payment Required` (`x402`) payment-requirements JSON payloads. It inspects both `x402Version` envelopes (`{ "x402Version": 1|2, "accepts": [...] }`) and standalone payment-requirement objects, reporting **every** schema, type, amount, address, scheme, network, and JSON defect with exact JSON-path locations—and never crashes on hostile or malformed input.

---

## How to Run

Requires **Python 3.9+** (standard library only, no `pip install` needed).

### Validate a JSON file
```bash
python3 -m x402_validator path/to/payment_requirements.json
```

### Validate from stdin with JSON output and strict unknown-field warnings
```bash
cat path/to/payment_requirements.json | python3 -m x402_validator - --json --strict
```

### Exit Codes
- `0` — Payload is valid (warnings allowed).
- `1` — Payload has one or more validation errors.
- `2` — File not found or I/O error.

---

## How to Run the Tests

Run the full `unittest` suite with a single command from the repository root:

```bash
python3 -m unittest
```

For verbose output:

```bash
python3 -m unittest -v
```

---

## Design Decisions

1. **Collect-All Error Reporting (No Fail-Fast Blindness):** Rather than raising on the first bad field, `validate_payload()` accumulates every `ValidationIssue(code, path, message, severity)` in a `ValidationReport` so callers and CI pipelines see all defects in a single pass.
2. **Never Crash on Hostile Input:** `validate_json_text()` and `validate_json_bytes()` enforce a 1 MiB size cap, reject non-standard JSON constants (`NaN`, `Infinity`), catch `RecursionError` on deeply nested payloads, catch `UnicodeDecodeError` on invalid UTF-8, and reject Python `bool` values masquerading as `int` (`is_exact_int`).
3. **Real Cryptographic Address Validation Without Dependencies:** EVM addresses are checked against `^0x[0-9a-fA-F]{40}$`. Solana addresses are decoded in pure Python using the Bitcoin base58 alphabet and required to decode to **exact 32 bytes** (catching 33-byte overflows and disallowed `0`/`O`/`I`/`l` characters).
4. **Strict Atomic Amount Parsing:** Amounts (`maxAmountRequired` / `amount`) must be unsigned ASCII base-10 integer strings greater than zero and within `uint256` bounds—rejecting floats, negative numbers, scientific notation, whitespace, and non-ASCII digits.
5. **Standard Library Only:** Zero third-party packages means instant reproducibility, zero supply-chain surface, and clean execution in any Python 3.9+ environment.

---

## How AI Tools Were Used

All code, tests, and documentation in this repository were written fresh during the Code Olympics Winter Championship 2026 competition window (Dec 18–21, 2026) with AI-assisted pair programming (Antigravity) for architecture drafting, edge-case enumeration, and test generation. Every module and test case was locally executed and verified with `python3 -m unittest`.
