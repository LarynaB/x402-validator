"""Core x402 payment-requirements validation engine (stdlib only, Python 3.9+)."""

import json
import re
from typing import Any, Dict, FrozenSet, List, Optional, Tuple
from urllib.parse import urlparse

from .models import ValidationReport

SUPPORTED_SCHEMES: FrozenSet[str] = frozenset({"exact"})

EVM_NETWORKS: FrozenSet[str] = frozenset(
    {
        "base",
        "base-sepolia",
        "ethereum",
        "ethereum-sepolia",
        "avalanche",
        "avalanche-fuji",
        "polygon",
        "polygon-amoy",
        "arbitrum",
        "optimism",
        "eip155:1",
        "eip155:10",
        "eip155:137",
        "eip155:8453",
        "eip155:84532",
        "eip155:42161",
        "eip155:43114",
        "eip155:43113",
        "eip155:11155111",
    }
)

SOLANA_NETWORKS: FrozenSet[str] = frozenset(
    {
        "solana",
        "solana-devnet",
        "solana-testnet",
        "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
        "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1",
    }
)

SUPPORTED_NETWORKS: FrozenSet[str] = EVM_NETWORKS | SOLANA_NETWORKS
SUPPORTED_VERSIONS: FrozenSet[int] = frozenset({1, 2})

MAX_PAYLOAD_BYTES = 1_048_576  # 1 MiB DoS guard
MAX_TIMEOUT_SECONDS = 86_400  # 24 hours
MAX_ATOMIC_AMOUNT = (1 << 256) - 1  # uint256 upper bound

_EVM_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_ASCII_DIGITS_RE = re.compile(r"^[0-9]+$")
_MIME_RE = re.compile(r"^[a-zA-Z0-9!#$&^_.+-]+/[a-zA-Z0-9!#$&^_.+-]+(?:\s*;.*)?$")
_BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BASE58_MAP: Dict[str, int] = {ch: idx for idx, ch in enumerate(_BASE58_ALPHABET)}

_KNOWN_REQ_FIELDS: FrozenSet[str] = frozenset(
    {
        "scheme",
        "network",
        "maxAmountRequired",
        "amount",
        "resource",
        "description",
        "mimeType",
        "payTo",
        "maxTimeoutSeconds",
        "asset",
        "outputSchema",
        "extra",
    }
)


def is_exact_int(val: Any) -> bool:
    """Return True only for plain int (excluding bool, which subclasses int in Python)."""
    return isinstance(val, int) and not isinstance(val, bool)


def decode_base58_exact_32(addr: str) -> Tuple[bool, str]:
    """Pure-Python Bitcoin-alphabet base58 decode requiring exactly 32 bytes."""
    if not addr or not (32 <= len(addr) <= 44):
        return False, "Solana address must be 32 to 44 base58 characters."
    num = 0
    for ch in addr:
        digit = _BASE58_MAP.get(ch)
        if digit is None:
            return False, f"Solana address contains invalid base58 character {ch!r}."
        num = num * 58 + digit
    leading_zeros = 0
    for ch in addr:
        if ch == "1":
            leading_zeros += 1
        else:
            break
    raw_bytes = num.to_bytes((num.bit_length() + 7) // 8, "big") if num > 0 else b""
    decoded = (b"\x00" * leading_zeros) + raw_bytes
    if len(decoded) != 32:
        return False, f"Solana address must decode to exactly 32 bytes (got {len(decoded)})."
    return True, ""


def validate_address_for_network(addr: str, network: str) -> Tuple[bool, str]:
    """Validate an EVM or Solana address against the selected network family."""
    if network in EVM_NETWORKS:
        if not _EVM_ADDR_RE.match(addr):
            return False, "EVM address must match 0x followed by 40 hexadecimal characters."
        return True, ""
    if network in SOLANA_NETWORKS:
        return decode_base58_exact_32(addr)
    return True, ""


def _validate_amount(val: Any, path: str, report: ValidationReport) -> None:
    if not isinstance(val, str):
        report.add_error("WRONG_TYPE", path, f"Expected atomic integer string, got {type(val).__name__}.")
        return
    if not val:
        report.add_error("BAD_AMOUNT", path, "Amount string must not be empty.")
        return
    if val != val.strip():
        report.add_error("BAD_AMOUNT", path, "Amount must not contain leading or trailing whitespace.")
        return
    if not _ASCII_DIGITS_RE.match(val):
        report.add_error("BAD_AMOUNT", path, "Amount must be an unsigned base-10 integer string (no decimals, signs, or non-ASCII digits).")
        return
    parsed = int(val)
    if parsed <= 0:
        report.add_error("BAD_AMOUNT", path, "Amount must be greater than zero.")
        return
    if parsed > MAX_ATOMIC_AMOUNT:
        report.add_error("BAD_AMOUNT", path, "Amount exceeds uint256 maximum.")


def _validate_url(val: Any, path: str, report: ValidationReport) -> None:
    if not isinstance(val, str) or not val.strip():
        report.add_error("WRONG_TYPE", path, "Resource must be a non-empty URL string.")
        return
    if val != val.strip():
        report.add_error("BAD_URL", path, "Resource URL must not have leading or trailing whitespace.")
        return
    parsed = urlparse(val)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        report.add_error("BAD_URL", path, "Resource must be a valid http:// or https:// URL with a host.")


def _validate_requirement(req: Any, path: str, report: ValidationReport, strict: bool) -> None:
    if not isinstance(req, dict):
        report.add_error("WRONG_TYPE", path, f"Payment requirement must be a JSON object, got {type(req).__name__}.")
        return

    report.requirements_checked += 1

    # 1. scheme
    if "scheme" not in req:
        report.add_error("MISSING_FIELD", f"{path}.scheme", "Missing required field 'scheme'.")
    elif not isinstance(req["scheme"], str):
        report.add_error("WRONG_TYPE", f"{path}.scheme", f"Expected string for 'scheme', got {type(req['scheme']).__name__}.")
    elif req["scheme"] not in SUPPORTED_SCHEMES:
        report.add_error(
            "UNSUPPORTED_SCHEME",
            f"{path}.scheme",
            f"Unsupported scheme {req['scheme']!r}; supported: {sorted(SUPPORTED_SCHEMES)}.",
        )

    # 2. network
    valid_network: Optional[str] = None
    if "network" not in req:
        report.add_error("MISSING_FIELD", f"{path}.network", "Missing required field 'network'.")
    elif not isinstance(req["network"], str):
        report.add_error("WRONG_TYPE", f"{path}.network", f"Expected string for 'network', got {type(req['network']).__name__}.")
    elif req["network"] not in SUPPORTED_NETWORKS:
        report.add_error(
            "UNSUPPORTED_NETWORK",
            f"{path}.network",
            f"Unsupported network {req['network']!r}.",
        )
    else:
        valid_network = req["network"]

    # 3. maxAmountRequired (v1) or amount (v2)
    has_max = "maxAmountRequired" in req
    has_amt = "amount" in req
    if not has_max and not has_amt:
        report.add_error("MISSING_FIELD", f"{path}.maxAmountRequired", "Missing required field 'maxAmountRequired' (or 'amount').")
    else:
        if has_max:
            _validate_amount(req["maxAmountRequired"], f"{path}.maxAmountRequired", report)
        if has_amt:
            _validate_amount(req["amount"], f"{path}.amount", report)
        if has_max and has_amt and req["maxAmountRequired"] != req["amount"]:
            report.add_error("CONFLICTING_FIELDS", path, "'maxAmountRequired' and 'amount' are both present with different values.")

    # 4. resource
    if "resource" not in req:
        report.add_error("MISSING_FIELD", f"{path}.resource", "Missing required field 'resource'.")
    else:
        _validate_url(req["resource"], f"{path}.resource", report)

    # 5. description
    if "description" not in req:
        report.add_error("MISSING_FIELD", f"{path}.description", "Missing required field 'description'.")
    elif not isinstance(req["description"], str) or not req["description"].strip():
        report.add_error("WRONG_TYPE", f"{path}.description", "Field 'description' must be a non-empty string.")

    # 6. mimeType
    if "mimeType" not in req:
        report.add_error("MISSING_FIELD", f"{path}.mimeType", "Missing required field 'mimeType'.")
    elif not isinstance(req["mimeType"], str):
        report.add_error("WRONG_TYPE", f"{path}.mimeType", f"Expected string for 'mimeType', got {type(req['mimeType']).__name__}.")
    elif not _MIME_RE.match(req["mimeType"]):
        report.add_error("BAD_MIME_TYPE", f"{path}.mimeType", f"Invalid MIME type {req['mimeType']!r}.")

    # 7. payTo
    if "payTo" not in req:
        report.add_error("MISSING_FIELD", f"{path}.payTo", "Missing required field 'payTo'.")
    elif not isinstance(req["payTo"], str):
        report.add_error("WRONG_TYPE", f"{path}.payTo", f"Expected string for 'payTo', got {type(req['payTo']).__name__}.")
    elif valid_network is not None:
        ok, err_msg = validate_address_for_network(req["payTo"], valid_network)
        if not ok:
            report.add_error("BAD_ADDRESS", f"{path}.payTo", err_msg)

    # 8. asset
    if "asset" not in req:
        report.add_error("MISSING_FIELD", f"{path}.asset", "Missing required field 'asset'.")
    elif not isinstance(req["asset"], str):
        report.add_error("WRONG_TYPE", f"{path}.asset", f"Expected string for 'asset', got {type(req['asset']).__name__}.")
    elif valid_network is not None:
        ok, err_msg = validate_address_for_network(req["asset"], valid_network)
        if not ok:
            report.add_error("BAD_ADDRESS", f"{path}.asset", err_msg)

    # 9. maxTimeoutSeconds
    if "maxTimeoutSeconds" not in req:
        report.add_error("MISSING_FIELD", f"{path}.maxTimeoutSeconds", "Missing required field 'maxTimeoutSeconds'.")
    elif not is_exact_int(req["maxTimeoutSeconds"]):
        report.add_error(
            "WRONG_TYPE",
            f"{path}.maxTimeoutSeconds",
            f"Expected integer for 'maxTimeoutSeconds', got {type(req['maxTimeoutSeconds']).__name__}.",
        )
    elif req["maxTimeoutSeconds"] <= 0 or req["maxTimeoutSeconds"] > MAX_TIMEOUT_SECONDS:
        report.add_error(
            "BAD_TIMEOUT",
            f"{path}.maxTimeoutSeconds",
            f"Field 'maxTimeoutSeconds' must be between 1 and {MAX_TIMEOUT_SECONDS}.",
        )

    # 10. optional extra & outputSchema
    if "extra" in req and req["extra"] is not None and not isinstance(req["extra"], dict):
        report.add_error("WRONG_TYPE", f"{path}.extra", f"Optional field 'extra' must be an object, got {type(req['extra']).__name__}.")
    if "outputSchema" in req and req["outputSchema"] is not None and not isinstance(req["outputSchema"], dict):
        report.add_error("WRONG_TYPE", f"{path}.outputSchema", f"Optional field 'outputSchema' must be an object, got {type(req['outputSchema']).__name__}.")

    if strict:
        for fname in sorted(req.keys()):
            if fname not in _KNOWN_REQ_FIELDS:
                report.add_warning("UNKNOWN_FIELD", f"{path}.{fname}", f"Unknown field {fname!r} in payment requirement.")


def validate_payload(payload: Any, strict: bool = False) -> ValidationReport:
    """Validate a parsed JSON value representing an x402 402 response or requirement."""
    report = ValidationReport()
    if not isinstance(payload, dict):
        report.add_error("WRONG_TYPE", "$", f"Root JSON value must be an object, got {type(payload).__name__}.")
        return report

    # Support either full 402 envelope ({x402Version, accepts}) or single requirement object
    if "x402Version" in payload or "accepts" in payload:
        if "x402Version" not in payload:
            report.add_error("MISSING_FIELD", "$.x402Version", "Missing required field 'x402Version'.")
        elif not is_exact_int(payload["x402Version"]):
            report.add_error(
                "WRONG_TYPE",
                "$.x402Version",
                f"Expected integer for 'x402Version', got {type(payload['x402Version']).__name__}.",
            )
        elif payload["x402Version"] not in SUPPORTED_VERSIONS:
            report.add_error(
                "UNSUPPORTED_VERSION",
                "$.x402Version",
                f"Unsupported x402Version {payload['x402Version']}; supported: {sorted(SUPPORTED_VERSIONS)}.",
            )

        if "accepts" not in payload:
            report.add_error("MISSING_FIELD", "$.accepts", "Missing required field 'accepts'.")
        elif not isinstance(payload["accepts"], list):
            report.add_error("WRONG_TYPE", "$.accepts", f"Expected list for 'accepts', got {type(payload['accepts']).__name__}.")
        elif len(payload["accepts"]) == 0:
            report.add_error("EMPTY_ACCEPTS", "$.accepts", "Field 'accepts' must contain at least one payment requirement.")
        else:
            for idx, item in enumerate(payload["accepts"]):
                _validate_requirement(item, f"$.accepts[{idx}]", report, strict=strict)
    else:
        _validate_requirement(payload, "$", report, strict=strict)

    return report


def _reject_non_standard_constant(raw: str) -> Any:
    raise ValueError(f"Non-standard JSON constant not allowed: {raw}")


def validate_json_text(raw_text: str, strict: bool = False) -> ValidationReport:
    """Parse and validate raw JSON text without ever raising on bad input."""
    report = ValidationReport()
    if not isinstance(raw_text, str):
        report.add_error("WRONG_TYPE", "$", f"Input must be a string, got {type(raw_text).__name__}.")
        return report
    if len(raw_text.encode("utf-8", errors="replace")) > MAX_PAYLOAD_BYTES:
        report.add_error("PAYLOAD_TOO_LARGE", "$", f"Payload exceeds {MAX_PAYLOAD_BYTES} bytes limit.")
        return report
    if not raw_text.strip():
        report.add_error("MALFORMED_JSON", "$", "Input is empty; expected a JSON object.")
        return report
    try:
        parsed = json.loads(raw_text, parse_constant=_reject_non_standard_constant)
    except RecursionError:
        report.add_error("MALFORMED_JSON", "$", "JSON nesting depth exceeds safe recursion limit.")
        return report
    except (json.JSONDecodeError, ValueError) as exc:
        report.add_error("MALFORMED_JSON", "$", f"Malformed JSON: {exc}")
        return report
    return validate_payload(parsed, strict=strict)


def validate_json_bytes(raw_bytes: bytes, strict: bool = False) -> ValidationReport:
    """Decode UTF-8 bytes and validate as x402 JSON without crashing."""
    report = ValidationReport()
    if not isinstance(raw_bytes, (bytes, bytearray)):
        report.add_error("WRONG_TYPE", "$", f"Expected bytes, got {type(raw_bytes).__name__}.")
        return report
    if len(raw_bytes) > MAX_PAYLOAD_BYTES:
        report.add_error("PAYLOAD_TOO_LARGE", "$", f"Payload exceeds {MAX_PAYLOAD_BYTES} bytes limit.")
        return report
    try:
        text = bytes(raw_bytes).decode("utf-8")
    except UnicodeDecodeError as exc:
        report.add_error("MALFORMED_JSON", "$", f"Invalid UTF-8 encoding: {exc}")
        return report
    return validate_json_text(text, strict=strict)
