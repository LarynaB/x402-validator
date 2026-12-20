"""Comprehensive unittest suite for x402_validator (normal, edge, and hostile inputs)."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any, Dict

from x402_validator import (
    validate_json_bytes,
    validate_json_text,
    validate_payload,
)
from x402_validator.cli import main as cli_main
from x402_validator.validators import decode_base58_exact_32

VALID_EVM_ADDR = "0x1111111111111111111111111111111111111111"
VALID_EVM_ASSET = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
VALID_SOL_ADDR = "11111111111111111111111111111111"
VALID_SOL_ASSET = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"


def make_valid_evm_req() -> Dict[str, Any]:
    return {
        "scheme": "exact",
        "network": "base",
        "maxAmountRequired": "10000",
        "resource": "https://api.example.com/v1/quote",
        "description": "Real-time quote endpoint",
        "mimeType": "application/json",
        "payTo": VALID_EVM_ADDR,
        "maxTimeoutSeconds": 60,
        "asset": VALID_EVM_ASSET,
        "extra": {"name": "USDC", "version": "2"},
    }


def make_valid_solana_req() -> Dict[str, Any]:
    return {
        "scheme": "exact",
        "network": "solana",
        "amount": "25000",
        "resource": "https://api.example.com/v1/solana-data",
        "description": "Solana telemetry endpoint",
        "mimeType": "application/json; charset=utf-8",
        "payTo": VALID_SOL_ADDR,
        "maxTimeoutSeconds": 120,
        "asset": VALID_SOL_ASSET,
    }


def make_envelope(accepts: Any, version: Any = 1) -> Dict[str, Any]:
    return {"x402Version": version, "accepts": accepts}


class TestValidPayloads(unittest.TestCase):
    def test_valid_evm_envelope(self) -> None:
        raw = json.dumps(make_envelope([make_valid_evm_req()], version=1))
        report = validate_json_text(raw)
        self.assertTrue(report.valid)
        self.assertEqual(report.requirements_checked, 1)
        self.assertEqual(len(report.errors), 0)

    def test_valid_solana_v2_envelope(self) -> None:
        raw = json.dumps(make_envelope([make_valid_solana_req()], version=2))
        report = validate_json_text(raw)
        self.assertTrue(report.valid)
        self.assertEqual(report.requirements_checked, 1)

    def test_valid_multi_network_accepts(self) -> None:
        raw = json.dumps(make_envelope([make_valid_evm_req(), make_valid_solana_req()], version=2))
        report = validate_json_text(raw)
        self.assertTrue(report.valid)
        self.assertEqual(report.requirements_checked, 2)

    def test_valid_standalone_requirement_object(self) -> None:
        report = validate_payload(make_valid_evm_req())
        self.assertTrue(report.valid)
        self.assertEqual(report.requirements_checked, 1)

    def test_strict_mode_warns_on_unknown_field(self) -> None:
        req = make_valid_evm_req()
        req["mysteryField"] = 123
        report = validate_payload(make_envelope([req]), strict=True)
        self.assertTrue(report.valid)
        self.assertEqual(len(report.warnings), 1)
        self.assertEqual(report.warnings[0].code, "UNKNOWN_FIELD")


class TestMissingAndWrongTypes(unittest.TestCase):
    def test_missing_all_required_fields_reported_together(self) -> None:
        report = validate_payload(make_envelope([{}]))
        self.assertFalse(report.valid)
        missing_paths = {i.path for i in report.errors if i.code == "MISSING_FIELD"}
        for field_name in (
            "scheme",
            "network",
            "maxAmountRequired",
            "resource",
            "description",
            "mimeType",
            "payTo",
            "asset",
            "maxTimeoutSeconds",
        ):
            self.assertIn(f"$.accepts[0].{field_name}", missing_paths)

    def test_bool_rejected_where_int_expected(self) -> None:
        req = make_valid_evm_req()
        req["maxTimeoutSeconds"] = True
        report = validate_payload(make_envelope([req], version=True))
        self.assertFalse(report.valid)
        codes = {(i.path, i.code) for i in report.errors}
        self.assertIn(("$.x402Version", "WRONG_TYPE"), codes)
        self.assertIn(("$.accepts[0].maxTimeoutSeconds", "WRONG_TYPE"), codes)

    def test_empty_accepts_list_rejected(self) -> None:
        report = validate_payload(make_envelope([]))
        self.assertFalse(report.valid)
        self.assertEqual(report.errors[0].code, "EMPTY_ACCEPTS")

    def test_conflicting_amount_and_max_amount_required(self) -> None:
        req = make_valid_evm_req()
        req["amount"] = "99999"
        report = validate_payload(make_envelope([req]))
        self.assertFalse(report.valid)
        self.assertTrue(any(i.code == "CONFLICTING_FIELDS" for i in report.errors))


class TestAmountsAddressesSchemesNetworks(unittest.TestCase):
    def test_bad_amounts_rejected(self) -> None:
        bad_values = ["0", "-5", "10.5", "1e6", " 100", "100 ", "", 1000, None, "١٢٣"]
        for bad in bad_values:
            req = make_valid_evm_req()
            req["maxAmountRequired"] = bad
            report = validate_payload(make_envelope([req]))
            self.assertFalse(report.valid, f"Expected failure for amount={bad!r}")

    def test_bad_evm_addresses_rejected(self) -> None:
        for bad in ("0x1234", "1111111111111111111111111111111111111111", "0x" + "g" * 40, ""):
            req = make_valid_evm_req()
            req["payTo"] = bad
            report = validate_payload(make_envelope([req]))
            self.assertFalse(report.valid)
            self.assertTrue(any(i.code == "BAD_ADDRESS" for i in report.errors))

    def test_solana_base58_exact_32_bytes(self) -> None:
        ok, _ = decode_base58_exact_32(VALID_SOL_ASSET)
        self.assertTrue(ok)
        # 44 'z' chars decodes to 33 bytes -> must fail
        ok_33, msg_33 = decode_base58_exact_32("z" * 44)
        self.assertFalse(ok_33)
        self.assertIn("32 bytes", msg_33)
        # Disallowed base58 chars 0/O/I/l -> must fail
        for bad_ch in ("0", "O", "I", "l"):
            ok_ch, _ = decode_base58_exact_32(bad_ch + "1" * 31)
            self.assertFalse(ok_ch)

    def test_unsupported_scheme_and_network(self) -> None:
        req = make_valid_evm_req()
        req["scheme"] = "streaming"
        req["network"] = "mars-mainnet"
        report = validate_payload(make_envelope([req]))
        codes = {i.code for i in report.errors}
        self.assertIn("UNSUPPORTED_SCHEME", codes)
        self.assertIn("UNSUPPORTED_NETWORK", codes)

    def test_bad_resource_url_and_timeout(self) -> None:
        req = make_valid_evm_req()
        req["resource"] = "ftp://example.com/file"
        req["maxTimeoutSeconds"] = 0
        report = validate_payload(make_envelope([req]))
        codes = {i.code for i in report.errors}
        self.assertIn("BAD_URL", codes)
        self.assertIn("BAD_TIMEOUT", codes)


class TestHostileAndEdgeInputs(unittest.TestCase):
    def test_malformed_json_never_crashes(self) -> None:
        for raw in ("", "   ", "{bad json", "[1,2,3]", "null", "42", '"hello"'):
            report = validate_json_text(raw)
            self.assertFalse(report.valid)
            self.assertGreaterEqual(len(report.errors), 1)

    def test_nan_and_infinity_rejected(self) -> None:
        report = validate_json_text('{"x402Version": NaN, "accepts": []}')
        self.assertFalse(report.valid)
        self.assertEqual(report.errors[0].code, "MALFORMED_JSON")

    def test_deeply_nested_json_handled_without_crash(self) -> None:
        deep = "[" * 5000 + "]" * 5000
        report = validate_json_text(deep)
        self.assertFalse(report.valid)
        self.assertIn(report.errors[0].code, ("MALFORMED_JSON", "WRONG_TYPE"))

    def test_invalid_utf8_bytes_handled_without_crash(self) -> None:
        report = validate_json_bytes(b"\xff\xfe\xfd")
        self.assertFalse(report.valid)
        self.assertEqual(report.errors[0].code, "MALFORMED_JSON")

    def test_oversized_payload_rejected(self) -> None:
        huge = b"{" + (b" " * 1_100_000) + b"}"
        report = validate_json_bytes(huge)
        self.assertFalse(report.valid)
        self.assertEqual(report.errors[0].code, "PAYLOAD_TOO_LARGE")

    def test_non_string_and_non_bytes_inputs_never_crash(self) -> None:
        self.assertFalse(validate_json_text(None).valid)  # type: ignore[arg-type]
        self.assertFalse(validate_json_bytes("not-bytes").valid)  # type: ignore[arg-type]


class TestCLI(unittest.TestCase):
    def test_cli_valid_file_returns_zero(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fp = Path(td) / "valid.json"
            fp.write_text(json.dumps(make_envelope([make_valid_evm_req()])), encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out):
                code = cli_main([str(fp), "--json"])
            self.assertEqual(code, 0)
            parsed = json.loads(out.getvalue())
            self.assertTrue(parsed["valid"])

    def test_cli_invalid_file_returns_one(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fp = Path(td) / "bad.json"
            fp.write_text("{not json", encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out):
                code = cli_main([str(fp)])
            self.assertEqual(code, 1)
            self.assertIn("MALFORMED_JSON", out.getvalue())

    def test_cli_missing_file_returns_two(self) -> None:
        err = io.StringIO()
        with redirect_stderr(err):
            code = cli_main(["/nonexistent/path/x402.json"])
        self.assertEqual(code, 2)
        self.assertIn("File not found", err.getvalue())


if __name__ == "__main__":
    unittest.main()
