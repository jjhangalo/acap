"""Live E2E test suite for the Python `acap_sdk` ctypes binding against `libacap.so`."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "sdk" / "python"))

from acap_sdk import AcapClient, AcapError, AcapStatusCode  # noqa: E402


# Minimal RFC 8949 CBOR decoder verifying Major Type 2 (`bstr`) fields without external deps.
def _decode_cbor_head(data: bytes, offset: int) -> Tuple[int, int, int]:
    first = data[offset]
    major = first >> 5
    ai = first & 0x1F
    offset += 1
    if ai < 24:
        return major, ai, offset
    if ai == 24:
        return major, data[offset], offset + 1
    if ai == 25:
        return major, int.from_bytes(data[offset : offset + 2], "big"), offset + 2
    if ai == 26:
        return major, int.from_bytes(data[offset : offset + 4], "big"), offset + 4
    if ai == 27:
        return major, int.from_bytes(data[offset : offset + 8], "big"), offset + 8
    raise ValueError(f"Unsupported CBOR additional info: {ai}")


def _decode_cbor_item(data: bytes, offset: int) -> Tuple[int, Any, int]:
    major, val, pos = _decode_cbor_head(data, offset)
    if major == 0:
        return major, val, pos
    if major == 1:
        return major, -1 - val, pos
    if major == 2:
        return major, data[pos : pos + val], pos + val
    if major == 3:
        return major, data[pos : pos + val].decode("utf-8"), pos + val
    if major == 4:
        arr = []
        for _ in range(val):
            _, item, pos = _decode_cbor_item(data, pos)
            arr.append(item)
        return major, arr, pos
    if major == 5:
        mapping: Dict[Any, Tuple[int, Any]] = {}
        for _ in range(val):
            _, k, pos = _decode_cbor_item(data, pos)
            v_major, v_val, pos = _decode_cbor_item(data, pos)
            mapping[k] = (v_major, v_val)
        return major, mapping, pos
    if major == 6:
        return _decode_cbor_item(data, pos)
    if major == 7:
        return major, val, pos
    raise ValueError(f"Unsupported CBOR major type: {major}")


class InMemoryPythonStore:
    """In-memory Python StoreBackend verifying CFUNCTYPE put/get/free/last_sync callbacks."""

    def __init__(self) -> None:
        self.records: Dict[bytes, bytes] = {}
        self.put_count = 0
        self.get_count = 0
        self.last_sync_count = 0
        self.synced_at = int(time.time())

    def put_record(self, envelope_sha256: bytes, record_cbor: bytes) -> None:
        self.put_count += 1
        self.records[envelope_sha256] = record_cbor

    def get_record(self, envelope_sha256: bytes) -> Optional[bytes]:
        self.get_count += 1
        return self.records.get(envelope_sha256)

    def last_sync_at(self) -> Optional[int]:
        self.last_sync_count += 1
        return self.synced_at


class TestAcapPythonSdkE2E(unittest.TestCase):
    fixtures_dir: Path
    tmp_fixtures_obj: tempfile.TemporaryDirectory[str]
    lib_path: str

    @classmethod
    def setUpClass(cls) -> None:
        cls.lib_path = os.environ.get(
            "ACAP_LIB_PATH", str(REPO_ROOT / "target" / "release" / "libacap.so")
        )
        env_fixtures = os.environ.get("ACAP_TEST_FIXTURES")
        if env_fixtures:
            cls.fixtures_dir = Path(env_fixtures)
        else:
            cls.tmp_fixtures_obj = tempfile.TemporaryDirectory(prefix="acap_py_fix_")
            cls.fixtures_dir = Path(cls.tmp_fixtures_obj.name)
            subprocess.run(
                [
                    "cargo",
                    "run",
                    "--release",
                    "-p",
                    "acap-ffi",
                    "--example",
                    "gen_test_fixtures",
                    "--offline",
                    "--",
                    str(cls.fixtures_dir),
                ],
                cwd=str(REPO_ROOT),
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )

    @classmethod
    def tearDownClass(cls) -> None:
        if hasattr(cls, "tmp_fixtures_obj"):
            cls.tmp_fixtures_obj.cleanup()

    def test_full_sign_bstr_cbor_stamp_verify_rollback_and_expired_license_asymmetry(self) -> None:
        fdir = self.fixtures_dir
        meta = json.loads((fdir / "metadata.json").read_text(encoding="utf-8"))
        dist_pub = (fdir / "hangalo.pub").read_bytes()
        author_sec = (fdir / "author.sec").read_bytes()
        tb_v1 = (fdir / "tb_v1.acap-tb").read_bytes()
        tb_v2 = (fdir / "tb_v2.acap-tb").read_bytes()
        mandate = (fdir / "mandate.acap-mnd").read_bytes()
        lic_valid = (fdir / "license_valid.acap").read_bytes()
        lic_expired = (fdir / "license_expired.acap").read_bytes()
        agt_pdf = (fdir / "agt_invoice.pdf").read_bytes()

        # 1. Version + sample PDF + AGT QR detection
        version = AcapClient.version(lib_path=self.lib_path)
        self.assertTrue(len(version) >= 5)

        sample_pdf = AcapClient.create_sample_pdf(
            title="Fatura Python SDK",
            body_lines=["Cliente: Hangalo Py", "Total: 75000.00 AOA"],
            lib_path=self.lib_path,
        )
        self.assertTrue(sample_pdf.startswith(b"%PDF-"))

        detected = AcapClient.detect_existing_page_qrs(
            agt_pdf, page_number=1, lib_path=self.lib_path
        )
        self.assertEqual(len(detected), 1)
        self.assertTrue(detected[0]["is_agt_candidate"])

        store = InMemoryPythonStore()
        with tempfile.TemporaryDirectory(prefix="acap_py_ctx_") as data_dir:
            with AcapClient.create(
                distributor_pubkey_32=dist_pub,
                data_dir=data_dir,
                trust_bundle_cose=tb_v1,
                license_cose=lic_valid,
                local_org_id=meta["org_id"],
                store_backend=store,
                lib_path=self.lib_path,
            ) as client:
                # 2. Sign PDF & verify custom Python StoreBackend put_record callback + canonical CBOR bstr
                sign_res = client.sign_pdf(
                    pdf_bytes=sample_pdf,
                    author_secret_32=author_sec,
                    mandate_cose=mandate,
                    options={
                        "critical_fields": {"doc": "FT 2026/001", "total": "75000.00 AOA"},
                        "requested_features": ["pdf_sign", "service_mandates"],
                    },
                )
                self.assertTrue(sign_res.signed_pdf.startswith(b"%PDF-"))
                self.assertTrue(sign_res.short_code.startswith("ACAP-"))
                self.assertEqual(store.put_count, 1)

                # Decode generation_record_cbor and prove all 4 binary fields use CBOR Major Type 2 (bstr)
                root_major, root_map, end_pos = _decode_cbor_item(
                    sign_res.generation_record_cbor, 0
                )
                self.assertEqual(root_major, 5)
                self.assertEqual(end_pos, len(sign_res.generation_record_cbor))
                for field in ("envelope_sha256", "mandate_cose", "attestation_cose", "print_cose"):
                    self.assertIn(field, root_map)
                    field_major, field_val = root_map[field]
                    self.assertEqual(
                        field_major, 2, f"CBOR field {field} must be Major Type 2 bstr"
                    )
                    self.assertIsInstance(field_val, bytes)
                    self.assertGreater(len(field_val), 0)

                # 3. Stamp compact QR & verify both digital PDF and optical QR PNG
                stamp_res = client.stamp_pdf_for_print(
                    signed_pdf_bytes=sign_res.signed_pdf,
                    options={
                        "placement": {"anchor": "top_center", "size_mm": 32.0},
                        "style": {"caption_mode": "compact_code", "border": False},
                        "prevent_qr_collision": True,
                    },
                )
                self.assertTrue(stamp_res.stamped_pdf.startswith(b"%PDF-"))
                self.assertTrue(stamp_res.qr_png.startswith(b"\x89PNG"))
                self.assertEqual(stamp_res.short_code, sign_res.short_code)
                self.assertTrue(stamp_res.readability_report["passed"])

                v_pdf = client.verify(sign_res.signed_pdf)
                self.assertTrue(v_pdf["is_valid"])
                self.assertEqual(v_pdf["source"]["origin"], "digital_file")

                v_qr = client.verify(stamp_res.qr_png)
                self.assertTrue(v_qr["is_valid"])
                self.assertEqual(v_qr["source"]["origin"], "printed_scan")
                self.assertTrue(v_qr["source"]["index_resolved"])
                self.assertEqual(store.get_count, 1)

                inspected = client.inspect(sign_res.signed_pdf)
                self.assertIsNotNone(inspected)
                assert inspected is not None
                self.assertEqual(inspected["short_code"], sign_res.short_code)

                # 4. Hot-reload TrustBundle v1 -> v2, then reject rollback v2 -> v1
                v2_info = client.reload_trust_bundle_bytes(tb_v2)
                self.assertEqual(v2_info["sequence"], 2)

                with self.assertRaises(AcapError) as rb_ctx:
                    client.reload_trust_bundle_bytes(tb_v1)
                self.assertEqual(
                    rb_ctx.exception.status_code, AcapStatusCode.ERR_TRUST_BUNDLE_ROLLBACK
                )

                # 5. Hot-reload EXPIRED license: sign MUST fail (12), while verify/inspect/stamp stay unlocked!
                client.reload_license_bytes(lic_expired)
                with self.assertRaises(AcapError) as exp_ctx:
                    client.sign_pdf(
                        pdf_bytes=sample_pdf,
                        author_secret_32=author_sec,
                        mandate_cose=mandate,
                    )
                self.assertEqual(
                    exp_ctx.exception.status_code, AcapStatusCode.ERR_LICENSE_EXPIRED
                )

                self.assertTrue(client.verify(sign_res.signed_pdf)["is_valid"])
                self.assertTrue(client.verify(stamp_res.qr_png)["is_valid"])
                self.assertIsNotNone(client.inspect(sign_res.signed_pdf))
                re_stamped = client.stamp_pdf_for_print(
                    sign_res.signed_pdf,
                    options={"placement": {"anchor": "top_center", "size_mm": 32.0}},
                )
                self.assertEqual(re_stamped.short_code, sign_res.short_code)

            # 6. Reopen persisted context from data_dir
            with AcapClient.open(
                distributor_pubkey_32=dist_pub,
                data_dir=data_dir,
                local_org_id=meta["org_id"],
                store_backend=store,
                lib_path=self.lib_path,
            ) as reopened:
                self.assertTrue(reopened.verify(sign_res.signed_pdf)["is_valid"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
