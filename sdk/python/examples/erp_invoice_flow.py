"""ERP invoice signing, SQL-backed GenerationStore, compact QR stamping, and verification example."""

from __future__ import annotations

import json
import sys
import tempfile
import time
from pathlib import Path
from typing import Dict, Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from acap_sdk import AcapClient, AcapError, AcapStatusCode  # noqa: E402


class InMemorySqlErpStore:
    """Example pluggable StoreBackend simulating an ERP PostgreSQL/SQL Server table."""

    def __init__(self) -> None:
        self.rows: Dict[bytes, bytes] = {}
        self.synced_at: int = int(time.time())

    def put_record(self, envelope_sha256: bytes, record_cbor: bytes) -> None:
        self.rows[envelope_sha256] = record_cbor

    def get_record(self, envelope_sha256: bytes) -> Optional[bytes]:
        return self.rows.get(envelope_sha256)

    def last_sync_at(self) -> Optional[int]:
        return self.synced_at


def main() -> None:
    if len(sys.argv) < 2:
        print("Usage: python3 erp_invoice_flow.py <fixtures_dir> [libacap_path]")
        sys.exit(2)

    fixtures = Path(sys.argv[1])
    lib_path = sys.argv[2] if len(sys.argv) > 2 else None
    meta = json.loads((fixtures / "metadata.json").read_text(encoding="utf-8"))

    print(f"ACAP native engine version: {AcapClient.version(lib_path=lib_path)}")

    erp_store = InMemorySqlErpStore()
    with tempfile.TemporaryDirectory(prefix="acap_py_erp_") as data_dir:
        with AcapClient.create(
            distributor_pubkey_32=(fixtures / "hangalo.pub").read_bytes(),
            data_dir=data_dir,
            trust_bundle_cose=(fixtures / "tb_v1.acap-tb").read_bytes(),
            license_cose=(fixtures / "license_valid.acap").read_bytes(),
            local_org_id=meta["org_id"],
            store_backend=erp_store,
            lib_path=lib_path,
        ) as client:
            invoice_pdf = AcapClient.create_sample_pdf(
                title="Fatura ERP FT 2026/00142",
                body_lines=["Cliente: Empresa Angola SA", "Total: 250000.00 AOA"],
                lib_path=lib_path,
            )

            sign_res = client.sign_pdf(
                pdf_bytes=invoice_pdf,
                author_secret_32=(fixtures / "author.sec").read_bytes(),
                mandate_cose=(fixtures / "mandate.acap-mnd").read_bytes(),
                options={
                    "critical_fields": {"doc": "FT 2026/00142", "total": "250000.00 AOA"},
                    "requested_features": ["pdf_sign", "service_mandates"],
                },
            )
            print(
                f"Signed PDF ({len(sign_res.signed_pdf)} B), "
                f"short_code={sign_res.short_code}, "
                f"CBOR record={len(sign_res.generation_record_cbor)} B, "
                f"SQL rows={len(erp_store.rows)}"
            )

            stamp_res = client.stamp_pdf_for_print(
                signed_pdf_bytes=sign_res.signed_pdf,
                options={
                    "placement": {"anchor": "top_center", "size_mm": 32.0},
                    "style": {"caption_mode": "compact_code", "border": False},
                    "prevent_qr_collision": True,
                },
            )
            print(
                f"Stamped print PDF ({len(stamp_res.stamped_pdf)} B), "
                f"QR PNG ({len(stamp_res.qr_png)} B), "
                f"pre-flight passed={stamp_res.readability_report['passed']}"
            )

            v_pdf = client.verify(sign_res.signed_pdf)
            v_qr = client.verify(stamp_res.qr_png)
            print(
                f"Digital verify: valid={v_pdf['is_valid']} | "
                f"Optical QR verify: valid={v_qr['is_valid']}, "
                f"index_resolved={v_qr['source']['index_resolved']}"
            )

            # Demonstrate hot-reload upgrade + rollback protection
            v2_meta = client.reload_trust_bundle_bytes((fixtures / "tb_v2.acap-tb").read_bytes())
            print(f"Hot-reloaded TrustBundle -> sequence={v2_meta['sequence']}")
            try:
                client.reload_trust_bundle_bytes((fixtures / "tb_v1.acap-tb").read_bytes())
                raise RuntimeError("Expected rollback rejection!")
            except AcapError as err:
                assert err.status_code == AcapStatusCode.ERR_TRUST_BUNDLE_ROLLBACK
                print(f"Anti-rollback enforced: {err}")


if __name__ == "__main__":
    main()
