/**
 * Live Node.js N-API E2E ERP invoice flow running directly against `libacap.so`.
 *
 * Usage:
 *   ACAP_NAPI_ADDON=/tmp/acap_napi.node node sdk/node/examples/erp_invoice_flow.mjs <fixturesDir>
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const here = path.dirname(fileURLToPath(import.meta.url));
const addonPath =
  process.env.ACAP_NAPI_ADDON ||
  path.resolve(here, "../build/acap_napi.node");
const fixturesDir = process.argv[2];

if (!fixturesDir) {
  console.error("Usage: ACAP_NAPI_ADDON=<path> node erp_invoice_flow.mjs <fixturesDir>");
  process.exit(2);
}

const native = require(addonPath);

// Minimal RFC 8949 CBOR head/map scanner to confirm canonical Major Type 2 (`bstr`) blobs.
function decodeCborItem(buf, offset) {
  const first = buf[offset++];
  const major = first >> 5;
  const ai = first & 0x1f;
  let val = ai;
  if (ai === 24) {
    val = buf[offset++];
  } else if (ai === 25) {
    val = (buf[offset] << 8) | buf[offset + 1];
    offset += 2;
  } else if (ai === 26) {
    val =
      (buf[offset] * 0x1000000) +
      ((buf[offset + 1] << 16) | (buf[offset + 2] << 8) | buf[offset + 3]);
    offset += 4;
  } else if (ai >= 27) {
    throw new Error(`Unsupported CBOR additional info ${ai}`);
  }

  if (major === 0) return { major, val, next: offset };
  if (major === 1) return { major, val: -1 - val, next: offset };
  if (major === 2) return { major, val: buf.subarray(offset, offset + val), next: offset + val };
  if (major === 3) {
    const str = new TextDecoder().decode(buf.subarray(offset, offset + val));
    return { major, val: str, next: offset + val };
  }
  if (major === 4) {
    const arr = [];
    for (let i = 0; i < val; i++) {
      const item = decodeCborItem(buf, offset);
      arr.push(item.val);
      offset = item.next;
    }
    return { major, val: arr, next: offset };
  }
  if (major === 5) {
    const map = new Map();
    for (let i = 0; i < val; i++) {
      const k = decodeCborItem(buf, offset);
      const v = decodeCborItem(buf, k.next);
      map.set(k.val, v);
      offset = v.next;
    }
    return { major, val: map, next: offset };
  }
  if (major === 6) return decodeCborItem(buf, offset);
  return { major, val, next: offset };
}

const version = native.version();
console.log(`Node N-API -> ACAP native version: ${version}`);
assert.ok(version.length >= 5);

const readBytes = (name) => new Uint8Array(fs.readFileSync(path.join(fixturesDir, name)));
const meta = JSON.parse(fs.readFileSync(path.join(fixturesDir, "metadata.json"), "utf8"));

const distPub = readBytes("hangalo.pub");
const authorSec = readBytes("author.sec");
const tbV1 = readBytes("tb_v1.acap-tb");
const tbV2 = readBytes("tb_v2.acap-tb");
const mandate = readBytes("mandate.acap-mnd");
const licValid = readBytes("license_valid.acap");
const licExpired = readBytes("license_expired.acap");
const agtPdf = readBytes("agt_invoice.pdf");

const detected = JSON.parse(native.detectExistingPageQrs(agtPdf, 1));
assert.equal(detected.length, 1);
assert.equal(detected[0].is_agt_candidate, true);
console.log("Node AGT page QR detection OK:", detected[0].content);

const samplePdf = native.createSamplePdf(
  "Fatura Node ERP FT 2026/00142",
  JSON.stringify(["Cliente: Node ERP Angola SA", "Total: 250000.00 AOA"])
);
assert.ok(samplePdf instanceof Uint8Array && samplePdf.byteLength > 100);

// Pluggable JS StoreBackend simulating PostgreSQL/Redis/S3
const records = new Map();
let putCount = 0;
let getCount = 0;
const storeBackend = {
  putRecord(sha256, recordCbor) {
    putCount++;
    records.set(Buffer.from(sha256).toString("hex"), new Uint8Array(recordCbor));
  },
  getRecord(sha256) {
    getCount++;
    return records.get(Buffer.from(sha256).toString("hex")) ?? null;
  },
  lastSyncAt() {
    return Math.floor(Date.now() / 1000);
  },
};

const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "acap_node_e2e_"));
try {
  const ctx = native.contextCreate(distPub, dataDir, tbV1, licValid, meta.org_id, storeBackend);
  try {
    const signRes = native.signPdf(
      ctx,
      samplePdf,
      authorSec,
      mandate,
      JSON.stringify({
        critical_fields: { doc: "FT 2026/00142", total: "250000.00 AOA" },
        requested_features: ["pdf_sign", "service_mandates"],
      })
    );
    assert.ok(signRes.signedPdf instanceof Uint8Array);
    assert.ok(signRes.generationRecordCbor instanceof Uint8Array);
    assert.equal(putCount, 1);

    const signMeta = JSON.parse(signRes.metadataJson);
    assert.ok(signMeta.short_code.startsWith("ACAP-"));

    // Confirm canonical CBOR Major Type 2 (`bstr`) encoding on all 4 binary fields
    const decoded = decodeCborItem(signRes.generationRecordCbor, 0);
    assert.equal(decoded.major, 5);
    assert.equal(decoded.next, signRes.generationRecordCbor.byteLength);
    for (const field of ["envelope_sha256", "mandate_cose", "attestation_cose", "print_cose"]) {
      const entry = decoded.val.get(field);
      assert.ok(entry, `Missing CBOR field ${field}`);
      assert.equal(entry.major, 2, `Field ${field} must be CBOR Major Type 2 bstr`);
    }
    console.log(
      `Node signPdf OK: signedPdf=${signRes.signedPdf.byteLength} B, ` +
        `generationRecordCbor=${signRes.generationRecordCbor.byteLength} B (canonical bstr), ` +
        `short_code=${signMeta.short_code}`
    );

    const stampRes = native.stampPdfForPrint(
      ctx,
      signRes.signedPdf,
      JSON.stringify({
        placement: { anchor: "top_center", size_mm: 32.0 },
        style: { caption_mode: "compact_code", border: false },
        prevent_qr_collision: true,
      }),
      null
    );
    assert.ok(stampRes.stampedPdf instanceof Uint8Array);
    assert.ok(stampRes.qrPng instanceof Uint8Array);
    const stampMeta = JSON.parse(stampRes.metadataJson);
    assert.equal(stampMeta.readability_report.passed, true);
    console.log(
      `Node stampPdfForPrint OK: stampedPdf=${stampRes.stampedPdf.byteLength} B, qrPng=${stampRes.qrPng.byteLength} B`
    );

    const verifyPdf = JSON.parse(native.verify(ctx, signRes.signedPdf, null));
    const verifyQr = JSON.parse(native.verify(ctx, stampRes.qrPng, null));
    assert.equal(verifyPdf.is_valid, true);
    assert.equal(verifyQr.is_valid, true);
    assert.equal(verifyQr.source.index_resolved, true);
    assert.equal(getCount, 1);
    console.log("Node digital & optical verify OK (storeBackend.getRecord called=1)");

    const inspected = JSON.parse(native.inspect(ctx, signRes.signedPdf));
    assert.equal(inspected.short_code, signMeta.short_code);

    // Hot-reload v1 -> v2, then verify rollback v2 -> v1 is rejected with statusCode=20
    const v2 = JSON.parse(native.reloadTrustBundleBytes(ctx, tbV2));
    assert.equal(v2.sequence, 2);
    assert.throws(
      () => native.reloadTrustBundleBytes(ctx, tbV1),
      (err) => err && err.statusCode === 20
    );
    console.log("Node anti-rollback enforced (statusCode=20)");

    // Reload EXPIRED license: sign blocked (statusCode=12), verify/inspect/stamp stay unlocked!
    native.reloadLicenseBytes(ctx, licExpired);
    assert.throws(
      () => native.signPdf(ctx, samplePdf, authorSec, mandate, null),
      (err) => err && err.statusCode === 12
    );
    assert.equal(JSON.parse(native.verify(ctx, signRes.signedPdf, null)).is_valid, true);
    assert.ok(JSON.parse(native.inspect(ctx, signRes.signedPdf)));
    assert.ok(
      native.stampPdfForPrint(
        ctx,
        signRes.signedPdf,
        JSON.stringify({ placement: { anchor: "top_center", size_mm: 32.0 } }),
        null
      ).qrPng.byteLength > 0
    );
    console.log("Node asymmetric license degradation verified (sign=12, verify/inspect/stamp unlocked)!");
  } finally {
    native.contextDestroy(ctx);
  }

  // Reopen persisted context across restarts
  const reopened = native.contextOpen(distPub, dataDir, meta.org_id, storeBackend);
  try {
    const v = JSON.parse(native.verify(reopened, agtPdf, null));
    assert.equal(v.is_valid, false); // unsigned AGT invoice
  } finally {
    native.contextDestroy(reopened);
  }
} finally {
  fs.rmSync(dataDir, { recursive: true, force: true });
}

console.log("ALL NODE N-API E2E CHECKS PASSED!");
