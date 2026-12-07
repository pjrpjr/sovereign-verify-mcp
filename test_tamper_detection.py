#!/usr/bin/env python3
"""1-byte RFC 3161 TimeStampResp/Token & SHA-256/Merkle tamper-rejection negative tests."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import unittest
import zipfile

import sovereign_verify_mcp as svm

_OID_SHA256 = "2.16.840.1.101.3.4.2.1"
_OID_SHA1 = "1.3.14.3.2.26"
_OID_SHA256_WITH_RSA = "1.2.840.113549.1.1.11"
_OID_PKCS7_SIGNED_DATA = "1.2.840.113549.1.7.2"
_OID_ID_CT_TSTINFO = "1.2.840.113549.1.9.16.1.4"
_OID_PKCS9_CONTENT_TYPE = "1.2.840.113549.1.9.3"
_OID_PKCS9_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
_OID_TSA_POLICY_DEFAULT = "1.3.6.1.4.1.99999.1.1"


def _der_len(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _der_tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(content)) + content


def _der_int(value: int) -> bytes:
    if value == 0:
        return _der_tlv(0x02, b"\x00")
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return _der_tlv(0x02, raw)


def _der_oid(oid: str) -> bytes:
    arcs = [int(p) for p in oid.split(".")]
    out = bytearray([40 * arcs[0] + arcs[1]])
    for arc in arcs[2:]:
        if arc == 0:
            out.append(0)
            continue
        chunks = []
        v = arc
        while v:
            chunks.append(v & 0x7F)
            v >>= 7
        chunks.reverse()
        for idx, ch in enumerate(chunks):
            out.append(ch | (0x80 if idx < len(chunks) - 1 else 0))
    return _der_tlv(0x06, bytes(out))


def _der_alg_id(oid: str) -> bytes:
    return _der_tlv(0x30, _der_oid(oid) + b"\x05\x00")


def _build_rfc3161_artifacts(
    expected_sha256: str,
    *,
    pki_status: int = 0,
    hash_alg_oid: str = _OID_SHA256,
    policy_oid: str = _OID_TSA_POLICY_DEFAULT,
    serial_number: int = 900421,
    gen_time: bytes = b"20261207060000Z",
    econtent_oid: str = _OID_ID_CT_TSTINFO,
    omit_message_digest: bool = False,
    flip_cms_message_digest: bool = False,
    non_minimal_imprint_len: bool = False,
) -> tuple[bytes, bytes, bytes]:
    """Build (timestamp_resp_der, timestamp_token_der, tst_info_der) in pure stdlib."""
    imprint_bytes = bytes.fromhex(expected_sha256)
    if non_minimal_imprint_len:
        hashed_tlv = bytes([0x04, 0x81, len(imprint_bytes)]) + imprint_bytes
    else:
        hashed_tlv = _der_tlv(0x04, imprint_bytes)

    message_imprint = _der_tlv(0x30, _der_alg_id(hash_alg_oid) + hashed_tlv)
    tst_info_der = _der_tlv(
        0x30,
        _der_int(1)
        + _der_oid(policy_oid)
        + message_imprint
        + _der_int(serial_number)
        + _der_tlv(0x18, gen_time),
    )

    tst_digest = bytearray(hashlib.sha256(tst_info_der).digest())
    if flip_cms_message_digest:
        tst_digest[-1] ^= 0x01

    attrs = [
        _der_tlv(0x30, _der_oid(_OID_PKCS9_CONTENT_TYPE) + _der_tlv(0x31, _der_oid(_OID_ID_CT_TSTINFO)))
    ]
    if not omit_message_digest:
        attrs.append(
            _der_tlv(0x30, _der_oid(_OID_PKCS9_MESSAGE_DIGEST) + _der_tlv(0x31, _der_tlv(0x04, bytes(tst_digest))))
        )
    signed_attrs = _der_tlv(0xA0, b"".join(attrs))
    sid = _der_tlv(0x30, _der_tlv(0x30, _der_tlv(0x31, _der_tlv(0x30, _der_oid("2.5.4.3") + _der_tlv(0x0C, b"TestTSA")))) + _der_int(1))
    signer_info = _der_tlv(
        0x30,
        _der_int(1)
        + sid
        + _der_alg_id(_OID_SHA256)
        + signed_attrs
        + _der_alg_id(_OID_SHA256_WITH_RSA)
        + _der_tlv(0x04, b"\x30\x06\x02\x01\x01\x02\x01\x02" * 4),
    )
    encap_content_info = _der_tlv(0x30, _der_oid(econtent_oid) + _der_tlv(0xA0, _der_tlv(0x04, tst_info_der)))
    signed_data = _der_tlv(
        0x30,
        _der_int(3)
        + _der_tlv(0x31, _der_alg_id(_OID_SHA256))
        + encap_content_info
        + _der_tlv(0x31, signer_info),
    )
    timestamp_token_der = _der_tlv(0x30, _der_oid(_OID_PKCS7_SIGNED_DATA) + _der_tlv(0xA0, signed_data))
    pki_status_info = _der_tlv(0x30, _der_int(pki_status))
    timestamp_resp_der = _der_tlv(0x30, pki_status_info + timestamp_token_der)
    return timestamp_resp_der, timestamp_token_der, tst_info_der


def _make_greet_xlsx_bytes(ci: str = "18.42", cached_credit: str = "0.6316", comment: bytes = b"") -> bytes:
    strings = [
        "Parameter", "Value", "GREET Release Tag", "45ZCF-GREET-2026.1",
        "Fuel Pathway", "renewable_diesel_uco", "Feedstock Category", "Used Cooking Oil (US/CA/MX)",
        "Fuel Class", "non_saf_transportation", "Cached CI (gCO2e/MJ)", "Cached 45Z Credit ($/gal)",
    ]
    ss_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="{len(strings)}" uniqueCount="{len(strings)}">'
        + "".join(f"<si><t>{s}</t></si>" for s in strings)
        + "</sst>"
    )
    sheet1_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
        '<row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c></row>'
        '<row r="2"><c r="A2" t="s"><v>2</v></c><c r="B2" t="s"><v>3</v></c></row>'
        '<row r="3"><c r="A3" t="s"><v>4</v></c><c r="B3" t="s"><v>5</v></c></row>'
        '<row r="4"><c r="A4" t="s"><v>6</v></c><c r="B4" t="s"><v>7</v></c></row>'
        '<row r="5"><c r="A5" t="s"><v>8</v></c><c r="B5" t="s"><v>9</v></c></row>'
        f'<row r="6"><c r="A6" t="s"><v>10</v></c><c r="B6"><f>SUM(10,8.42)</f><v>{ci}</v></c></row>'
        f'<row r="7"><c r="A7" t="s"><v>11</v></c><c r="B7"><f>MAX(0,(50-B6)/50)*1.00</f><v>{cached_credit}</v></c></row>'
        "</sheetData></worksheet>"
    )
    wb_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        '<sheets><sheet name="Summary" sheetId="1" r:id="rId1"/></sheets></workbook>'
    )
    rels_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
        '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings" Target="sharedStrings.xml"/>'
        "</Relationships>"
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.comment = comment
        for name, content in (
            ("xl/workbook.xml", wb_xml),
            ("xl/_rels/workbook.xml.rels", rels_xml),
            ("xl/sharedStrings.xml", ss_xml),
            ("xl/worksheets/sheet1.xml", sheet1_xml),
        ):
            zi = zipfile.ZipInfo(name, date_time=(2026, 1, 15, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(zi, content.encode("utf-8"))
    return buf.getvalue()


class TestTamperDetection(unittest.TestCase):
    def test_rfc3161_valid_tsr_and_token_baseline(self) -> None:
        digest = hashlib.sha256(b"sovereign-verify-baseline-artifact").hexdigest()
        tsr_der, token_der, _ = _build_rfc3161_artifacts(digest)

        res_tsr = svm.verify_rfc3161_der(tsr_der, digest)
        self.assertTrue(res_tsr["valid"], res_tsr)
        self.assertEqual(res_tsr["format"], "TimeStampResp")
        self.assertEqual(res_tsr["pki_status"], 0)
        self.assertEqual(res_tsr["hash_algorithm_oid"], _OID_SHA256)
        self.assertEqual(res_tsr["message_imprint_sha256"], digest)
        self.assertTrue(res_tsr["cms_message_digest_verified"])
        self.assertEqual(res_tsr["policy_oid"], _OID_TSA_POLICY_DEFAULT)
        self.assertEqual(res_tsr["serial_number"], 900421)
        self.assertEqual(res_tsr["gen_time_utc"], "2026-12-07T06:00:00Z")
        self.assertIsNone(res_tsr["error"])

        res_tok = svm.verify_rfc3161_timestamp_token(base64.b64encode(token_der).decode("ascii"), digest)
        self.assertTrue(res_tok["valid"], res_tok)
        self.assertEqual(res_tok["format"], "TimeStampToken")
        self.assertIsNone(res_tok["pki_status"])
        self.assertTrue(res_tok["cms_message_digest_verified"])

    def test_rfc3161_exhaustive_1byte_sweep_inside_tstinfo(self) -> None:
        digest = hashlib.sha256(b"exhaustive-1byte-sweep-target").hexdigest()
        tsr_der, _, tst_info_der = _build_rfc3161_artifacts(digest)
        offset = tsr_der.find(tst_info_der)
        self.assertGreater(offset, 0)
        self.assertGreater(len(tst_info_der), 50)

        for idx in range(len(tst_info_der)):
            mutated = bytearray(tsr_der)
            mutated[offset + idx] ^= 0x01
            res = svm.verify_rfc3161_der(bytes(mutated), digest)
            self.assertFalse(
                res["valid"],
                f"1-byte flip inside TSTInfo at offset {idx} was not rejected! res={res}",
            )
            self.assertIsNotNone(res["error"])

    def test_rfc3161_targeted_negative_tamper_vectors(self) -> None:
        digest = hashlib.sha256(b"targeted-tamper-payload").hexdigest()
        tsr_der, _, _ = _build_rfc3161_artifacts(digest)

        # 1. Forged valid CMS token with 1-bit flip in hashedMessage (start, middle, end)
        for char_idx in (0, 31, 63):
            nibbles = list(digest)
            nibbles[char_idx] = "1" if nibbles[char_idx] != "1" else "2"
            tampered_digest = "".join(nibbles)
            forged_tsr, _, _ = _build_rfc3161_artifacts(tampered_digest)
            res = svm.verify_rfc3161_der(forged_tsr, digest)
            self.assertFalse(res["valid"])
            self.assertEqual(res["error"], "RFC3161_MESSAGE_IMPRINT_MISMATCH")

        # 2. PKIStatus rejection (1=grantedWithMods under strict mode, 2=rejection)
        tsr_mods, _, _ = _build_rfc3161_artifacts(digest, pki_status=1)
        res_mods = svm.verify_rfc3161_der(tsr_mods, digest)
        self.assertFalse(res_mods["valid"])
        self.assertEqual(res_mods["error"], "RFC3161_PKI_STATUS_REJECTED:1")
        self.assertTrue(svm.verify_rfc3161_der(tsr_mods, digest, allow_granted_with_mods=True)["valid"])

        tsr_rej, _, _ = _build_rfc3161_artifacts(digest, pki_status=2)
        res_rej = svm.verify_rfc3161_der(tsr_rej, digest)
        self.assertFalse(res_rej["valid"])
        self.assertEqual(res_rej["error"], "RFC3161_PKI_STATUS_REJECTED:2")

        # 3. Hash algorithm downgrade to SHA-1
        sha1_imprint_hex = (b"\xAB" * 20).hex()
        tsr_sha1, _, _ = _build_rfc3161_artifacts(sha1_imprint_hex, hash_alg_oid=_OID_SHA1)
        res_sha1 = svm.verify_rfc3161_der(tsr_sha1, digest)
        self.assertFalse(res_sha1["valid"])
        self.assertEqual(res_sha1["error"], f"RFC3161_UNSUPPORTED_HASH_OID:{_OID_SHA1}")

        # 4. 1-byte truncation & 1-byte trailing append
        self.assertFalse(svm.verify_rfc3161_der(tsr_der[:-1], digest)["valid"])
        self.assertFalse(svm.verify_rfc3161_der(tsr_der + b"\x00", digest)["valid"])

        # 5. Outer DER length byte corrupted (+1 / -1)
        bad_len_plus = bytearray(tsr_der)
        bad_len_plus[2] = (bad_len_plus[2] + 1) & 0xFF
        self.assertFalse(svm.verify_rfc3161_der(bytes(bad_len_plus), digest)["valid"])

        bad_len_minus = bytearray(tsr_der)
        bad_len_minus[2] = (bad_len_minus[2] - 1) & 0xFF
        self.assertFalse(svm.verify_rfc3161_der(bytes(bad_len_minus), digest)["valid"])

        # 6. Non-minimal DER length encoding (0x81 0x20 for 32-byte imprint)
        tsr_nonmin, _, _ = _build_rfc3161_artifacts(digest, non_minimal_imprint_len=True)
        res_nonmin = svm.verify_rfc3161_der(tsr_nonmin, digest)
        self.assertFalse(res_nonmin["valid"])
        self.assertEqual(res_nonmin["error"], "RFC3161_DER_NON_MINIMAL_LENGTH")

        # 7. Tampered CMS eContentType OID
        tsr_econtent, _, _ = _build_rfc3161_artifacts(digest, econtent_oid="1.2.840.113549.1.7.1")
        res_ect = svm.verify_rfc3161_der(tsr_econtent, digest)
        self.assertFalse(res_ect["valid"])
        self.assertEqual(res_ect["error"], "RFC3161_INVALID_ENCAP_CONTENT_TYPE")

        # 8. Tampered CMS messageDigest signedAttr (1 bit flipped)
        tsr_cms_flip, _, _ = _build_rfc3161_artifacts(digest, flip_cms_message_digest=True)
        res_cms_flip = svm.verify_rfc3161_der(tsr_cms_flip, digest)
        self.assertFalse(res_cms_flip["valid"])
        self.assertEqual(res_cms_flip["error"], "RFC3161_CMS_MESSAGE_DIGEST_MISMATCH")

        # 9. Missing messageDigest signedAttr
        tsr_no_md, _, _ = _build_rfc3161_artifacts(digest, omit_message_digest=True)
        res_no_md = svm.verify_rfc3161_der(tsr_no_md, digest)
        self.assertFalse(res_no_md["valid"])
        self.assertEqual(res_no_md["error"], "RFC3161_CMS_MESSAGE_DIGEST_MISSING")

        # 10. Invalid base64 & invalid expected_sha256
        res_b64 = svm.verify_rfc3161_timestamp_token("!!!not_base64!!!", digest)
        self.assertFalse(res_b64["valid"])
        self.assertEqual(res_b64["error"], "RFC3161_INVALID_BASE64")

        for bad_sha in ("", digest[:-1], "z" * 64):
            res_sha = svm.verify_rfc3161_der(tsr_der, bad_sha)
            self.assertFalse(res_sha["valid"])
            self.assertEqual(res_sha["error"], "RFC3161_INVALID_EXPECTED_SHA256")

    def test_mcp_tool_verify_45z_1byte_xlsx_sha256_and_rfc3161_rejection(self) -> None:
        raw_xlsx = _make_greet_xlsx_bytes()
        xlsx_b64 = base64.b64encode(raw_xlsx).decode("ascii")
        xlsx_sha = hashlib.sha256(raw_xlsx).hexdigest()
        tsr_der, _, _ = _build_rfc3161_artifacts(xlsx_sha)
        tsr_b64 = base64.b64encode(tsr_der).decode("ascii")

        base_pkg = {
            "quarter": "2026-Q4",
            "pwa_claimed": True,
            "facility": {"form637_id": "637-CF-88412"},
            "tank": {"opening_na_mt": "1200.50", "closing_na_mt": "980.25"},
            "production": {"eligible_gallons": "4000000", "yield_min_mt_per_gal": "0.0034"},
            "external_docs": {
                "form637_sha256": "1" * 64,
                "pfe_clean_sha256": "2" * 64,
                "pwa_payroll_docs": [{"doc_id": "wh347-10", "sha256": "1" * 64}],
                "emts_lcfs_docs": [{"doc_id": "emts-q4", "sha256": "2" * 64}],
            },
            "feedstock_lots": [
                {
                    "bol_id": "BOL-US-001",
                    "origin_country": "US",
                    "feedstock_type": "Used Cooking Oil",
                    "mass_mt": "14000.00",
                    "port_of_loading": "Des Moines, IA",
                    "bol_sha256": "a" * 64,
                    "supplier_origin_attest_sha256": "b" * 64,
                }
            ],
        }

        pass_resp = svm.handle_jsonrpc_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "verify_45z_mass_balance",
                    "arguments": {
                        "package": base_pkg,
                        "greet_xlsx_base64": xlsx_b64,
                        "expected_greet_sha256": xlsx_sha,
                        "rfc3161_tsr_base64": tsr_b64,
                    },
                },
            }
        )
        assert pass_resp is not None
        pass_payload = json.loads(pass_resp["result"]["content"][0]["text"])
        self.assertTrue(pass_payload["underwriting_pass"])
        self.assertTrue(pass_payload["rfc3161_verification"]["valid"])

        # 1-byte change in .xlsx payload (CI 18.42 -> 18.41) with original pinned SHA + TSR
        tampered_xlsx = _make_greet_xlsx_bytes(ci="18.41")
        tampered_resp = svm.handle_jsonrpc_message(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "verify_45z_mass_balance",
                    "arguments": {
                        "package": base_pkg,
                        "greet_xlsx_base64": base64.b64encode(tampered_xlsx).decode("ascii"),
                        "expected_greet_sha256": xlsx_sha,
                        "rfc3161_tsr_base64": tsr_b64,
                    },
                },
            }
        )
        assert tampered_resp is not None
        tampered_payload = json.loads(tampered_resp["result"]["content"][0]["text"])
        self.assertFalse(tampered_payload["underwriting_pass"])
        self.assertEqual(tampered_payload["exit_code"], 2)
        self.assertIn("UNREGISTERED_OR_TAMPERED_GREET_WORKBOOK_SHA256", tampered_payload["blockers"])
        self.assertTrue(any(b.startswith("RFC3161_TIMESTAMP_INVALID:") for b in tampered_payload["blockers"]))

        # 1-nibble flip in expected_greet_sha256
        flipped_sha = ("0" if xlsx_sha[0] != "0" else "1") + xlsx_sha[1:]
        nibble_res = svm.verify_45z_mass_balance(
            package=base_pkg,
            greet_xlsx_base64=xlsx_b64,
            expected_greet_sha256=flipped_sha,
        )
        self.assertFalse(nibble_res["underwriting_pass"])
        self.assertIn("UNREGISTERED_OR_TAMPERED_GREET_WORKBOOK_SHA256", nibble_res["blockers"])

        # 1-byte flip inside TSTInfo of RFC 3161 TSR with valid .xlsx
        _, _, tst_info_der = _build_rfc3161_artifacts(xlsx_sha)
        tst_off = tsr_der.find(tst_info_der)
        bad_tsr = bytearray(tsr_der)
        bad_tsr[tst_off + len(tst_info_der) - 5] ^= 0x01
        bad_tsr_res = svm.verify_45z_mass_balance(
            package=base_pkg,
            greet_xlsx_base64=xlsx_b64,
            expected_greet_sha256=xlsx_sha,
            rfc3161_tsr_base64=base64.b64encode(bytes(bad_tsr)).decode("ascii"),
        )
        self.assertFalse(bad_tsr_res["underwriting_pass"])
        self.assertTrue(any(b.startswith("RFC3161_TIMESTAMP_INVALID:") for b in bad_tsr_res["blockers"]))

        # 1-byte corruption breaking ZIP magic header fails closed via MCP isError=True
        broken_zip = bytearray(raw_xlsx)
        broken_zip[0] ^= 0xFF
        zip_err = svm.handle_jsonrpc_message(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "verify_45z_mass_balance",
                    "arguments": {
                        "package": base_pkg,
                        "greet_xlsx_base64": base64.b64encode(bytes(broken_zip)).decode("ascii"),
                    },
                },
            }
        )
        assert zip_err is not None
        self.assertTrue(zip_err["result"]["isError"])

        # 1-char truncation in form637_sha256 + 1-nibble flip shifts Merkle root
        trunc_pkg = json.loads(json.dumps(base_pkg))
        trunc_pkg["external_docs"]["form637_sha256"] = "1" * 63
        trunc_res = svm.verify_45z_mass_balance(package=trunc_pkg, greet_xlsx_base64=xlsx_b64, expected_greet_sha256=xlsx_sha)
        self.assertFalse(trunc_res["underwriting_pass"])
        self.assertIn("MISSING_IRS_FORM_637_SHA256", trunc_res["missing_docs"])

        nibble_pkg = json.loads(json.dumps(base_pkg))
        nibble_pkg["external_docs"]["form637_sha256"] = "2" + "1" * 63
        nibble_merkle = svm.verify_45z_mass_balance(package=nibble_pkg, greet_xlsx_base64=xlsx_b64, expected_greet_sha256=xlsx_sha)
        self.assertNotEqual(nibble_merkle["external_docs_merkle_root"], pass_payload["external_docs_merkle_root"])

    def test_mcp_tool_eu_ai_act_art12_1byte_log_chain_and_rfc3161_rejection(self) -> None:
        req_secs = (
            "1_general_description", "2_design_and_development", "3_monitoring_functioning_control",
            "4_performance_metrics", "5_risk_management_art9", "6_lifecycle_changes",
            "7_harmonised_standards", "8_eu_doc_copy_annex_v", "9_post_market_monitoring_art72",
        )
        prev = "0" * 64
        logs = []
        for idx, ts in enumerate(("2026-11-20T09:00:00Z", "2026-11-20T09:15:00Z"), 1):
            entry = {
                "event_id": f"EVT-{idx}",
                "timestamp_utc": ts,
                "model_version_sha256": svm._sha256_hex(b"m321"),
                "input_ref_sha256": svm._sha256_hex(f"in-{idx}".encode("utf-8")),
                "decision_outcome": "APPROVED",
                "prev_hash": prev,
            }
            entry["entry_sha256"] = svm._sha256_hex(svm._canonical_json(entry))
            prev = entry["entry_sha256"]
            logs.append(entry)

        tsr_der, _, _ = _build_rfc3161_artifacts(prev)
        base_pkg = {
            "system_id": "EU-CREDIT-GATE-321",
            "capability_flags": ["tabular_credit_scoring"],
            "art12_log_retention_days": 365,
            "annex_iv_sections": {s: {"summary": f"Verified {s}", "sha256": svm._sha256_hex(s.encode())} for s in req_secs},
            "art12_event_logs": logs,
            "art14_human_oversight": {"stop_button_verified": True, "human_override_enabled": True},
            "art15_metrics": {"accuracy_score": 0.948, "min_required_accuracy": 0.90},
            "rfc3161_tsr_base64": base64.b64encode(tsr_der).decode("ascii"),
        }

        ok_res = svm.verify_eu_ai_act_annex_iv(base_pkg)
        self.assertTrue(ok_res["ai_act_pass"])
        self.assertTrue(ok_res["art12_log_chain_valid"])
        self.assertTrue(ok_res["rfc3161_verification"]["valid"])

        # 1-byte flip in Event 0 decision_outcome
        p_ev0 = json.loads(json.dumps(base_pkg))
        p_ev0["art12_event_logs"][0]["decision_outcome"] = "APPROVEE"
        r_ev0 = svm.verify_eu_ai_act_annex_iv(p_ev0)
        self.assertFalse(r_ev0["ai_act_pass"])
        self.assertFalse(r_ev0["art12_log_chain_valid"])
        self.assertIn("ART12_LOG_TAMPERED:0", r_ev0["blockers"])
        self.assertIn("ART12_LOG_TAMPERED:1", r_ev0["blockers"])

        # 1-nibble flip in Event 1 entry_sha256
        p_sha = json.loads(json.dumps(base_pkg))
        e1_sha = p_sha["art12_event_logs"][1]["entry_sha256"]
        p_sha["art12_event_logs"][1]["entry_sha256"] = ("0" if e1_sha[0] != "0" else "1") + e1_sha[1:]
        r_sha = svm.verify_eu_ai_act_annex_iv(p_sha)
        self.assertFalse(r_sha["ai_act_pass"])
        self.assertIn("ART12_LOG_TAMPERED:1", r_sha["blockers"])

        # 1-nibble flip in Event 1 prev_hash
        p_prev = json.loads(json.dumps(base_pkg))
        e1_prev = p_prev["art12_event_logs"][1]["prev_hash"]
        p_prev["art12_event_logs"][1]["prev_hash"] = ("0" if e1_prev[0] != "0" else "1") + e1_prev[1:]
        r_prev = svm.verify_eu_ai_act_annex_iv(p_prev)
        self.assertFalse(r_prev["ai_act_pass"])
        self.assertIn("ART12_LOG_TAMPERED:1", r_prev["blockers"])

        # 1-byte flip inside TSTInfo of RFC 3161 TSR
        _, _, tst_info_der = _build_rfc3161_artifacts(prev)
        tst_off = tsr_der.find(tst_info_der)
        p_tsr = json.loads(json.dumps(base_pkg))
        bad_tsr = bytearray(tsr_der)
        bad_tsr[tst_off + len(tst_info_der) - 5] ^= 0x01
        p_tsr["rfc3161_tsr_base64"] = base64.b64encode(bytes(bad_tsr)).decode("ascii")
        r_tsr = svm.verify_eu_ai_act_annex_iv(p_tsr)
        self.assertFalse(r_tsr["ai_act_pass"])
        self.assertTrue(any(b.startswith("RFC3161_ART12_TIMESTAMP_INVALID:") for b in r_tsr["blockers"]))

        # 1-char truncation in Annex IV section sha256
        p_ann = json.loads(json.dumps(base_pkg))
        p_ann["annex_iv_sections"]["1_general_description"]["sha256"] = p_ann["annex_iv_sections"]["1_general_description"]["sha256"][:-1]
        r_ann = svm.verify_eu_ai_act_annex_iv(p_ann)
        self.assertFalse(r_ann["ai_act_pass"])
        self.assertIn("ANNEX_IV_MISSING:1_general_description", r_ann["blockers"])

    def test_mcp_tool_sec_8k_and_cross_tool_sha256_merkle_1byte_rejection(self) -> None:
        minutes_sha = hashlib.sha256(b"disclosure-committee-minutes-v1").hexdigest()
        tsr_der, _, _ = _build_rfc3161_artifacts(minutes_sha)
        sec_pkg = {
            "registrant_cik": "0001842910",
            "ticker": "ACME",
            "discovery_utc": "2026-11-22T14:00:00Z",
            "materiality_determination_utc": "2026-11-24T17:30:00Z",
            "form_8k_filed_utc": "2026-12-01T16:15:00Z",
            "determined_material": True,
            "disclosure_committee_minutes_sha256": minutes_sha,
            "rfc3161_tsr_base64": base64.b64encode(tsr_der).decode("ascii"),
            "item_105_elements": {
                "material_aspects_nature": "ERP",
                "material_aspects_scope": "14%",
                "material_aspects_timing": "Nov 21-23",
                "material_impact_or_reasonably_likely_impact": "$4.2M",
            },
            "reg_sk_106_governance": {"board_committee_notified": True, "insider_trading_blackout_active": True},
        }
        self.assertTrue(svm.verify_sec_cyber_8k(sec_pkg)["sec_8k_pass"])

        sec_tampered_min = json.loads(json.dumps(sec_pkg))
        sec_tampered_min["disclosure_committee_minutes_sha256"] = hashlib.sha256(b"disclosure-committee-minutes-v2").hexdigest()
        sec_fail_min = svm.verify_sec_cyber_8k(sec_tampered_min)
        self.assertFalse(sec_fail_min["sec_8k_pass"])
        self.assertTrue(any(b.startswith("RFC3161_MINUTES_TIMESTAMP_INVALID:") for b in sec_fail_min["blockers"]))

        sec_short_sha = json.loads(json.dumps(sec_pkg))
        sec_short_sha.pop("rfc3161_tsr_base64")
        sec_short_sha["disclosure_committee_minutes_sha256"] = minutes_sha[:-1]
        self.assertIn("MISSING_MINUTES_SHA256", svm.verify_sec_cyber_8k(sec_short_sha)["blockers"])

        # CBAM: 1-byte mass mutation shifts Merkle root & invalid sha256 fails closed
        cbam_base = svm.verify_eu_cbam_2027()
        cbam_pkg = {
            "authorized_declarant_eori": "DE918273645501",
            "reporting_year": 2026,
            "eu_ets_weekly_price_eur": "78.50",
            "accredited_verifier_id": "DAKKS-CBAM-2026-8841",
            "verification_report_sha256": "g" * 64,
            "cbam_certificates_held": "1020.000",
            "shipments": [
                {
                    "shipment_id": "RTM-2026-ST-001",
                    "sector": "IRON_STEEL",
                    "cn_code": "72083900",
                    "net_mass_tonnes": "420.001",
                    "use_verified_actual_emissions": True,
                    "specific_direct_emissions_tco2e_per_t": "1.650",
                    "eu_ets_free_allocation_deduction_tco2e": "180.000",
                }
            ],
        }
        cbam_mut = svm.verify_eu_cbam_2027(cbam_pkg)
        self.assertFalse(cbam_mut["cbam_pass"])
        self.assertIn("MISSING_VERIFICATION_REPORT_SHA256", cbam_mut["blockers"])
        self.assertNotEqual(cbam_mut["emissions_bom_merkle_root"], cbam_base["emissions_bom_merkle_root"])

        # CRA SBOM: 1-byte component version change shifts Merkle root
        cra_base = svm.verify_eu_cra_sbom_2027()
        cra_mut = svm.verify_eu_cra_sbom_2027(
            {
                "product_id": "GRID-EDGE-GW-4200",
                "product_version": "4.2.0-eu",
                "product_class": "IMPORTANT_CLASS_I",
                "support_period_months": 72,
                "sbom": {
                    "bomFormat": "CycloneDX",
                    "specVersion": "1.5",
                    "components": [
                        {"name": "openssl", "version": "3.4.2", "purl": "pkg:generic/openssl@3.4.2"},
                        {"name": "mbedtls", "version": "3.6.2", "purl": "pkg:generic/mbedtls@3.6.2"},
                    ],
                },
                "vulnerabilities": [],
                "art14_incidents": [],
            }
        )
        self.assertNotEqual(cra_mut["sbom_merkle_root"], cra_base["sbom_merkle_root"])

        # DORA: 1-char flip in valid 20-char ISO 17442 LEI fails Mod-97 checksum
        dora_base = svm.verify_eu_dora_roi()
        valid_lei = dora_base["financial_entity_lei"]
        bad_lei = valid_lei[:-1] + ("0" if valid_lei[-1] != "0" else "1")
        dora_mut = svm.verify_eu_dora_roi(
            {
                "b01_financial_entity": {"lei": bad_lei, "legal_name": "EuroBank"},
                "b05_ict_providers": [{"provider_id": "PRV-1", "lei": bad_lei, "name": "Cloud"}],
                "b02_contractual_arrangements": [],
                "b07_functions": [],
            }
        )
        self.assertFalse(dora_mut["dora_pass"])
        self.assertTrue(any(b.startswith("B01_INVALID_LEI:") for b in dora_mut["blockers"]))
        self.assertIn("B05_INVALID_LEI:PRV-1", dora_mut["blockers"])

        # NIS2: 1-byte IoC change shifts Merkle root
        nis2_base = svm.verify_eu_nis2_2026()
        nis2_mut = svm.verify_eu_nis2_2026(
            {
                "incident_id": "BSI-DE-2026-4418",
                "entity_tier": "ESSENTIAL",
                "art20_management_body": {"trained_and_approved": True, "signatory_name": "CISO"},
                "art23_timeline": {
                    "entity_aware_utc": "2026-11-18T06:00:00Z",
                    "early_warning_sent_utc": "2026-11-18T19:30:00Z",
                    "incident_notification_sent_utc": "2026-11-20T14:00:00Z",
                },
                "art21_controls": {},
                "indicators_of_compromise": [{"type": "ipv4", "value": "198.51.100.43"}],
            }
        )
        self.assertNotEqual(nis2_mut["ioc_merkle_root"], nis2_base["ioc_merkle_root"])

        # BESS DPP: 1-char truncation in external_meter.calibration_cert_sha256 fails closed
        bess_fail = svm.verify_bess_dpp(
            package={
                "site_id": "DE-BAVARIA-07",
                "rack_sn": "RACK-A01",
                "oem_template": "sungrow_st2000",
                "sat_date_utc": "2026-12-06",
                "nameplate_kwh": "2000.00",
                "external_meter": {"calibration_cert_sha256": "a" * 63, "calibration_valid_until": "2028-06-30"},
                "dpp_fields": {},
            },
            meter_csv="timestamp_s,meter_power_kw\n0,-1100.0\n7200,-1100.0\n7501,990.0\n14701,990.0\n",
            bms_csv=(
                "timestamp_s,rack_power_kw,bms_soc_pct,bms_soh_pct,max_cell_v_mv,min_cell_v_mv,max_cell_temp_c,fault_code\n"
                "0,-1100.0,5.0,99.0,3430,3410,25.0,0\n"
                "7200,-1100.0,100.0,99.0,3430,3410,33.0,0\n"
                "7501,990.0,100.0,99.0,3135,3115,28.0,0\n"
                "14701,990.0,5.0,99.0,3135,3115,35.0,0\n"
            ),
        )
        self.assertFalse(bess_fail["sat_pass_flag"])
        self.assertIn("EXTERNAL_METER_CALIBRATION_CERT_SHA256_MISSING_OR_INVALID", bess_fail["blockers"])

        # Machlog: 1-byte PLC safety speed mutation (250 -> 251) triggers Art. 18 hold
        mach_pkg = {
            "machine_or_line_sn": "EU-LINE-042",
            "model_rev": "R3",
            "stage": "SITE_SAT",
            "annex_iv_docs": {
                k: "c" * 64
                for k in (
                    "general_description_sha256", "risk_assessment_iso12100_sha256",
                    "essential_hsr_checklist_sha256", "safety_control_arch_iso13849_sha256",
                    "fat_sat_test_report_sha256", "digital_instructions_sha256", "eu_doc_draft_sha256",
                )
            },
            "annex_vii_cra_docs": {
                "cra_cyber_risk_assessment_sha256": "d" * 64,
                "vuln_handling_policy_sha256": "e" * 64,
                "secure_update_spec_sha256": "f" * 64,
                "coordinated_disclosure_contact": "psirt@example.invalid",
                "security_support_period_months": 60,
            },
        }
        fat_export = (
            "<TIASafetyExport><ControllerId>PLC-01</ControllerId>"
            "<CollectiveFSignature>0xA4F9C21B</CollectiveFSignature>"
            "<SafetyParameters><Param name='sls_max_speed_mm_s' value='250'/></SafetyParameters></TIASafetyExport>"
        )
        sat_1byte_drift = fat_export.replace("250", "251")
        mach_base = svm.verify_machlog_1230_sbom(package=mach_pkg, exports=[fat_export])
        mach_drift = svm.verify_machlog_1230_sbom(package=mach_pkg, exports=[sat_1byte_drift], baseline_snapshot=mach_base["snapshot"])
        self.assertFalse(mach_drift["release_pass"])
        self.assertEqual(mach_drift["verdict"], "ART18_LIABILITY_SHIFT_HOLD")
        self.assertTrue(mach_drift["diff"]["art18_triggered"])

        # Direct Merkle root sensitivity to 1-bit flip in leaf digest or label
        d1 = "a" * 64
        d2 = "b" * 64
        d1_flip = "c" + "a" * 63
        r_orig = svm._merkle_root_hex([("doc1", d1), ("doc2", d2)])
        self.assertNotEqual(r_orig, svm._merkle_root_hex([("doc1", d1_flip), ("doc2", d2)]))
        self.assertNotEqual(r_orig, svm._merkle_root_hex([("doc3", d1), ("doc2", d2)]))
        self.assertNotEqual(
            svm._merkle_root_simple([("doc1", d1), ("doc2", d2)]),
            svm._merkle_root_simple([("doc1", d1_flip), ("doc2", d2)]),
        )


if __name__ == "__main__":
    unittest.main()
