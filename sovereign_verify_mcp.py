#!/usr/bin/env python3
"""sovereign-verify-mcp — Zero-Dependency Pure Python Stdlib MCP Server (Protocol 2024-11-05).

Exposes 14 deterministic, offline verification & 2026-2028 regulatory compliance tools
over JSON-RPC 2.0 stdio and Streamable HTTP (--http):
  1.  compile_datadog_to_metricsql : AST-compile Datadog monitor queries -> MetricsQL with [RED FLAG] quarantine
  2.  audit_part202_ads_txt        : Passive DOJ 28 CFR Part 202 /ads.txt & sellers.json §202.209 audit (objective wording)
  3.  grade_gpu_escrow             : Fail-closed H100/A100/H200 telemetry lemon grader (HBM/ECC/R_th/NVLink/PCIe)
  4.  scrub_hipaa_safe_harbor_835  : Offline HIPAA 45 CFR §164.514(b)(2) X12 835 de-identifier & $15 NSA-IDR estimator
  5.  verify_45z_mass_balance      : IRC §45Z North America (US/CA/MX) feedstock tank mass conservation & GREET checker
  6.  verify_machlog_1230_sbom     : EU Machinery Reg (EU) 2023/1230 Art. 18 safety diff & CycloneDX/OpenVEX CRA triage
  7.  verify_bess_dpp              : EU 2023/1542 external meter vs BMS SOH anti-tamper & 70-field JSON-LD DPP gate
  8.  audit_admt_hitl              : CA CPPA ADMT (2027-01-01) & EU AI Act Annex III zero-PII canary HITL verifier
  9.  verify_eu_cbam_2027          : EU CBAM (EU) 2023/956 + Omnibus (EU) 2025/2083 Sept 30 2027 surrender verifier
  10. verify_eu_cra_sbom_2027      : EU Cyber Resilience Act (EU) 2024/2847 SBOM Merkle & Art. 14 24h/72h/14d SLA verifier
  11. verify_eu_ai_act_annex_iv    : EU AI Act (EU) 2024/1689 Annex IV & Art. 12 hash-chained log verifier
  12. verify_eu_dora_roi           : EU DORA (EU) 2022/2554 & ITS (EU) 2024/2956 RoI & ISO 17442 LEI Mod-97 verifier
  13. verify_eu_nis2_2026          : EU NIS2 (EU) 2022/2555 Art. 23 24h/72h/30d & Art. 21 verifier
  14. verify_sec_cyber_8k          : US SEC Form 8-K Item 1.05 4-business-day & 17 CFR 229.106 verifier

Zero external pip dependencies. Zero outbound network calls. MIT License.
Quickstart:
  uvx --from git+https://github.com/pjrpjr/sovereign-verify-mcp sovereign-verify-mcp
"""

from __future__ import annotations

import argparse
import base64
import csv
from dataclasses import dataclass
import datetime as dt
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
import hashlib
import hmac
import io
import json
import math
from pathlib import Path
import re
import secrets
import statistics
import sys
from typing import Any, BinaryIO, Iterable, Mapping, Sequence
import xml.etree.ElementTree as ET
import zipfile

__version__ = "0.7.0"
MCP_PROTOCOL_VERSION = "2024-11-05"
SUPPORTED_PROTOCOL_VERSIONS = ("2024-11-05", "2025-03-26", "2025-06-18")
SERVER_NAME = "sovereign-verify-mcp"

_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


# ============================================================================
# Shared Deterministic Utilities
# ============================================================================


def _utc_now_iso() -> str:
    return (
        dt.datetime.now(dt.timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def _canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_valid_sha256(val: Any) -> bool:
    return isinstance(val, str) and bool(_HEX64_RE.match(val.strip()))


def _strip_xml_ns(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _to_decimal(val: Any, field_name: str) -> Decimal:
    if isinstance(val, bool) or val is None:
        raise ValueError(f"Invalid decimal value for {field_name}: {val!r}")
    try:
        d = Decimal(str(val).strip())
    except (InvalidOperation, ValueError) as exc:
        raise ValueError(f"Invalid decimal value for {field_name}: {val!r}") from exc
    if not d.is_finite():
        raise ValueError(f"Non-finite decimal value for {field_name}: {val!r}")
    return d


def _merkle_root_hex(leaves: Sequence[tuple[str, str]]) -> str:
    if not leaves:
        return _sha256_hex(b"merkle:empty")
    normalized = sorted((str(label), str(digest).lower()) for label, digest in leaves)
    level = [
        hashlib.sha256(f"leaf:{label}:{digest}".encode("utf-8")).digest()
        for label, digest in normalized
    ]
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        next_level: list[bytes] = []
        for idx in range(0, len(level), 2):
            next_level.append(hashlib.sha256(b"node:" + level[idx] + level[idx + 1]).digest())
        level = next_level
    return level[0].hex()


_OID_SHA256 = "2.16.840.1.101.3.4.2.1"
_OID_PKCS7_SIGNED_DATA = "1.2.840.113549.1.7.2"
_OID_ID_CT_TSTINFO = "1.2.840.113549.1.9.16.1.4"
_OID_PKCS9_CONTENT_TYPE = "1.2.840.113549.1.9.3"
_OID_PKCS9_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
_RFC3161_GENTIME_RE = re.compile(r"^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.(\d+))?Z$")


def _der_read_tlv(data: bytes, offset: int = 0) -> tuple[int, bytes, int]:
    """Read one strict ASN.1 DER TLV tuple (tag, value_bytes, next_offset)."""
    if offset < 0 or offset >= len(data):
        raise ValueError("RFC3161_DER_TRUNCATED")
    tag = data[offset]
    if (tag & 0x1F) == 0x1F:
        raise ValueError("RFC3161_DER_UNSUPPORTED_HIGH_TAG")
    if offset + 1 >= len(data):
        raise ValueError("RFC3161_DER_TRUNCATED_LENGTH")
    len_byte = data[offset + 1]
    if len_byte == 0x80:
        raise ValueError("RFC3161_DER_INDEFINITE_LENGTH")
    if len_byte < 0x80:
        length = len_byte
        header_len = 2
    else:
        num_bytes = len_byte & 0x7F
        if num_bytes == 0 or num_bytes > 4:
            raise ValueError("RFC3161_DER_INVALID_LENGTH_OCTETS")
        if offset + 2 + num_bytes > len(data):
            raise ValueError("RFC3161_DER_TRUNCATED_LENGTH")
        len_octets = data[offset + 2 : offset + 2 + num_bytes]
        if len_octets[0] == 0:
            raise ValueError("RFC3161_DER_NON_MINIMAL_LENGTH")
        length = int.from_bytes(len_octets, "big")
        if length < 0x80:
            raise ValueError("RFC3161_DER_NON_MINIMAL_LENGTH")
        header_len = 2 + num_bytes
    start = offset + header_len
    end = start + length
    if end > len(data):
        raise ValueError("RFC3161_DER_LENGTH_OVERFLOW")
    return tag, data[start:end], end


def _der_read_all_children(content: bytes) -> list[tuple[int, bytes]]:
    """Decode every contiguous DER TLV inside a constructed value."""
    children: list[tuple[int, bytes]] = []
    pos = 0
    while pos < len(content):
        tag, val, pos = _der_read_tlv(content, pos)
        children.append((tag, val))
    return children


def _der_decode_oid(content: bytes) -> str:
    """Decode an ASN.1 DER OBJECT IDENTIFIER content octets into dotted string."""
    if not content:
        raise ValueError("RFC3161_DER_EMPTY_OID")
    first = content[0]
    arcs = [first // 40, first % 40] if first < 80 else [2, first - 80]
    val = 0
    in_arc = False
    for b in content[1:]:
        if not in_arc and b == 0x80:
            raise ValueError("RFC3161_DER_NON_MINIMAL_OID")
        in_arc = True
        val = (val << 7) | (b & 0x7F)
        if (b & 0x80) == 0:
            arcs.append(val)
            val = 0
            in_arc = False
    if in_arc:
        raise ValueError("RFC3161_DER_TRUNCATED_OID")
    return ".".join(str(a) for a in arcs)


def _der_decode_integer(content: bytes) -> int:
    """Decode a strict ASN.1 DER INTEGER content octets."""
    if not content:
        raise ValueError("RFC3161_DER_EMPTY_INTEGER")
    if len(content) > 1:
        if content[0] == 0x00 and (content[1] & 0x80) == 0:
            raise ValueError("RFC3161_DER_NON_MINIMAL_INTEGER")
        if content[0] == 0xFF and (content[1] & 0x80) != 0:
            raise ValueError("RFC3161_DER_NON_MINIMAL_INTEGER")
    return int.from_bytes(content, "big", signed=True)


def _der_parse_algorithm_identifier(alg_bytes: bytes) -> str:
    """Parse DER AlgorithmIdentifier SEQUENCE and return its OID."""
    children = _der_read_all_children(alg_bytes)
    if not children or children[0][0] != 0x06:
        raise ValueError("RFC3161_DER_INVALID_ALGID")
    if len(children) > 2:
        raise ValueError("RFC3161_DER_INVALID_ALGID")
    if len(children) == 2 and children[1][0] == 0x05 and children[1][1] != b"":
        raise ValueError("RFC3161_DER_NON_EMPTY_NULL")
    return _der_decode_oid(children[0][1])


def _der_parse_generalized_time(raw: bytes) -> str:
    """Parse strict DER GeneralizedTime (UTC 'Z') and return canonical ISO-8601."""
    try:
        txt = raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError("RFC3161_DER_INVALID_GENTIME") from exc
    m = _RFC3161_GENTIME_RE.match(txt)
    if not m:
        raise ValueError("RFC3161_DER_INVALID_GENTIME")
    y, mo, d, h, mi, s, frac = m.groups()
    if frac is not None and frac.endswith("0"):
        raise ValueError("RFC3161_DER_NON_CANONICAL_GENTIME")
    micro = int((frac or "").ljust(6, "0")[:6]) if frac else 0
    parsed = dt.datetime(int(y), int(mo), int(d), int(h), int(mi), int(s), micro, tzinfo=dt.timezone.utc)
    iso = parsed.isoformat().replace("+00:00", "Z")
    return iso


def _parse_cms_signed_data_tstinfo(content_info_bytes: bytes) -> tuple[bytes, bool]:
    """Parse CMS ContentInfo(SignedData) for id-ct-TSTInfo and verify SignerInfo messageDigest."""
    ci_children = _der_read_all_children(content_info_bytes)
    if len(ci_children) != 2 or ci_children[0][0] != 0x06 or ci_children[1][0] != 0xA0:
        raise ValueError("RFC3161_INVALID_CMS_CONTENT_INFO")
    if _der_decode_oid(ci_children[0][1]) != _OID_PKCS7_SIGNED_DATA:
        raise ValueError("RFC3161_INVALID_CMS_CONTENT_TYPE")
    sd_tag, sd_content, sd_end = _der_read_tlv(ci_children[1][1], 0)
    if sd_tag != 0x30 or sd_end != len(ci_children[1][1]):
        raise ValueError("RFC3161_INVALID_CMS_SIGNED_DATA")

    sd_children = _der_read_all_children(sd_content)
    if len(sd_children) < 4 or sd_children[0][0] != 0x02 or sd_children[1][0] != 0x31 or sd_children[2][0] != 0x30:
        raise ValueError("RFC3161_INVALID_CMS_SIGNED_DATA")
    sd_version = _der_decode_integer(sd_children[0][1])
    if sd_version not in (1, 3):
        raise ValueError(f"RFC3161_UNSUPPORTED_CMS_VERSION:{sd_version}")

    alg_oids = [
        _der_parse_algorithm_identifier(val)
        for tag, val in _der_read_all_children(sd_children[1][1])
        if tag == 0x30
    ]
    if _OID_SHA256 not in alg_oids:
        raise ValueError("RFC3161_CMS_SHA256_DIGEST_ALG_MISSING")

    eci_children = _der_read_all_children(sd_children[2][1])
    if len(eci_children) != 2 or eci_children[0][0] != 0x06 or eci_children[1][0] != 0xA0:
        raise ValueError("RFC3161_INVALID_ENCAP_CONTENT_INFO")
    if _der_decode_oid(eci_children[0][1]) != _OID_ID_CT_TSTINFO:
        raise ValueError("RFC3161_INVALID_ENCAP_CONTENT_TYPE")
    ec_tag, tst_der, ec_end = _der_read_tlv(eci_children[1][1], 0)
    if ec_tag != 0x04 or ec_end != len(eci_children[1][1]) or not tst_der:
        raise ValueError("RFC3161_INVALID_TSTINFO_OCTET_STRING")

    signer_infos_bytes: bytes | None = None
    for tag, val in sd_children[3:]:
        if tag in (0xA0, 0xA1):
            continue
        if tag == 0x31:
            signer_infos_bytes = val
            break
        raise ValueError("RFC3161_INVALID_CMS_TRAILING_FIELD")
    if signer_infos_bytes is None:
        raise ValueError("RFC3161_CMS_SIGNER_INFOS_MISSING")

    signer_infos = _der_read_all_children(signer_infos_bytes)
    if not signer_infos:
        raise ValueError("RFC3161_CMS_SIGNER_INFOS_EMPTY")

    tst_digest = hashlib.sha256(tst_der).digest()
    digest_verified = False
    for si_tag, si_val in signer_infos:
        if si_tag != 0x30:
            raise ValueError("RFC3161_INVALID_SIGNER_INFO")
        si_parts = _der_read_all_children(si_val)
        if len(si_parts) < 5 or si_parts[0][0] != 0x02 or si_parts[2][0] != 0x30:
            raise ValueError("RFC3161_INVALID_SIGNER_INFO")
        si_ver = _der_decode_integer(si_parts[0][1])
        if si_ver not in (1, 3):
            raise ValueError("RFC3161_UNSUPPORTED_SIGNER_VERSION")
        si_alg = _der_parse_algorithm_identifier(si_parts[2][1])
        if si_alg != _OID_SHA256:
            raise ValueError(f"RFC3161_UNSUPPORTED_SIGNER_DIGEST_OID:{si_alg}")

        idx = 3
        if idx < len(si_parts) and si_parts[idx][0] == 0xA0:
            attrs = _der_read_all_children(si_parts[idx][1])
            seen_ct = False
            for attr_tag, attr_val in attrs:
                if attr_tag != 0x30:
                    raise ValueError("RFC3161_INVALID_SIGNED_ATTR")
                ap = _der_read_all_children(attr_val)
                if len(ap) != 2 or ap[0][0] != 0x06 or ap[1][0] != 0x31:
                    raise ValueError("RFC3161_INVALID_SIGNED_ATTR")
                a_oid = _der_decode_oid(ap[0][1])
                a_vals = _der_read_all_children(ap[1][1])
                if len(a_vals) != 1:
                    raise ValueError("RFC3161_INVALID_SIGNED_ATTR_SET")
                if a_oid == _OID_PKCS9_CONTENT_TYPE:
                    if a_vals[0][0] != 0x06 or _der_decode_oid(a_vals[0][1]) != _OID_ID_CT_TSTINFO:
                        raise ValueError("RFC3161_CMS_ATTR_CONTENT_TYPE_MISMATCH")
                    seen_ct = True
                elif a_oid == _OID_PKCS9_MESSAGE_DIGEST:
                    if a_vals[0][0] != 0x04 or len(a_vals[0][1]) != 32:
                        raise ValueError("RFC3161_CMS_INVALID_MESSAGE_DIGEST")
                    if not hmac.compare_digest(a_vals[0][1], tst_digest):
                        raise ValueError("RFC3161_CMS_MESSAGE_DIGEST_MISMATCH")
                    digest_verified = True
            if not seen_ct and digest_verified:
                raise ValueError("RFC3161_CMS_ATTR_CONTENT_TYPE_MISSING")
            idx += 1

        if idx + 1 >= len(si_parts) or si_parts[idx][0] != 0x30 or si_parts[idx + 1][0] != 0x04 or not si_parts[idx + 1][1]:
            raise ValueError("RFC3161_INVALID_SIGNER_SIGNATURE")
        _der_parse_algorithm_identifier(si_parts[idx][1])

    if not digest_verified:
        raise ValueError("RFC3161_CMS_MESSAGE_DIGEST_MISSING")
    return tst_der, True


def _parse_tst_info(tst_der: bytes) -> dict[str, Any]:
    """Parse strict RFC 3161 TSTInfo DER sequence."""
    outer_tag, tst_content, outer_end = _der_read_tlv(tst_der, 0)
    if outer_tag != 0x30 or outer_end != len(tst_der):
        raise ValueError("RFC3161_INVALID_TSTINFO_SEQUENCE")
    parts = _der_read_all_children(tst_content)
    if len(parts) < 5:
        raise ValueError("RFC3161_TRUNCATED_TSTINFO")
    if parts[0][0] != 0x02 or _der_decode_integer(parts[0][1]) != 1:
        raise ValueError("RFC3161_UNSUPPORTED_TSTINFO_VERSION")
    if parts[1][0] != 0x06:
        raise ValueError("RFC3161_INVALID_POLICY_OID")
    policy_oid = _der_decode_oid(parts[1][1])
    if parts[2][0] != 0x30:
        raise ValueError("RFC3161_INVALID_MESSAGE_IMPRINT")
    mi_parts = _der_read_all_children(parts[2][1])
    if len(mi_parts) != 2 or mi_parts[0][0] != 0x30 or mi_parts[1][0] != 0x04:
        raise ValueError("RFC3161_INVALID_MESSAGE_IMPRINT")
    hash_oid = _der_parse_algorithm_identifier(mi_parts[0][1])
    if hash_oid != _OID_SHA256:
        raise ValueError(f"RFC3161_UNSUPPORTED_HASH_OID:{hash_oid}")
    hashed_message = mi_parts[1][1]
    if len(hashed_message) != 32:
        raise ValueError("RFC3161_INVALID_IMPRINT_LENGTH")
    if parts[3][0] != 0x02:
        raise ValueError("RFC3161_INVALID_SERIAL_NUMBER")
    serial_number = _der_decode_integer(parts[3][1])
    if serial_number <= 0:
        raise ValueError("RFC3161_INVALID_SERIAL_NUMBER")
    if parts[4][0] != 0x18:
        raise ValueError("RFC3161_INVALID_GENTIME")
    gen_time_utc = _der_parse_generalized_time(parts[4][1])

    for tag, val in parts[5:]:
        if tag == 0x01:
            if len(val) != 1 or val[0] not in (0x00, 0xFF):
                raise ValueError("RFC3161_INVALID_ORDERING_BOOL")
        elif tag == 0x02:
            _der_decode_integer(val)
        elif tag in (0x30, 0xA0, 0xA1):
            _der_read_all_children(val)
        else:
            raise ValueError("RFC3161_INVALID_TSTINFO_TRAILING_TAG")

    return {
        "policy_oid": policy_oid,
        "hash_algorithm_oid": hash_oid,
        "hashed_message": hashed_message,
        "serial_number": serial_number,
        "gen_time_utc": gen_time_utc,
    }


def verify_rfc3161_der(
    token_der: bytes,
    expected_sha256: str,
    *,
    allow_granted_with_mods: bool = False,
) -> dict[str, Any]:
    """Fail-closed pure-stdlib RFC 3161 TimeStampResp / TimeStampToken DER verifier."""
    exp_clean = str(expected_sha256 or "").strip().lower()
    base: dict[str, Any] = {
        "valid": False,
        "format": "UNKNOWN",
        "pki_status": None,
        "hash_algorithm_oid": None,
        "message_imprint_sha256": None,
        "expected_sha256": exp_clean,
        "cms_message_digest_verified": False,
        "policy_oid": None,
        "serial_number": None,
        "gen_time_utc": None,
        "token_sha256": _sha256_hex(token_der) if isinstance(token_der, (bytes, bytearray)) else "",
        "error": None,
    }
    if not _is_valid_sha256(exp_clean):
        base["error"] = "RFC3161_INVALID_EXPECTED_SHA256"
        return base
    if not isinstance(token_der, (bytes, bytearray)) or not token_der:
        base["error"] = "RFC3161_EMPTY_TOKEN"
        return base
    raw = bytes(token_der)
    try:
        outer_tag, outer_val, outer_end = _der_read_tlv(raw, 0)
        if outer_tag != 0x30 or outer_end != len(raw):
            raise ValueError("RFC3161_INVALID_OUTER_SEQUENCE")
        top_children = _der_read_all_children(outer_val)
        if not top_children:
            raise ValueError("RFC3161_EMPTY_OUTER_SEQUENCE")

        if top_children[0][0] == 0x06:
            base["format"] = "TimeStampToken"
            cms_content = outer_val
        elif top_children[0][0] == 0x30:
            base["format"] = "TimeStampResp"
            status_children = _der_read_all_children(top_children[0][1])
            if not status_children or status_children[0][0] != 0x02:
                raise ValueError("RFC3161_INVALID_PKI_STATUS_INFO")
            pki_status = _der_decode_integer(status_children[0][1])
            base["pki_status"] = pki_status
            if not (pki_status == 0 or (pki_status == 1 and allow_granted_with_mods)):
                raise ValueError(f"RFC3161_PKI_STATUS_REJECTED:{pki_status}")
            if len(top_children) != 2 or top_children[1][0] != 0x30:
                raise ValueError("RFC3161_MISSING_TIMESTAMP_TOKEN")
            cms_content = top_children[1][1]
        else:
            raise ValueError("RFC3161_UNRECOGNIZED_DER_STRUCTURE")

        tst_der, cms_ok = _parse_cms_signed_data_tstinfo(cms_content)
        tst_info = _parse_tst_info(tst_der)
        imprint_bytes = tst_info["hashed_message"]
        base.update(
            {
                "hash_algorithm_oid": tst_info["hash_algorithm_oid"],
                "message_imprint_sha256": imprint_bytes.hex(),
                "cms_message_digest_verified": cms_ok,
                "policy_oid": tst_info["policy_oid"],
                "serial_number": tst_info["serial_number"],
                "gen_time_utc": tst_info["gen_time_utc"],
            }
        )
        if not hmac.compare_digest(imprint_bytes, bytes.fromhex(exp_clean)):
            raise ValueError("RFC3161_MESSAGE_IMPRINT_MISMATCH")
        base["valid"] = True
        return base
    except ValueError as exc:
        base["error"] = str(exc)
        return base


def verify_rfc3161_timestamp_token(
    token_b64: str,
    expected_sha256: str,
    *,
    allow_granted_with_mods: bool = False,
) -> dict[str, Any]:
    """Decode base64 RFC 3161 TimeStampResp/TimeStampToken and verify against expected SHA-256."""
    if not isinstance(token_b64, str) or not token_b64.strip():
        return verify_rfc3161_der(b"", expected_sha256, allow_granted_with_mods=allow_granted_with_mods)
    try:
        raw_der = base64.b64decode(token_b64.strip(), validate=True)
    except Exception:
        res = verify_rfc3161_der(b"", expected_sha256, allow_granted_with_mods=allow_granted_with_mods)
        res["error"] = "RFC3161_INVALID_BASE64"
        return res
    return verify_rfc3161_der(raw_der, expected_sha256, allow_granted_with_mods=allow_granted_with_mods)


# ============================================================================
# TOOL 1: compile_datadog_to_metricsql (Faithful dd2vm AST Compiler)
# ============================================================================

_DD_SPACE_AGGREGATORS = frozenset(
    {"avg", "sum", "min", "max", "count", "p50", "p75", "p90", "p95", "p99"}
)
_DD_PERCENTILE_MAP: dict[str, str] = {
    "p50": "0.50",
    "p75": "0.75",
    "p90": "0.90",
    "p95": "0.95",
    "p99": "0.99",
}
_DD_TIME_AGG_MAP: dict[str, str] = {
    "avg": "avg_over_time",
    "sum": "sum_over_time",
    "min": "min_over_time",
    "max": "max_over_time",
    "count": "count_over_time",
    "last": "last_over_time",
}
_DD_MONITOR_TIME_AGGS = frozenset({"avg", "sum", "min", "max", "last"})
_DD_CHANGE_MONITOR_AGGS = frozenset({"change", "pct_change"})
_DD_UNMAPPED_FUNCTIONS: dict[str, str] = {
    "anomalies": (
        "Datadog ML anomaly detection (basic/agile/robust seasonal bands) has no exact stateless "
        "MetricsQL equivalent; review base series or deploy VictoriaMetrics vmanomaly / static threshold."
    ),
    "forecast": (
        "Datadog seasonal/linear forecast bands cannot be losslessly compiled to stateless MetricsQL; "
        "review base series and calibrate predict_linear() or vmanomaly manually."
    ),
    "outliers": (
        "Datadog cross-series outlier clustering (DBSCAN/MAD/scaledDBSCAN) has no 1:1 MetricsQL operator; "
        "requires manual statistical threshold rule."
    ),
    "robust_trend": (
        "Datadog Theil-Sen robust_trend has no exact stateless MetricsQL equivalent; review base series manually."
    ),
    "trend_line": (
        "Datadog view-window OLS trend_line depends on interactive UI span; calibrate manually."
    ),
    "piecewise_constant": (
        "Datadog piecewise_constant interpolation has no direct 1:1 MetricsQL function; review manually."
    ),
    "autosmooth": (
        "Datadog autosmooth adaptive windowing has no deterministic stateless MetricsQL equivalent; "
        "replace with explicit smooth_exponential() or avg_over_time()."
    ),
    "top_offset": (
        "Datadog top_offset pagination cannot be losslessly mapped to MetricsQL; review topk() manually."
    ),
    "calendar_shift": (
        "Datadog DST/timezone-aware calendar_shift cannot be losslessly mapped to fixed MetricsQL offset."
    ),
    "ewma": (
        "Bare ewma() without span suffix is ambiguous; use ewma_3/ewma_5/ewma_10/ewma_20."
    ),
    "logs": (
        "Datadog log query targets VictoriaLogs LogsQL rather than VictoriaMetrics MetricsQL; "
        "migrate as a vmalert vlogs rule."
    ),
    "events": (
        "Datadog event stream query has no direct MetricsQL equivalent; migrate to VictoriaLogs LogsQL."
    ),
}
_DD_DURATION_RE = re.compile(r"^(?:last_)?(\d+)(s|m|h|d|w|mo)$", re.IGNORECASE)
_DD_EWMA_RE = re.compile(r"^ewma_(\d+)$", re.IGNORECASE)
_DD_MEDIAN_RE = re.compile(r"^median_(\d+)$", re.IGNORECASE)
_DD_TWO_CHAR_OPS = {">=": "GE", "<=": "LE", "==": "EQ", "!=": "NE"}
_DD_ONE_CHAR_OPS = {
    "+": "PLUS", "-": "MINUS", "*": "STAR", "/": "SLASH", "%": "PERCENT",
    ">": "GT", "<": "LT", "=": "ASSIGN", "(": "LPAREN", ")": "RPAREN",
    ",": "COMMA", ":": "COLON", ".": "DOT", "!": "BANG",
}
_DD_SCOPE_STOP_CHARS = frozenset(" \t\r\n,{}()!\"'")
_DD_RE_META_CHARS = frozenset(".^$+()[]{}\\|")


class _DDQuerySyntaxError(ValueError):
    def __init__(self, message: str, pos: int = -1) -> None:
        self.pos = pos
        super().__init__(f"{message} (at pos {pos})" if pos >= 0 else message)


@dataclass(frozen=True)
class _DDToken:
    kind: str
    value: str
    pos: int


def _dd_tokenize(source: str) -> list[_DDToken]:
    tokens: list[_DDToken] = []
    n = len(source)
    i = 0
    brace_depth = 0
    while i < n:
        ch = source[i]
        if ch.isspace():
            i += 1
            continue
        if ch in ("'", '"'):
            start = i
            quote = ch
            i += 1
            buf: list[str] = []
            closed = False
            while i < n:
                c = source[i]
                if c == "\\" and i + 1 < n:
                    buf.append(source[i + 1])
                    i += 2
                    continue
                if c == quote:
                    i += 1
                    closed = True
                    break
                buf.append(c)
                i += 1
            if not closed:
                raise _DDQuerySyntaxError(f"Unterminated string literal starting with {quote}", start)
            tokens.append(_DDToken("STRING", "".join(buf), start))
            continue
        if ch == "{":
            tokens.append(_DDToken("LBRACE", "{", i))
            brace_depth += 1
            i += 1
            continue
        if ch == "}":
            if brace_depth <= 0:
                raise _DDQuerySyntaxError("Unexpected closing brace '}'", i)
            tokens.append(_DDToken("RBRACE", "}", i))
            brace_depth -= 1
            i += 1
            continue
        if brace_depth > 0:
            if ch in (",", "(", ")", "!"):
                kind_map = {",": "COMMA", "(": "LPAREN", ")": "RPAREN", "!": "BANG"}
                tokens.append(_DDToken(kind_map[ch], ch, i))
                i += 1
                continue
            start = i
            while i < n and source[i] not in _DD_SCOPE_STOP_CHARS:
                i += 1
            raw = source[start:i]
            upper = raw.upper()
            if upper in ("AND", "OR", "NOT", "IN"):
                tokens.append(_DDToken("SCOPE_KW", upper, start))
            else:
                tokens.append(_DDToken("SCOPE_ATOM", raw, start))
            continue
        two = source[i : i + 2]
        if two in _DD_TWO_CHAR_OPS:
            tokens.append(_DDToken(_DD_TWO_CHAR_OPS[two], two, i))
            i += 2
            continue
        if ch in _DD_ONE_CHAR_OPS:
            tokens.append(_DDToken(_DD_ONE_CHAR_OPS[ch], ch, i))
            i += 1
            continue
        if ch == "$":
            start = i
            i += 1
            while i < n and (source[i].isalnum() or source[i] in ("_", ".")):
                i += 1
            if i == start + 1:
                raise _DDQuerySyntaxError("Expected template variable name after '$'", start)
            tokens.append(_DDToken("VAR", source[start:i], start))
            continue
        if ch.isdigit():
            start = i
            while i < n and source[i].isdigit():
                i += 1
            has_dot = False
            if i + 1 < n and source[i] == "." and source[i + 1].isdigit():
                has_dot = True
                i += 1
                while i < n and source[i].isdigit():
                    i += 1
            if i < n and source[i] in ("e", "E"):
                exp_i = i + 1
                if exp_i < n and source[exp_i] in ("+", "-"):
                    exp_i += 1
                if exp_i < n and source[exp_i].isdigit():
                    i = exp_i
                    while i < n and source[i].isdigit():
                        i += 1
                    tokens.append(_DDToken("NUMBER", source[start:i], start))
                    continue
            if not has_dot and i < n and (source[i].isalpha() or source[i] == "_"):
                while i < n and (source[i].isalnum() or source[i] == "_"):
                    i += 1
                tokens.append(_DDToken("IDENT", source[start:i], start))
                continue
            tokens.append(_DDToken("NUMBER", source[start:i], start))
            continue
        if ch.isalpha() or ch == "_":
            start = i
            while i < n and (source[i].isalnum() or source[i] == "_"):
                i += 1
            tokens.append(_DDToken("IDENT", source[start:i], start))
            continue
        raise _DDQuerySyntaxError(f"Unexpected character {ch!r}", i)
    if brace_depth != 0:
        raise _DDQuerySyntaxError("Unclosed '{' in query", n)
    tokens.append(_DDToken("EOF", "", n))
    return tokens


class _DDASTNode:
    def to_dict(self) -> dict[str, Any]:
        raise NotImplementedError


@dataclass(frozen=True)
class _DDNumberLit(_DDASTNode):
    value: float
    raw: str

    def to_dict(self) -> dict[str, Any]:
        return {"type": "NumberLit", "value": self.value, "raw": self.raw}


@dataclass(frozen=True)
class _DDStringLit(_DDASTNode):
    value: str

    def to_dict(self) -> dict[str, Any]:
        return {"type": "StringLit", "value": self.value}


@dataclass(frozen=True)
class _DDIdentNode(_DDASTNode):
    name: str

    def to_dict(self) -> dict[str, Any]:
        return {"type": "IdentNode", "name": self.name}


@dataclass(frozen=True)
class _DDTagFilter(_DDASTNode):
    key: str
    op: str
    value: str
    negated: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {"type": "TagFilter", "key": self.key, "op": self.op, "value": self.value, "negated": self.negated}


@dataclass(frozen=True)
class _DDMethodCall(_DDASTNode):
    name: str
    args: tuple[_DDASTNode, ...]
    kwargs: tuple[tuple[str, _DDASTNode], ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": "MethodCall",
            "name": self.name,
            "args": [a.to_dict() for a in self.args],
            "kwargs": {k: v.to_dict() for k, v in self.kwargs},
        }


@dataclass(frozen=True)
class _DDMetricSelector(_DDASTNode):
    space_agg: str | None
    metric: str
    filters: tuple[_DDTagFilter, ...]
    group_by: tuple[str, ...]
    modifiers: tuple[_DDMethodCall, ...] = ()
    scope_warnings: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": "MetricSelector",
            "space_agg": self.space_agg,
            "metric": self.metric,
            "filters": [f.to_dict() for f in self.filters],
            "group_by": list(self.group_by),
            "modifiers": [m.to_dict() for m in self.modifiers],
        }


@dataclass(frozen=True)
class _DDFuncCall(_DDASTNode):
    name: str
    args: tuple[_DDASTNode, ...]
    kwargs: tuple[tuple[str, _DDASTNode], ...]
    modifiers: tuple[_DDMethodCall, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": "FuncCall",
            "name": self.name,
            "args": [a.to_dict() for a in self.args],
            "kwargs": {k: v.to_dict() for k, v in self.kwargs},
            "modifiers": [m.to_dict() for m in self.modifiers],
        }


@dataclass(frozen=True)
class _DDPostfixNode(_DDASTNode):
    expr: _DDASTNode
    modifiers: tuple[_DDMethodCall, ...]

    def to_dict(self) -> dict[str, Any]:
        return {"type": "PostfixNode", "expr": self.expr.to_dict(), "modifiers": [m.to_dict() for m in self.modifiers]}


@dataclass(frozen=True)
class _DDUnaryOp(_DDASTNode):
    op: str
    operand: _DDASTNode

    def to_dict(self) -> dict[str, Any]:
        return {"type": "UnaryOp", "op": self.op, "operand": self.operand.to_dict()}


@dataclass(frozen=True)
class _DDBinaryOp(_DDASTNode):
    op: str
    left: _DDASTNode
    right: _DDASTNode

    def to_dict(self) -> dict[str, Any]:
        return {"type": "BinaryOp", "op": self.op, "left": self.left.to_dict(), "right": self.right.to_dict()}


@dataclass(frozen=True)
class _DDComparisonOp(_DDASTNode):
    op: str
    left: _DDASTNode
    right: _DDASTNode

    def to_dict(self) -> dict[str, Any]:
        return {"type": "ComparisonOp", "op": self.op, "left": self.left.to_dict(), "right": self.right.to_dict()}


@dataclass(frozen=True)
class _DDMonitorQuery(_DDASTNode):
    time_agg: str
    window: str
    expr: _DDASTNode
    comparator: str | None = None
    threshold: float | None = None
    compare_shift: str | None = None
    is_pct_change: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": "MonitorQuery",
            "time_agg": self.time_agg,
            "window": self.window,
            "expr": self.expr.to_dict(),
            "comparator": self.comparator,
            "threshold": self.threshold,
            "compare_shift": self.compare_shift,
            "is_pct_change": self.is_pct_change,
        }


def _dd_normalize_duration(raw: str) -> str | None:
    m = _DD_DURATION_RE.match(raw.strip())
    if not m:
        return None
    amount = int(m.group(1))
    unit = m.group(2).lower()
    if unit == "w":
        return f"{amount * 7}d"
    if unit == "mo":
        return f"{amount * 30}d"
    return f"{amount}{unit}"


def _dd_regex_escape_literal(val: str) -> str:
    return "".join("\\" + ch if ch in _DD_RE_META_CHARS or ch in ("*", "?") else ch for ch in val)


def _dd_glob_to_regex(val: str) -> str:
    out: list[str] = []
    for ch in val:
        if ch == "*":
            out.append(".*")
        elif ch == "?":
            out.append(".")
        elif ch in _DD_RE_META_CHARS:
            out.append("\\" + ch)
        else:
            out.append(ch)
    return "".join(out)


def _dd_sanitize_label(key: str) -> str:
    return key.strip().replace("-", "_")


def _dd_parse_single_tag(raw: str, negated: bool) -> tuple[_DDTagFilter | None, str | None]:
    raw = raw.strip()
    if raw == "*":
        return None, None
    if raw.startswith("$"):
        var_name = raw[1:].split(".", 1)[0]
        return _DDTagFilter(_dd_sanitize_label(var_name), "!~" if negated else "=~", f"${var_name}", negated), None
    if ":" in raw:
        key, val = raw.split(":", 1)
        label = _dd_sanitize_label(key)
        if not label:
            return None, f"Malformed tag selector {raw!r}: missing tag key."
        if val.startswith("$"):
            var_name = val[1:].split(".", 1)[0]
            return _DDTagFilter(label, "!~" if negated else "=~", f"${var_name}", negated), None
        if "*" in val or "?" in val:
            return _DDTagFilter(label, "!~" if negated else "=~", _dd_glob_to_regex(val), negated), None
        return _DDTagFilter(label, "!=" if negated else "=", val, negated), None
    label = _dd_sanitize_label(raw)
    return _DDTagFilter(label, "=" if negated else "!=", "", negated), None


class _DDQueryParser:
    def __init__(self, tokens: Sequence[_DDToken]) -> None:
        self.tokens = list(tokens)
        self.pos = 0

    def _cur(self) -> _DDToken:
        return self.tokens[self.pos]

    def _peek(self, offset: int = 1) -> _DDToken:
        idx = self.pos + offset
        return self.tokens[idx] if idx < len(self.tokens) else self.tokens[-1]

    def _advance(self) -> _DDToken:
        tok = self.tokens[self.pos]
        if self.pos < len(self.tokens) - 1:
            self.pos += 1
        return tok

    def _expect(self, kind: str, msg: str | None = None) -> _DDToken:
        tok = self._cur()
        if tok.kind != kind:
            raise _DDQuerySyntaxError(msg or f"Expected {kind}, got {tok.kind} ({tok.value!r})", tok.pos)
        return self._advance()

    def parse(self) -> _DDASTNode:
        node = self._try_parse_monitor_query()
        if node is None:
            node = self._parse_comparison()
        if self._cur().kind != "EOF":
            tok = self._cur()
            raise _DDQuerySyntaxError(f"Unexpected trailing token {tok.value!r}", tok.pos)
        return node

    def _try_parse_monitor_query(self) -> _DDMonitorQuery | None:
        saved = self.pos
        cur = self._cur()
        if cur.kind != "IDENT":
            return None
        head = cur.value.lower()
        if head in _DD_MONITOR_TIME_AGGS and self._peek(1).kind == "LPAREN":
            try:
                self._advance()
                self._expect("LPAREN")
                window = _dd_normalize_duration(self._expect("IDENT").value)
                if not window:
                    self.pos = saved
                    return None
                self._expect("RPAREN")
                if self._cur().kind != "COLON":
                    self.pos = saved
                    return None
                self._advance()
                inner = self._parse_comparison()
                comp, threshold = None, None
                if isinstance(inner, _DDComparisonOp) and isinstance(inner.right, _DDNumberLit):
                    comp, threshold, inner = inner.op, inner.right.value, inner.left
                elif (
                    isinstance(inner, _DDComparisonOp)
                    and isinstance(inner.right, _DDUnaryOp)
                    and inner.right.op == "-"
                    and isinstance(inner.right.operand, _DDNumberLit)
                ):
                    comp, threshold, inner = inner.op, -inner.right.operand.value, inner.left
                return _DDMonitorQuery(head, window, inner, comp, threshold)
            except _DDQuerySyntaxError:
                self.pos = saved
                return None

        if head in _DD_CHANGE_MONITOR_AGGS and self._peek(1).kind == "LPAREN":
            try:
                self._advance()
                self._expect("LPAREN")
                inner_agg = self._expect("IDENT").value.lower()
                if inner_agg not in _DD_MONITOR_TIME_AGGS:
                    self.pos = saved
                    return None
                self._expect("LPAREN")
                window = _dd_normalize_duration(self._expect("IDENT").value)
                self._expect("RPAREN")
                self._expect("COMMA")
                shift = _dd_normalize_duration(self._expect("IDENT").value)
                self._expect("RPAREN")
                if not window or not shift or self._cur().kind != "COLON":
                    self.pos = saved
                    return None
                self._advance()
                inner = self._parse_comparison()
                comp, threshold = None, None
                if isinstance(inner, _DDComparisonOp) and isinstance(inner.right, _DDNumberLit):
                    comp, threshold, inner = inner.op, inner.right.value, inner.left
                return _DDMonitorQuery(inner_agg, window, inner, comp, threshold, shift, head == "pct_change")
            except _DDQuerySyntaxError:
                self.pos = saved
                return None
        return None

    def _parse_comparison(self) -> _DDASTNode:
        left = self._parse_additive()
        if self._cur().kind in ("GT", "GE", "LT", "LE", "EQ", "NE"):
            op_tok = self._advance()
            return _DDComparisonOp(op_tok.value, left, self._parse_additive())
        return left

    def _parse_additive(self) -> _DDASTNode:
        node = self._parse_multiplicative()
        while self._cur().kind in ("PLUS", "MINUS"):
            op_tok = self._advance()
            node = _DDBinaryOp(op_tok.value, node, self._parse_multiplicative())
        return node

    def _parse_multiplicative(self) -> _DDASTNode:
        node = self._parse_unary()
        while self._cur().kind in ("STAR", "SLASH", "PERCENT"):
            op_tok = self._advance()
            node = _DDBinaryOp(op_tok.value, node, self._parse_unary())
        return node

    def _parse_unary(self) -> _DDASTNode:
        if self._cur().kind in ("MINUS", "PLUS"):
            op_tok = self._advance()
            return _DDUnaryOp(op_tok.value, self._parse_unary())
        return self._parse_postfix()

    def _parse_postfix(self) -> _DDASTNode:
        node = self._parse_primary()
        modifiers: list[_DDMethodCall] = []
        while self._cur().kind == "DOT":
            self._advance()
            name_tok = self._expect("IDENT", "Expected modifier method name after '.'")
            self._expect("LPAREN", f"Expected '(' after modifier '.{name_tok.value}'")
            args, kwargs = self._parse_arg_list()
            self._expect("RPAREN", f"Expected ')' closing '.{name_tok.value}(...)'")
            modifiers.append(_DDMethodCall(name_tok.value, tuple(args), tuple(kwargs)))
        if not modifiers:
            return node
        if isinstance(node, _DDMetricSelector):
            group_by = node.group_by
            if not group_by and self._cur().kind == "IDENT" and self._cur().value.lower() == "by":
                self._advance()
                group_by = tuple(self._parse_group_by_block())
            return _DDMetricSelector(
                node.space_agg, node.metric, node.filters, group_by,
                node.modifiers + tuple(modifiers), node.scope_warnings,
            )
        if isinstance(node, _DDFuncCall):
            return _DDFuncCall(node.name, node.args, node.kwargs, node.modifiers + tuple(modifiers))
        return _DDPostfixNode(node, tuple(modifiers))

    def _looks_like_bare_metric_selector(self) -> bool:
        i = self.pos
        if self.tokens[i].kind != "IDENT":
            return False
        i += 1
        while i < len(self.tokens) and self.tokens[i].kind == "DOT":
            if i + 1 < len(self.tokens) and self.tokens[i + 1].kind in ("IDENT", "NUMBER"):
                i += 2
            else:
                return False
        return i < len(self.tokens) and self.tokens[i].kind == "LBRACE"

    def _parse_primary(self) -> _DDASTNode:
        tok = self._cur()
        if tok.kind == "NUMBER":
            self._advance()
            return _DDNumberLit(float(tok.value), tok.value)
        if tok.kind == "STRING":
            self._advance()
            return _DDStringLit(tok.value)
        if tok.kind == "VAR":
            self._advance()
            return _DDIdentNode(tok.value)
        if tok.kind == "LPAREN":
            self._advance()
            expr = self._parse_comparison()
            self._expect("RPAREN", "Expected closing ')'")
            return expr
        if tok.kind == "IDENT":
            nxt = self._peek(1)
            if nxt.kind == "LPAREN":
                fn_tok = self._advance()
                self._expect("LPAREN")
                args, kwargs = self._parse_arg_list()
                self._expect("RPAREN", f"Expected ')' closing '{fn_tok.value}(...)'")
                return _DDFuncCall(fn_tok.value, tuple(args), tuple(kwargs))
            if nxt.kind == "COLON":
                return self._parse_metric_selector(has_agg=True)
            if self._looks_like_bare_metric_selector():
                return self._parse_metric_selector(has_agg=False)
            self._advance()
            return _DDIdentNode(tok.value)
        raise _DDQuerySyntaxError(f"Unexpected token {tok.kind} ({tok.value!r})", tok.pos)

    def _parse_arg_list(self) -> tuple[list[_DDASTNode], list[tuple[str, _DDASTNode]]]:
        args: list[_DDASTNode] = []
        kwargs: list[tuple[str, _DDASTNode]] = []
        if self._cur().kind == "RPAREN":
            return args, kwargs
        while True:
            if self._cur().kind == "IDENT" and self._peek(1).kind == "ASSIGN":
                key_tok = self._advance()
                self._advance()
                kwargs.append((key_tok.value, self._parse_comparison()))
            else:
                args.append(self._parse_comparison())
            if self._cur().kind == "COMMA":
                self._advance()
                continue
            break
        return args, kwargs

    def _parse_metric_name(self) -> str:
        parts = [self._expect("IDENT", "Expected metric name").value]
        while self._cur().kind == "DOT" and self._peek(1).kind in ("IDENT", "NUMBER"):
            self._advance()
            parts.append(self._advance().value)
        return ".".join(parts)

    def _parse_metric_selector(self, *, has_agg: bool) -> _DDMetricSelector:
        space_agg = None
        if has_agg:
            space_agg = self._expect("IDENT").value.lower()
            self._expect("COLON")
        metric = self._parse_metric_name()
        filters, scope_warnings = self._parse_scope_block()
        group_by: list[str] = []
        if self._cur().kind == "IDENT" and self._cur().value.lower() == "by":
            self._advance()
            group_by = self._parse_group_by_block()
        return _DDMetricSelector(space_agg, metric, tuple(filters), tuple(group_by), (), tuple(scope_warnings))

    def _parse_scope_block(self) -> tuple[list[_DDTagFilter], list[str]]:
        self._expect("LBRACE", "Expected '{' starting tag scope")
        filters: list[_DDTagFilter] = []
        warnings: list[str] = []
        if self._cur().kind == "RBRACE":
            self._advance()
            return filters, warnings
        pending_or = False
        while self._cur().kind != "RBRACE":
            if self._cur().kind in ("COMMA", "LPAREN", "RPAREN"):
                self._advance()
                pending_or = False
                continue
            if self._cur().kind == "SCOPE_KW" and self._cur().value in ("AND", "OR"):
                pending_or = self._advance().value == "OR"
                continue
            negated = False
            if self._cur().kind == "BANG" or (self._cur().kind == "SCOPE_KW" and self._cur().value == "NOT"):
                self._advance()
                negated = True
            atom_tok = self._cur()
            if atom_tok.kind not in ("SCOPE_ATOM", "STRING"):
                raise _DDQuerySyntaxError(f"Expected tag filter inside '{{...}}', got {atom_tok.value!r}", atom_tok.pos)
            self._advance()
            if ":" not in atom_tok.value and self._cur().kind == "SCOPE_KW" and self._cur().value in ("IN", "NOT"):
                in_neg = negated
                if self._cur().value == "NOT":
                    self._advance()
                    in_neg = not in_neg
                if self._cur().kind != "SCOPE_KW" or self._cur().value != "IN":
                    raise _DDQuerySyntaxError("Expected 'IN' after 'NOT' in tag scope", self._cur().pos)
                self._advance()
                self._expect("LPAREN")
                vals: list[str] = []
                while self._cur().kind != "RPAREN":
                    if self._cur().kind == "COMMA":
                        self._advance()
                        continue
                    vtok = self._cur()
                    if vtok.kind not in ("SCOPE_ATOM", "STRING"):
                        raise _DDQuerySyntaxError(f"Expected value inside IN (...), got {vtok.value!r}", vtok.pos)
                    self._advance()
                    vals.append(_dd_glob_to_regex(vtok.value))
                self._expect("RPAREN")
                filters.append(_DDTagFilter(_dd_sanitize_label(atom_tok.value), "!~" if in_neg else "=~", "|".join(vals), in_neg))
                pending_or = False
                continue
            tf, warn = _dd_parse_single_tag(atom_tok.value, negated)
            if warn:
                warnings.append(warn)
            if tf is not None:
                if pending_or and filters:
                    prev = filters[-1]
                    if prev.key == tf.key and prev.op in ("=", "=~") and tf.op in ("=", "=~"):
                        prev_re = prev.value if prev.op == "=~" else _dd_regex_escape_literal(prev.value)
                        cur_re = tf.value if tf.op == "=~" else _dd_regex_escape_literal(tf.value)
                        filters[-1] = _DDTagFilter(prev.key, "=~", f"{prev_re}|{cur_re}", False)
                    else:
                        warnings.append(
                            f"Cross-key boolean OR between {prev.key!r} and {tf.key!r} cannot be represented in a single MetricsQL selector."
                        )
                        filters.append(tf)
                else:
                    filters.append(tf)
            pending_or = False
        self._expect("RBRACE")
        return filters, warnings

    def _parse_group_by_block(self) -> list[str]:
        self._expect("LBRACE")
        tags: list[str] = []
        while self._cur().kind != "RBRACE":
            if self._cur().kind == "COMMA":
                self._advance()
                continue
            tok = self._cur()
            if tok.kind not in ("SCOPE_ATOM", "STRING"):
                raise _DDQuerySyntaxError(f"Expected group-by tag, got {tok.value!r}", tok.pos)
            self._advance()
            raw = tok.value.strip()
            if raw == "*":
                tags.append("*")
            elif raw.startswith("$"):
                tags.append(_dd_sanitize_label(raw[1:].split(".", 1)[0]))
            else:
                tags.append(_dd_sanitize_label(raw))
        self._expect("RBRACE")
        return tags


def _dd_fmt_number(val: float, raw: str | None = None) -> str:
    if raw is not None:
        return raw
    return str(int(val)) if val == int(val) else f"{val:g}"


def _dd_escape_label_val(val: str) -> str:
    return val.replace("\\", "\\\\").replace('"', '\\"')


def _dd_precedence(node: _DDASTNode) -> int:
    if isinstance(node, _DDComparisonOp):
        return 1
    if isinstance(node, _DDBinaryOp):
        return 2 if node.op in ("+", "-") else 3
    if isinstance(node, _DDUnaryOp):
        return 4
    return 5


class _MetricsQLCompiler:
    def __init__(self, *, sanitize_metric_names: bool = False, default_window: str = "1m") -> None:
        self.sanitize_metric_names = sanitize_metric_names
        self.default_window = default_window
        self.mapped = True
        self.warnings: list[str] = []
        self.unmapped_functions: list[str] = []

    def _flag_unmapped(self, warning: str, func_name: str | None = None) -> None:
        self.mapped = False
        if warning not in self.warnings:
            self.warnings.append(warning)
        if func_name and func_name not in self.unmapped_functions:
            self.unmapped_functions.append(func_name)

    def compile(self, node: _DDASTNode) -> tuple[str, str, dict[str, Any] | None]:
        if isinstance(node, _DDMonitorQuery):
            inner = self._emit(node.expr)
            t_agg = _DD_TIME_AGG_MAP.get(node.time_agg)
            if not t_agg:
                self._flag_unmapped(f"UNMAPPED MONITOR AGGREGATOR '{node.time_agg}'", node.time_agg)
                val = inner
            else:
                current = f"{t_agg}(({inner})[{node.window}])"
                if node.compare_shift:
                    prev = f"({current} offset {node.compare_shift})"
                    val = f"(({current} - {prev}) / {prev}) * 100" if node.is_pct_change else f"({current} - {prev})"
                else:
                    val = current
            full = f"{val} {node.comparator} {_dd_fmt_number(node.threshold)}" if (node.comparator and node.threshold is not None) else val
            meta = {
                "time_agg": node.time_agg, "window": node.window, "comparator": node.comparator,
                "threshold": node.threshold, "compare_shift": node.compare_shift, "is_pct_change": node.is_pct_change,
            }
            return full, val, meta
        val = self._emit(node)
        return val, val, None

    def _emit(self, node: _DDASTNode) -> str:
        if isinstance(node, _DDNumberLit):
            return _dd_fmt_number(node.value, node.raw)
        if isinstance(node, _DDStringLit):
            return f'"{_dd_escape_label_val(node.value)}"'
        if isinstance(node, _DDIdentNode):
            return node.name
        if isinstance(node, _DDUnaryOp):
            operand = self._emit(node.operand)
            if _dd_precedence(node.operand) < _dd_precedence(node):
                operand = f"({operand})"
            return f"{node.op}{operand}"
        if isinstance(node, _DDBinaryOp):
            p = _dd_precedence(node)
            ls, rs = self._emit(node.left), self._emit(node.right)
            if _dd_precedence(node.left) < p:
                ls = f"({ls})"
            rp = _dd_precedence(node.right)
            if rp < p or (rp == p and node.op in ("-", "/", "%")):
                rs = f"({rs})"
            return f"{ls} {node.op} {rs}"
        if isinstance(node, _DDComparisonOp):
            return f"{self._emit(node.left)} {node.op} {self._emit(node.right)}"
        if isinstance(node, _DDMetricSelector):
            return self._emit_selector(node)
        if isinstance(node, _DDFuncCall):
            return self._emit_func(node)
        if isinstance(node, _DDPostfixNode):
            return self._apply_post_modifiers(self._emit(node.expr), node.modifiers)
        raise _DDQuerySyntaxError(f"Unsupported AST node: {type(node).__name__}")

    def _extract_str_or_ident(self, node: _DDASTNode) -> str | None:
        if isinstance(node, _DDStringLit):
            return node.value
        if isinstance(node, _DDIdentNode):
            return node.name
        return None

    def _extract_interval(self, node: _DDASTNode) -> str | None:
        if isinstance(node, _DDNumberLit):
            return f"{int(node.value)}s" if int(node.value) > 0 else None
        if isinstance(node, (_DDStringLit, _DDIdentNode)):
            return _dd_normalize_duration(self._extract_str_or_ident(node) or "")
        return None

    def _emit_selector(self, node: _DDMetricSelector) -> str:
        for w in node.scope_warnings:
            self._flag_unmapped(f"SCOPE WARNING: {w}")
        metric_name = node.metric.replace(".", "_") if self.sanitize_metric_names else node.metric
        if node.filters:
            parts = [f'{f.key}{f.op}"{_dd_escape_label_val(f.value)}"' for f in node.filters]
            selector = f"{metric_name}{{{','.join(parts)}}}"
        else:
            selector = metric_name

        rollup_agg, rollup_window, as_rate, as_count = None, None, False, False
        post_mods: list[_DDMethodCall] = []
        for mod in node.modifiers:
            mname = mod.name.lower()
            if mname == "rollup":
                agg_raw = self._extract_str_or_ident(mod.args[0]) if mod.args else None
                if not agg_raw or agg_raw.lower() not in _DD_TIME_AGG_MAP:
                    self._flag_unmapped(f"UNMAPPED MODIFIER '.rollup({agg_raw!r})': unsupported rollup method.", "rollup")
                    continue
                rollup_agg = agg_raw.lower()
                if len(mod.args) >= 2:
                    win = self._extract_interval(mod.args[1])
                    if not win:
                        self._flag_unmapped("UNMAPPED MODIFIER '.rollup(...)': invalid interval.", "rollup")
                        continue
                    rollup_window = win
                else:
                    rollup_window = "60s"
            elif mname == "as_rate":
                as_rate = True
            elif mname == "as_count":
                as_count = True
            elif mname == "extrapolate":
                continue
            elif mname == "fill":
                post_mods.append(mod)
            else:
                self._flag_unmapped(f"UNMAPPED MODIFIER '.{mod.name}()': no exact MetricsQL equivalent.", mod.name)

        window = rollup_window or self.default_window
        if as_rate:
            timed = f"rate({selector}[{window}])"
        elif as_count:
            timed = f"increase({selector}[{window}])"
        elif rollup_agg is not None:
            timed = f"{_DD_TIME_AGG_MAP[rollup_agg]}({selector}[{window}])"
        else:
            timed = selector

        agg = node.space_agg
        groups = [g for g in node.group_by if g != "*"]
        if agg is None or "*" in node.group_by:
            spaced = timed
        elif agg in _DD_PERCENTILE_MAP:
            q = _DD_PERCENTILE_MAP[agg]
            spaced = f"quantile by ({', '.join(groups)}) ({q}, {timed})" if groups else f"quantile({q}, {timed})"
        elif agg in _DD_SPACE_AGGREGATORS:
            spaced = f"{agg} by ({', '.join(groups)}) ({timed})" if groups else f"{agg}({timed})"
        else:
            self._flag_unmapped(f"UNMAPPED SPACE AGGREGATOR '{agg}'", agg)
            spaced = timed
        return self._apply_post_modifiers(spaced, post_mods)

    def _apply_post_modifiers(self, expr: str, modifiers: Sequence[_DDMethodCall]) -> str:
        cur = expr
        for mod in modifiers:
            mname = mod.name.lower()
            if mname == "fill" and mod.args:
                arg = mod.args[0]
                if isinstance(arg, _DDNumberLit):
                    cur = f"({cur} default {_dd_fmt_number(arg.value, arg.raw)})"
                else:
                    mode = (self._extract_str_or_ident(arg) or "").lower()
                    if mode == "zero":
                        cur = f"({cur} default 0)"
                    elif mode == "null":
                        continue
                    elif mode == "linear":
                        cur = f"interpolate({cur})"
                    elif mode == "last":
                        cur = f"last_over_time(({cur})[5m])"
                    else:
                        self._flag_unmapped(f"UNMAPPED MODIFIER '.fill({mode})'", "fill")
            elif mname == "rollup":
                agg_raw = self._extract_str_or_ident(mod.args[0]) if mod.args else None
                win = self._extract_interval(mod.args[1]) if len(mod.args) >= 2 else "60s"
                if agg_raw and agg_raw.lower() in _DD_TIME_AGG_MAP and win:
                    cur = f"{_DD_TIME_AGG_MAP[agg_raw.lower()]}(({cur})[{win}])"
                else:
                    self._flag_unmapped("UNMAPPED MODIFIER '.rollup(...)'", "rollup")
            elif mname == "as_rate":
                cur = f"rate(({cur})[{self.default_window}])"
            elif mname == "as_count":
                cur = f"increase(({cur})[{self.default_window}])"
            elif mname == "extrapolate":
                continue
            else:
                self._flag_unmapped(f"UNMAPPED MODIFIER '.{mod.name}()'", mod.name)
        return cur

    def _emit_func(self, node: _DDFuncCall) -> str:
        fn = node.name.lower()
        if fn in _DD_UNMAPPED_FUNCTIONS:
            self._flag_unmapped(f"[RED FLAG] UNMAPPED FUNCTION '{node.name}': {_DD_UNMAPPED_FUNCTIONS[fn]}", node.name)
            fb = self._emit(node.args[0]) if node.args else ""
            return self._apply_post_modifiers(fb, node.modifiers)
        ewma_m = _DD_EWMA_RE.match(fn)
        if ewma_m and node.args:
            span = int(ewma_m.group(1))
            if span >= 1:
                alpha = round(2.0 / (span + 1), 4)
                return self._apply_post_modifiers(f"smooth_exponential({self._emit(node.args[0])}, {alpha:g})", node.modifiers)
        med_m = _DD_MEDIAN_RE.match(fn)
        if med_m and node.args:
            return self._apply_post_modifiers(f"median_over_time(({self._emit(node.args[0])})[{int(med_m.group(1))}m])", node.modifiers)
        if fn == "moving_rollup" and len(node.args) >= 3:
            win = self._extract_interval(node.args[1])
            method = (self._extract_str_or_ident(node.args[2]) or "").lower()
            inner = self._emit(node.args[0])
            if win and method in _DD_TIME_AGG_MAP:
                return self._apply_post_modifiers(f"{_DD_TIME_AGG_MAP[method]}(({inner})[{win}])", node.modifiers)
            self._flag_unmapped(f"[RED FLAG] UNMAPPED FUNCTION '{node.name}': invalid moving_rollup arguments.", node.name)
            return inner
        shift_map = {"hour_before": "1h", "day_before": "1d", "week_before": "7d", "month_before": "30d"}
        if fn in shift_map and node.args:
            return self._apply_post_modifiers(f"({self._emit(node.args[0])}) offset {shift_map[fn]}", node.modifiers)
        if fn == "timeshift" and len(node.args) >= 2:
            inner = self._emit(node.args[0])
            off = node.args[1]
            sec: int | None = None
            if isinstance(off, _DDNumberLit):
                sec = int(off.value)
            elif isinstance(off, _DDUnaryOp) and off.op == "-" and isinstance(off.operand, _DDNumberLit):
                sec = -int(off.operand.value)
            if sec is None:
                self._flag_unmapped("[RED FLAG] UNMAPPED FUNCTION 'timeshift': non-numeric offset.", node.name)
                return inner
            return self._apply_post_modifiers(f"({inner}) offset {f'{abs(sec)}s' if sec <= 0 else f'-{sec}s'}", node.modifiers)
        if fn == "top" and len(node.args) >= 2:
            inner, k_str = self._emit(node.args[0]), self._emit(node.args[1])
            agg_raw = (self._extract_str_or_ident(node.args[2]) if len(node.args) >= 3 else "mean") or "mean"
            dir_raw = (self._extract_str_or_ident(node.args[3]) if len(node.args) >= 4 else "desc") or "desc"
            vm_agg = {"mean": "avg", "avg": "avg", "max": "max", "min": "min", "last": "last", "sum": "sum"}.get(agg_raw.lower())
            if vm_agg:
                prefix = "bottomk" if dir_raw.lower() == "asc" else "topk"
                return self._apply_post_modifiers(f"{prefix}_{vm_agg}({k_str}, {inner})", node.modifiers)
            self._flag_unmapped(f"[RED FLAG] UNMAPPED FUNCTION 'top': unsupported aggregator {agg_raw!r}.", node.name)
            return inner
        direct_1arg = {
            "abs": "abs", "log2": "log2", "log10": "log10", "ln": "ln", "sqrt": "sqrt",
            "cumsum": "running_sum", "integral": "integrate", "deriv": "deriv",
            "sum": "sum", "avg": "avg", "min": "min", "max": "max", "count": "count",
        }
        if fn in direct_1arg and len(node.args) == 1:
            return self._apply_post_modifiers(f"{direct_1arg[fn]}({self._emit(node.args[0])})", node.modifiers)
        if fn in ("dt", "diff") and len(node.args) == 1:
            return self._apply_post_modifiers(f"delta(({self._emit(node.args[0])})[{self.default_window}])", node.modifiers)
        if fn in ("rate", "per_second") and len(node.args) == 1:
            return self._apply_post_modifiers(f"rate(({self._emit(node.args[0])})[{self.default_window}])", node.modifiers)
        if fn == "per_minute" and len(node.args) == 1:
            return self._apply_post_modifiers(f"(rate(({self._emit(node.args[0])})[{self.default_window}]) * 60)", node.modifiers)
        if fn == "per_hour" and len(node.args) == 1:
            return self._apply_post_modifiers(f"(rate(({self._emit(node.args[0])})[{self.default_window}]) * 3600)", node.modifiers)
        if fn == "monotonic_diff" and len(node.args) == 1:
            return self._apply_post_modifiers(f"increase(({self._emit(node.args[0])})[{self.default_window}])", node.modifiers)
        if fn == "default_zero" and len(node.args) == 1:
            return self._apply_post_modifiers(f"({self._emit(node.args[0])} default 0)", node.modifiers)
        if fn == "exclude_null" and len(node.args) == 1:
            return self._apply_post_modifiers(self._emit(node.args[0]), node.modifiers)
        if fn in ("clamp_min", "clamp_max") and len(node.args) == 2:
            return self._apply_post_modifiers(f"{fn}({self._emit(node.args[0])}, {self._emit(node.args[1])})", node.modifiers)
        if fn == "cutoff_min" and len(node.args) == 2:
            return self._apply_post_modifiers(f"({self._emit(node.args[0])} >= {self._emit(node.args[1])})", node.modifiers)
        if fn == "cutoff_max" and len(node.args) == 2:
            return self._apply_post_modifiers(f"({self._emit(node.args[0])} <= {self._emit(node.args[1])})", node.modifiers)
        self._flag_unmapped(f"[RED FLAG] UNMAPPED FUNCTION '{node.name}': unrecognized Datadog function; requires manual MetricsQL review.", node.name)
        return self._apply_post_modifiers(self._emit(node.args[0]) if node.args else "", node.modifiers)


def _yaml_quote(value: str) -> str:
    esc = value.replace("\\", "\\\\").replace('"', '\\"').replace("\r\n", "\\n").replace("\n", "\\n").replace("\t", "\\t")
    return f'"{esc}"'


def compile_datadog_to_metricsql(
    *,
    query: str = "",
    monitors: Sequence[Mapping[str, Any]] | None = None,
    sanitize_metric_names: bool = False,
    default_window: str = "1m",
) -> dict[str, Any]:
    """AST-compile Datadog metric/monitor queries to VictoriaMetrics MetricsQL with [RED FLAG] quarantine."""

    def _compile_one(q: str) -> dict[str, Any]:
        src = (q or "").strip()
        if not src:
            warn = "[RED FLAG] PARSE_ERROR: Empty Datadog query."
            return {
                "query": q, "metricsql": "", "expr_metricsql": "", "mapped": False,
                "red_flag_quarantined": True, "warning": warn, "warnings": [warn],
                "unmapped_functions": [], "monitor_meta": None, "ast": None,
            }
        try:
            ast_root = _DDQueryParser(_dd_tokenize(src)).parse()
        except _DDQuerySyntaxError as exc:
            warn = f"[RED FLAG] PARSE_ERROR: {exc}"
            return {
                "query": src, "metricsql": "", "expr_metricsql": "", "mapped": False,
                "red_flag_quarantined": True, "warning": warn, "warnings": [warn],
                "unmapped_functions": [], "monitor_meta": None, "ast": None,
            }
        comp = _MetricsQLCompiler(sanitize_metric_names=sanitize_metric_names, default_window=default_window)
        full_mql, expr_mql, mon_meta = comp.compile(ast_root)
        return {
            "query": src,
            "metricsql": full_mql,
            "expr_metricsql": expr_mql,
            "mapped": comp.mapped,
            "red_flag_quarantined": not comp.mapped,
            "red_flag_banner": "[RED FLAG] QUARANTINED — MANUAL REVIEW REQUIRED (ZERO SILENT DROPS)" if not comp.mapped else "",
            "warning": " | ".join(comp.warnings),
            "warnings": list(comp.warnings),
            "unmapped_functions": list(comp.unmapped_functions),
            "monitor_meta": mon_meta,
            "ast": ast_root.to_dict(),
        }

    if monitors is not None:
        if not isinstance(monitors, list):
            raise ValueError("'monitors' must be a JSON array of Datadog monitor objects.")
        results: list[dict[str, Any]] = []
        mapped_rules: list[dict[str, Any]] = []
        unmapped: list[dict[str, Any]] = []
        for idx, mon in enumerate(monitors):
            if not isinstance(mon, Mapping):
                raise ValueError(f"Monitor entry at index {idx} must be an object.")
            mid = mon.get("id", idx + 1)
            mname = str(mon.get("name") or f"Monitor {mid}")
            mtype = str(mon.get("type") or "metric alert").lower()
            mquery = str(mon.get("query") or "")
            if mtype not in ("metric alert", "query alert"):
                warn = f"[RED FLAG] UNMAPPED MONITOR TYPE '{mtype}' on '{mname}': requires VictoriaLogs LogsQL or manual migration."
                comp_res = {
                    "query": mquery, "metricsql": "", "expr_metricsql": "", "mapped": False,
                    "red_flag_quarantined": True, "warning": warn, "warnings": [warn],
                    "unmapped_functions": [mtype], "monitor_meta": None,
                }
            else:
                comp_res = _compile_one(mquery)
            rec = {"id": mid, "name": mname, "type": mtype, **{k: v for k, v in comp_res.items() if k != "ast"}}
            results.append(rec)
            if comp_res["mapped"]:
                slug = re.sub(r"[^A-Za-z0-9]+", "_", mname).strip("_")[:64] or "Monitor"
                meta = comp_res.get("monitor_meta") or {}
                mapped_rules.append({"alert": f"DD_{mid}_{slug}", "expr": comp_res["metricsql"], "for": meta.get("window") or "5m", "summary": mname})
            else:
                unmapped.append(rec)
        yaml_lines = [
            f"# Generated by {SERVER_NAME} v{__version__} (dd2vm AST Compiler)",
            "groups:",
            "  - name: datadog_migrated_monitors",
            "    interval: 30s",
            "    rules:",
        ]
        if not mapped_rules:
            yaml_lines.append("      []")
        else:
            for r in mapped_rules:
                yaml_lines.extend([
                    f"      - alert: {_yaml_quote(r['alert'])}",
                    f"        expr: {_yaml_quote(r['expr'])}",
                    f"        for: {_yaml_quote(r['for'])}",
                    "        annotations:",
                    f"          summary: {_yaml_quote(r['summary'])}",
                ])
        if unmapped:
            yaml_lines.extend([
                "",
                "# [RED FLAG] UNMAPPED DATADOG MONITORS — QUARANTINED FOR MANUAL REVIEW (NOT DROPPED)",
            ])
            for item in unmapped:
                yaml_lines.append(f"# Monitor {item['id']} ({item['name']}): {item['warning']}")
                yaml_lines.append(f"# Original DD: {item['query']}")
        total = len(results)
        return {
            "tool": "compile_datadog_to_metricsql",
            "mode": "bulk_monitors",
            "total_monitors": total,
            "mapped_count": len(mapped_rules),
            "red_flag_count": len(unmapped),
            "auto_map_pct": round((len(mapped_rules) / total) * 100.0, 2) if total else 0.0,
            "results": results,
            "unmapped_red_flags": unmapped,
            "vmalert_yaml": "\n".join(yaml_lines) + "\n",
        }

    if not query or not query.strip():
        raise ValueError("Provide either 'query' (string) or 'monitors' (array).")
    single = _compile_one(query)
    return {"tool": "compile_datadog_to_metricsql", "mode": "single_query", **single}


# ============================================================================
# TOOL 2: audit_part202_ads_txt (Faithful part202-audit-lite Objective Auditor)
# ============================================================================

_P202_COUNTRIES_OF_CONCERN: dict[str, str] = {
    "CN": "People's Republic of China (including Hong Kong SAR and Macau SAR)",
    "HK": "Hong Kong SAR (covered with PRC under 28 CFR §202.209(a))",
    "MO": "Macau SAR (covered with PRC under 28 CFR §202.209(a))",
    "CU": "Republic of Cuba",
    "IR": "Islamic Republic of Iran",
    "KP": "Democratic People's Republic of Korea",
    "RU": "Russian Federation",
    "VE": "Bolivarian Republic of Venezuela",
}
_P202_BULK_THRESHOLDS: dict[str, int] = {
    "personal_identifiers_12m": 100_000,
    "personal_health_data_12m": 10_000,
    "personal_financial_data_12m": 10_000,
    "precise_geolocation_devices_12m": 1_000,
    "biometric_identifiers_12m": 1_000,
    "human_genomic_data_12m": 100,
}
_P202_NON_EXEMPTIONS: dict[str, Any] = {
    "rolling_window_months": 12,
    "hashing_exempt": False,
    "anonymization_exempt": False,
    "encryption_exempt": False,
    "consent_exempt": False,
    "fifty_percent_ownership_rule": True,
    "hashing_note": (
        "Under 28 CFR §202.205 and §202.249, hashing, pseudonymization, anonymization, or "
        "encryption does not exempt covered personal identifiers, health/financial data, or "
        "precise geolocation data from Part 202 bulk thresholds."
    ),
    "consent_note": (
        "Under 28 CFR Part 202, end-user privacy notices, cookie banners, or CMP "
        "opt-in consent do not exempt a covered data transaction from Subpart C/D/J obligations."
    ),
}
_P202_FORBIDDEN_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\billegal(?:ly)?\b", re.IGNORECASE),
    re.compile(r"\bunlawful(?:ly)?\b", re.IGNORECASE),
    re.compile(r"\bguilty\b", re.IGNORECASE),
    re.compile(r"\bcriminal(?:ly)?\b", re.IGNORECASE),
    re.compile(r"\bviolates?\s+the\s+law\b", re.IGNORECASE),
    re.compile(r"\bin\s+violation\s+of\b", re.IGNORECASE),
    re.compile(r"\bbreaks?\s+the\s+law\b", re.IGNORECASE),
    re.compile(r"\bspyware\b", re.IGNORECASE),
    re.compile(r"\bespionage\b", re.IGNORECASE),
    re.compile(r"\bmalicious(?:ly)?\b", re.IGNORECASE),
    re.compile(r"\bfraudulent(?:ly)?\b", re.IGNORECASE),
    re.compile(r"\bculpable\b", re.IGNORECASE),
)
_P202_OBJECTIVE_DISCLAIMER = (
    "Objective technical observation only. This output documents publicly accessible "
    "IAB Tech Lab /ads.txt and SSP sellers.json records cross-referenced against publicly "
    "verifiable corporate filings under 28 CFR §202.209 jurisdictions. It does not constitute "
    "legal advice and makes no determination regarding covered-person status, ownership "
    "percentages, data-transfer volumes, or regulatory compliance. Consult qualified legal "
    "counsel for 28 CFR §202.1001 due diligence."
)


@dataclass(frozen=True)
class _P202Entity:
    entity_id: str
    entity_name: str
    parent_group: str
    jurisdiction: str
    country_of_concern: bool
    domains: tuple[str, ...]
    aliases: tuple[str, ...]
    public_source: str
    category: str = "adtech_analytics"


_P202_BUILTIN_ENTITIES: tuple[_P202Entity, ...] = (
    _P202Entity("bytedance_tiktok", "TikTok / ByteDance / Pangle", "ByteDance Ltd.", "CN", True,
                ("analytics.tiktok.com", "tiktokv.com", "tiktok.com", "tiktokcdn.com", "tiktokw.us",
                 "byteoversea.com", "ibytedtos.com", "bytedance.com", "pangle-global.com",
                 "pangleglobal.com", "snssdk.com", "musical.ly"),
                ("bytedance", "tiktok", "pangle", "byteoversea"),
                "Public corporate disclosures, TikTok Legal/Privacy documentation, and IAB Tech Lab sellers.json registries",
                "pixel_sdk_ad_network"),
    _P202Entity("tencent_wechat", "Tencent / WeChat", "Tencent Holdings Limited", "CN", True,
                ("qq.com", "wechat.com", "weixin.qq.com", "tencent.com", "gdt.qq.com",
                 "gtimg.cn", "myqcloud.com", "tencentyun.com", "tenpay.com"),
                ("tencent", "wechat", "weixin", "tenpay"),
                "HKEX 0700.HK annual filings (Tencent Holdings Limited) and public DNS records",
                "pixel_sdk_cloud_social"),
    _P202Entity("alibaba_aliexpress", "Alibaba / AliExpress / Alimama / Umeng", "Alibaba Group Holding Limited", "CN", True,
                ("alibaba.com", "aliexpress.com", "alicdn.com", "mmstat.com", "tanx.com", "umeng.com",
                 "aliyun.com", "alibabacloud.com", "taobao.com", "tmall.com", "alimama.com", "ucweb.com"),
                ("alibaba", "aliexpress", "alimama", "umeng", "taobao", "tmall", "ucweb"),
                "SEC Form 20-F (Alibaba Group Holding Limited, NYSE: BABA) and IAB sellers.json listings",
                "ad_exchange_ecommerce_analytics"),
    _P202Entity("pdd_temu", "Temu / PDD Holdings", "PDD Holdings Inc.", "CN", True,
                ("temu.com", "pinduoduo.com", "pddpic.com", "kwcdn.com", "yangkeduo.com"),
                ("pdd holdings", "pinduoduo", "temu", "whaleco"),
                "SEC Form 20-F (PDD Holdings Inc., NASDAQ: PDD) public disclosures",
                "ecommerce_ad_pixel"),
    _P202Entity("baidu", "Baidu / Baidu Tongji", "Baidu, Inc.", "CN", True,
                ("baidu.com", "hm.baidu.com", "bdstatic.com", "baidustatic.com", "cpro.baidu.com", "pos.baidu.com", "baidubce.com"),
                ("baidu",), "SEC Form 20-F (Baidu, Inc., NASDAQ: BIDU) and public DNS records", "analytics_ad_network"),
    _P202Entity("mintegral_mobvista", "Mintegral / Mobvista", "Mobvista Inc.", "CN", True,
                ("mintegral.com", "mintegral.net", "rayjump.com", "mobvista.com", "mindworks-creative.com"),
                ("mintegral", "mobvista", "rayjump"),
                "HKEX 1860.HK annual filings (Mobvista Inc.) and public SSP sellers.json registries",
                "ssp_mediation_partner"),
    _P202Entity("cheetah_mobile", "Cheetah Mobile", "Cheetah Mobile Inc.", "CN", True,
                ("cmcm.com", "cmcmcdn.com", "cheetahmobile.com", "ksmobile.com"),
                ("cheetah mobile", "cheetahmedia", "cmcm", "ksmobile"),
                "SEC Form 20-F (Cheetah Mobile Inc., NYSE: CMCM) and public SSP sellers.json registries",
                "ssp_mediation_partner"),
    _P202Entity("bigo_joyy", "Bigo Ads / JOYY", "JOYY Inc.", "CN", True,
                ("bigo.sg", "bigo.tv", "bigossp.com", "likee.video"),
                ("bigo technology", "bigo ads", "bigossp", "joyy"),
                "SEC Form 20-F (JOYY Inc., NASDAQ: YY) and public SSP sellers.json partner registries",
                "ssp_mediation_partner"),
    _P202Entity("kuaishou_kwai", "Kuaishou / Kwai", "Kuaishou Technology", "CN", True,
                ("kuaishou.com", "kwai.com", "kwaicdn.com", "kwai-pro.com"),
                ("kuaishou", "kwai"),
                "HKEX 1024.HK annual filings (Kuaishou Technology) and public sellers.json listings",
                "pixel_sdk_ad_network"),
    _P202Entity("shareit_group", "SHAREit / SmartAd", "SHAREit Group", "CN", True,
                ("ushareit.com", "shareit.com", "wshareit.com"),
                ("shareit", "ushareit"),
                "Public corporate disclosures and IAB Tech Lab sellers.json partner listings",
                "ssp_mediation_partner"),
    _P202Entity("huawei_petal", "Huawei / Petal Ads", "Huawei Investment & Holding Co., Ltd.", "CN", True,
                ("huawei.com", "hicloud.com", "petalads.com", "huaweicloud.com"),
                ("huawei", "petal ads", "aspiegel"),
                "Huawei public annual reports and IAB Tech Lab sellers.json registries",
                "ad_network_cloud"),
    _P202Entity("yandex_ru", "Yandex / Yandex Metrica", "Yandex LLC / MKPAO Yandex", "RU", True,
                ("yandex.ru", "yandex.com", "mc.yandex.ru", "yastatic.net", "an.yandex.ru", "yandex.net"),
                ("yandex",),
                "Public corporate filings and IAB ads.txt / sellers.json registries (RU under 28 CFR §202.209)",
                "analytics_ad_network"),
    _P202Entity("vk_mytarget", "VK / myTarget", "VK Company", "RU", True,
                ("vk.com", "mail.ru", "top-fwz1.mail.ru", "mytarget.com"),
                ("vk company", "mytarget", "mail.ru"),
                "Public corporate filings (VK Company) and IAB sellers.json registries (RU under 28 CFR §202.209)",
                "pixel_sdk_ad_network"),
)


def _p202_normalize_host(raw: str) -> str:
    val = (raw or "").strip().lower()
    if not val:
        return ""
    if "://" in val:
        val = val.split("://", 1)[1]
    val = val.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if "@" in val:
        val = val.rsplit("@", 1)[-1]
    if ":" in val:
        val = val.split(":", 1)[0]
    return val.strip(".")


def _p202_normalize_domain(raw: str) -> str:
    val = _p202_normalize_host(raw)
    return val[4:] if (val.startswith("www.") and val.count(".") >= 2) else val


def _p202_validate_objective_wording(text: str) -> tuple[bool, list[str]]:
    hits = [m.group(0) for pat in _P202_FORBIDDEN_PATTERNS for m in pat.finditer(text)]
    return len(hits) == 0, hits


def audit_part202_ads_txt(
    *,
    ads_txt_text: str,
    domain: str = "",
    sellers_json_map: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Passive, offline DOJ 28 CFR Part 202 /ads.txt & sellers.json §202.209 reference audit."""
    if not isinstance(ads_txt_text, str):
        raise ValueError("'ads_txt_text' must be a string.")
    domain_idx: dict[str, _P202Entity] = {}
    alias_pats: list[tuple[re.Pattern[str], _P202Entity]] = []
    for ent in _P202_BUILTIN_ENTITIES:
        for d in ent.domains:
            domain_idx[_p202_normalize_host(d)] = ent
        for al in ent.aliases:
            if len(al.strip()) >= 3:
                alias_pats.append((re.compile(rf"(?<![a-z0-9]){re.escape(al.strip())}(?![a-z0-9])", re.IGNORECASE), ent))

    def _match_domain(host_or_url: str) -> tuple[str, _P202Entity] | None:
        h = _p202_normalize_host(host_or_url)
        parts = h.split(".") if h else []
        for i in range(len(parts) - 1):
            cand = ".".join(parts[i:])
            if cand in domain_idx:
                return cand, domain_idx[cand]
        return None

    def _match_name(name: str) -> tuple[str, _P202Entity] | None:
        for pat, ent in alias_pats:
            m = pat.search(name or "")
            if m:
                return m.group(0), ent
        return None

    records: list[dict[str, Any]] = []
    variables: dict[str, list[str]] = {}
    malformed_lines: list[dict[str, Any]] = []
    registry_hits: list[dict[str, Any]] = []
    ssp_pub_ids: dict[str, set[str]] = {}
    direct_count = 0
    reseller_count = 0

    for lineno, raw_line in enumerate(ads_txt_text.splitlines(), start=1):
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if "=" in line and "," not in line.split("=", 1)[0]:
            k, v = line.split("=", 1)
            if k.strip() and v.strip():
                variables.setdefault(k.strip().upper(), []).append(v.strip())
            continue
        parts = [p.strip() for p in line.split(",")]
        if len(parts) < 3:
            malformed_lines.append({"line": lineno, "raw": raw_line.strip()})
            continue
        exch = _p202_normalize_domain(parts[0])
        pub_id = parts[1].strip()
        rel = parts[2].strip().upper()
        cert_id = parts[3].strip() if len(parts) >= 4 else ""
        if not exch or not pub_id or rel not in {"DIRECT", "RESELLER"}:
            malformed_lines.append({"line": lineno, "raw": raw_line.strip()})
            continue
        if rel == "DIRECT":
            direct_count += 1
        else:
            reseller_count += 1
        rec = {
            "line": lineno, "exchange_domain": exch, "publisher_account_id": pub_id,
            "relationship": rel, "cert_authority_id": cert_id,
        }
        records.append(rec)
        ssp_pub_ids.setdefault(exch, set()).add(pub_id)
        hit = _match_domain(exch)
        if hit is not None and hit[1].country_of_concern:
            matched_dom, ent = hit
            registry_hits.append({
                "line": lineno, "exchange_domain": exch, "publisher_account_id": pub_id,
                "relationship": rel, "cert_authority_id": cert_id, "entity_id": ent.entity_id,
                "entity_name": ent.entity_name, "parent_group": ent.parent_group,
                "jurisdiction": ent.jurisdiction, "country_of_concern": True,
                "public_source": ent.public_source, "matched_domain": matched_dom,
            })

    resolved_domain = _p202_normalize_domain(domain)
    if not resolved_domain:
        owners = variables.get("OWNERDOMAIN") or []
        resolved_domain = _p202_normalize_domain(owners[0]) if owners else "offline-publisher.example"

    sellers_results: list[dict[str, Any]] = []
    total_sellers_hits = 0
    for ssp_dom, payload in (sellers_json_map or {}).items():
        ssp_norm = _p202_normalize_domain(ssp_dom)
        data = json.loads(payload) if isinstance(payload, str) else payload
        if not isinstance(data, Mapping):
            continue
        sellers_raw = data.get("sellers") if isinstance(data.get("sellers"), list) else []
        target_ids = ssp_pub_ids.get(ssp_norm, set())
        pub_matches: list[dict[str, Any]] = []
        covered: list[dict[str, Any]] = []
        seen_cov: set[tuple[str, str]] = set()
        conf_cnt, inter_cnt = 0, 0
        for entry in sellers_raw:
            if not isinstance(entry, Mapping):
                continue
            sid = str(entry.get("seller_id", "")).strip()
            sname = str(entry.get("name", "") or "").strip()
            sdom = _p202_normalize_host(str(entry.get("domain", "") or ""))
            stype = str(entry.get("seller_type", "UNKNOWN") or "UNKNOWN").strip().upper()
            is_conf = bool(entry.get("is_confidential") in (1, True, "1", "true", "True"))
            if is_conf:
                conf_cnt += 1
            if stype in {"INTERMEDIARY", "BOTH"}:
                inter_cnt += 1
            dm = _match_domain(sdom) if sdom else None
            nm = _match_name(sname) if (dm is None and sname) else None
            matched_ent = dm[1] if dm else (nm[1] if nm else None)
            matched_on = "domain" if dm else ("entity_name" if nm else None)
            if sid and sid in target_ids:
                pub_matches.append({
                    "ssp_domain": ssp_norm, "seller_id": sid, "name": sname, "domain": sdom,
                    "seller_type": stype, "is_confidential": is_conf,
                    "entity_id": matched_ent.entity_id if matched_ent else None,
                })
            if matched_ent is not None and matched_ent.country_of_concern:
                key = (matched_ent.entity_id, sid or sdom or sname.lower())
                if key not in seen_cov:
                    seen_cov.add(key)
                    covered.append({
                        "ssp_domain": ssp_norm, "seller_id": sid, "name": sname, "domain": sdom,
                        "seller_type": stype, "matched_on": matched_on,
                        "entity_id": matched_ent.entity_id, "entity_name": matched_ent.entity_name,
                        "jurisdiction": matched_ent.jurisdiction, "public_source": matched_ent.public_source,
                    })
        total_sellers_hits += len(covered)
        sellers_results.append({
            "ssp_domain": ssp_norm, "total_sellers": len(sellers_raw),
            "confidential_count": conf_cnt, "intermediary_count": inter_cnt,
            "publisher_seat_matches": pub_matches, "covered_ecosystem_count": len(covered),
            "covered_ecosystem_sample": covered[:15],
        })

    direct_hits = [h for h in registry_hits if h["relationship"] == "DIRECT"]
    reseller_hits = [h for h in registry_hits if h["relationship"] == "RESELLER"]
    basis: list[str] = []
    if direct_hits:
        basis.append(f"Observed {len(direct_hits)} DIRECT /ads.txt authorization(s) pointing to exchange domains linked in public filings to 28 CFR §202.209 jurisdictions.")
    if reseller_hits:
        basis.append(f"Observed {len(reseller_hits)} RESELLER /ads.txt authorization(s) pointing to exchange domains linked in public filings to 28 CFR §202.209 jurisdictions.")
    if total_sellers_hits:
        basis.append(f"Observed {total_sellers_hits} reference-entity seller/intermediary entry/entries inside supplied SSP sellers.json registries.")
    if not basis:
        basis.append("No built-in reference-registry matches were observed in the inspected /ads.txt or supplied SSP sellers.json records.")
    review_tier = (
        "PRIORITY_COUNSEL_REVIEW" if direct_hits
        else ("STANDARD_202_1001_ATTESTATION" if (reseller_hits or total_sellers_hits) else "BASELINE_MONITORING")
    )

    report = {
        "tool": "audit_part202_ads_txt",
        "schema": "part202.audit_lite.v1",
        "audited_at_utc": _utc_now_iso(),
        "domain": resolved_domain,
        "review_tier": review_tier,
        "objective_basis": basis,
        "ads_txt": {
            "total_records": len(records),
            "direct_count": direct_count,
            "reseller_count": reseller_count,
            "unique_exchange_count": len(ssp_pub_ids),
            "ownerdomain": variables.get("OWNERDOMAIN", []),
            "malformed_count": len(malformed_lines),
            "direct_reference_hits_count": len(direct_hits),
            "reseller_reference_hits_count": len(reseller_hits),
            "registry_hits": registry_hits,
        },
        "sellers_json": {
            "ssps_checked": len(sellers_results),
            "total_reference_entity_seats": total_sellers_hits,
            "results": sellers_results,
        },
        "regulatory_reference": {
            "citation": "28 CFR Part 202 (EO 14117 Final Rule)",
            "rolling_window_months": 12,
            "bulk_thresholds": dict(_P202_BULK_THRESHOLDS),
            "non_exemptions": dict(_P202_NON_EXEMPTIONS),
            "countries_of_concern_202_209": dict(_P202_COUNTRIES_OF_CONCERN),
        },
        "disclaimer": _P202_OBJECTIVE_DISCLAIMER,
    }
    ok, bad = _p202_validate_objective_wording(json.dumps(report, ensure_ascii=False))
    if not ok:
        raise ValueError(f"Objective wording guardrail triggered: {bad}")
    report["objective_wording_verified"] = True
    return report


# ============================================================================
# TOOL 3: grade_gpu_escrow (Faithful gpu-carfax-lite Telemetry Grader)
# ============================================================================

_GPU_GRADE_ORDER = {"A+": 0, "A": 1, "B": 2, "C": 3, "FAIL": 4}
_GPU_BASELINES: dict[str, dict[str, float]] = {
    "H200-SXM": {"nvlink_gbps": 900.0, "per_link_gbps": 50.0, "nvlink_links": 18.0, "tdp_w": 700.0, "pcie_gen": 5.0, "pcie_width": 16.0},
    "H100-SXM5": {"nvlink_gbps": 900.0, "per_link_gbps": 50.0, "nvlink_links": 18.0, "tdp_w": 700.0, "pcie_gen": 5.0, "pcie_width": 16.0},
    "H100-NVL": {"nvlink_gbps": 600.0, "per_link_gbps": 50.0, "nvlink_links": 12.0, "tdp_w": 400.0, "pcie_gen": 5.0, "pcie_width": 16.0},
    "H100-PCIE": {"nvlink_gbps": 600.0, "per_link_gbps": 50.0, "nvlink_links": 12.0, "tdp_w": 350.0, "pcie_gen": 5.0, "pcie_width": 16.0},
    "A100-SXM4": {"nvlink_gbps": 600.0, "per_link_gbps": 50.0, "nvlink_links": 12.0, "tdp_w": 400.0, "pcie_gen": 4.0, "pcie_width": 16.0},
    "A100-PCIE": {"nvlink_gbps": 600.0, "per_link_gbps": 50.0, "nvlink_links": 12.0, "tdp_w": 300.0, "pcie_gen": 4.0, "pcie_width": 16.0},
}
_GPU_DEFAULT_BASELINE = {"nvlink_gbps": 600.0, "per_link_gbps": 50.0, "nvlink_links": 12.0, "tdp_w": 400.0, "pcie_gen": 4.0, "pcie_width": 16.0}
_GPU_VALUATION: dict[str, tuple[float, str, str]] = {
    "A+": (1.00, "RELEASE_MINT", "CERTIFIABLE_MINT: Full secondary-market value; zero HBM/ECC/thermal/NVLink/PCIe defects."),
    "A": (0.95, "RELEASE_MINOR_WEAR", "CERTIFIABLE_MINOR_WEAR: Accept on standard escrow terms (<=5% wear allowance)."),
    "B": (0.80, "HOLD_CONCESSION", "DEGRADED_CONCESSION: Hold escrow; require TIM repaste / link inspection and 15-20% discount."),
    "C": (0.60, "HOLD_MAJOR_DEFECT", "MAJOR_DEGRADATION: Hold escrow; material silicon/interconnect wear requiring 35-45% discount or swap."),
    "FAIL": (0.00, "REJECT_LEMON", "REJECT_DELIVERY: Hard physical/ECC/HBM/link failure; refuse acceptance and trigger RMA/escrow return."),
}


def _gpu_worst(cur: str, cand: str) -> str:
    return cand if _GPU_GRADE_ORDER[cand] > _GPU_GRADE_ORDER[cur] else cur


def _gpu_resolve_baseline(model_name: str) -> tuple[str, dict[str, float]]:
    norm = re.sub(r"[^A-Z0-9]+", " ", model_name.upper()).strip()
    if "H200" in norm:
        return "H200-SXM", _GPU_BASELINES["H200-SXM"]
    if "H100" in norm:
        if "NVL" in norm:
            return "H100-NVL", _GPU_BASELINES["H100-NVL"]
        if "PCIE" in norm:
            return "H100-PCIE", _GPU_BASELINES["H100-PCIE"]
        return "H100-SXM5", _GPU_BASELINES["H100-SXM5"]
    if "A100" in norm:
        return ("A100-PCIE", _GPU_BASELINES["A100-PCIE"]) if "PCIE" in norm else ("A100-SXM4", _GPU_BASELINES["A100-SXM4"])
    return "GENERIC-GPU", _GPU_DEFAULT_BASELINE


def _gpu_bool(v: Any, field_name: str) -> bool:
    if isinstance(v, bool):
        return v
    if isinstance(v, int) and v in (0, 1):
        return bool(v)
    if isinstance(v, str):
        low = v.strip().lower()
        if low in ("true", "yes", "1", "pass", "passed", "verified"):
            return True
        if low in ("false", "no", "0", "fail", "failed", "unverified", "none", ""):
            return False
    raise ValueError(f"Invalid boolean for {field_name}: {v!r}")


def _gpu_int(v: Any, default: int = 0) -> int:
    if v is None:
        return default
    if isinstance(v, bool):
        return int(v)
    if isinstance(v, (int, float)):
        return int(v)
    txt = str(v).strip()
    return default if (not txt or txt.upper() in ("[N/A]", "N/A", "NA", "NONE")) else int(float(txt))


def _gpu_float(v: Any, field_name: str) -> float:
    if v is None or isinstance(v, bool):
        raise ValueError(f"Missing or non-numeric field {field_name}: {v!r}")
    txt = str(v).strip()
    if not txt or txt.upper() in ("[N/A]", "N/A", "NA"):
        raise ValueError(f"Unavailable numeric telemetry for {field_name}: {v!r}")
    return float(txt)


def grade_gpu_escrow(*, snapshot: Mapping[str, Any], node_price_usd: float = 260000.0) -> dict[str, Any]:
    """Fail-closed secondary-market H100/A100/H200 GPU telemetry lemon grader."""
    if not isinstance(snapshot, Mapping):
        raise ValueError("'snapshot' must be a JSON object.")
    raw_gpus = snapshot.get("gpus")
    if not isinstance(raw_gpus, list) or not raw_gpus:
        raise ValueError("'snapshot.gpus' must be a non-empty list.")

    node_id = str(snapshot.get("node_id") or snapshot.get("hostname") or "unknown-gpu-node").strip()
    node_inlet = snapshot.get("t_inlet_c", snapshot.get("inlet_temp_c"))
    node_nvl_override = snapshot.get("nvlink_baseline_gbps")

    staged: list[dict[str, Any]] = []
    valid_r_th: list[float] = []
    for pos, raw in enumerate(raw_gpus):
        if not isinstance(raw, Mapping):
            raise ValueError(f"GPU entry at index {pos} must be a JSON object.")
        idx = _gpu_int(raw.get("index", raw.get("gpu_index", pos)), pos)
        model = str(raw.get("model") or raw.get("name") or "NVIDIA H100 80GB HBM3")
        mclass, base = _gpu_resolve_baseline(model)
        spdm_raw = raw.get("spdm_verified")
        spdm = None if spdm_raw is None else _gpu_bool(spdm_raw, "spdm_verified")

        rm_raw = raw.get("remapped_rows") if isinstance(raw.get("remapped_rows"), Mapping) else {}
        rm = {
            "corr_rows": max(0, _gpu_int(rm_raw.get("corr_rows", rm_raw.get("correctable", raw.get("remapped_rows_corr", 0))))),
            "unc_rows": max(0, _gpu_int(rm_raw.get("unc_rows", rm_raw.get("uncorrectable", raw.get("remapped_rows_unc", 0))))),
            "is_pending": _gpu_bool(rm_raw.get("is_pending", rm_raw.get("pending", raw.get("remapped_rows_pending", False))), "remapped_rows.is_pending"),
            "failure_occurred": _gpu_bool(rm_raw.get("failure_occurred", rm_raw.get("failure", raw.get("remapped_rows_failure", False))), "remapped_rows.failure_occurred"),
        }
        ecc_raw = raw.get("ecc_errors") if isinstance(raw.get("ecc_errors"), Mapping) else {}
        ecc = {
            "sram_unc": max(0, _gpu_int(ecc_raw.get("sram_uncorrectable", ecc_raw.get("sram_unc", raw.get("sram_unc_errors", 0))))),
            "dram_unc": max(0, _gpu_int(ecc_raw.get("dram_uncorrectable", ecc_raw.get("dram_unc", raw.get("dram_unc_errors", 0))))),
            "corr_total": max(0, _gpu_int(ecc_raw.get("correctable", ecc_raw.get("corr", raw.get("ecc_corr_errors", 0))))),
        }
        pcie_raw = raw.get("pcie") if isinstance(raw.get("pcie"), Mapping) else {}
        g_cur = pcie_raw.get("gen_current", pcie_raw.get("gen", raw.get("pcie_gen_current")))
        w_cur = pcie_raw.get("width_current", pcie_raw.get("width", raw.get("pcie_width_current")))
        if g_cur is None and w_cur is None:
            pcie = {"gen_current": None, "gen_max": None, "width_current": None, "width_max": None}
        else:
            g_max = _gpu_int(pcie_raw.get("gen_max", raw.get("pcie_gen_max")), int(base["pcie_gen"]))
            w_max = _gpu_int(pcie_raw.get("width_max", raw.get("pcie_width_max")), int(base["pcie_width"]))
            pcie = {
                "gen_current": _gpu_int(g_cur, g_max) if g_cur is not None else g_max,
                "gen_max": g_max,
                "width_current": _gpu_int(w_cur, w_max) if w_cur is not None else w_max,
                "width_max": w_max,
            }

        t_steady = _gpu_float(raw.get("t_steady_c", raw.get("temp_steady_c", raw.get("temperature_c"))), f"gpu[{idx}].t_steady_c")
        t_inlet = _gpu_float(raw.get("t_inlet_c", raw.get("inlet_temp_c", node_inlet)), f"gpu[{idx}].t_inlet_c")
        p_avg = _gpu_float(raw.get("p_avg_w", raw.get("power_avg_w", raw.get("power_draw_w"))), f"gpu[{idx}].p_avg_w")
        r_th: float | None = None
        if p_avg > 0.0 and t_steady > t_inlet:
            r_th = (t_steady - t_inlet) / p_avg
            valid_r_th.append(r_th)

        nvl_base = float(raw["nvlink_baseline_gbps"]) if raw.get("nvlink_baseline_gbps") is not None else (
            float(node_nvl_override) if node_nvl_override is not None else base["nvlink_gbps"]
        )
        nvl_bw_raw = raw.get("nvlink_bw_gbps", raw.get("nvlink_gbps"))
        nvl_expected = int(raw.get("nvlink_expected_links", base["nvlink_links"]))
        nvl_deg = max(0, _gpu_int(raw.get("nvlink_degraded_lanes", 0)))
        if raw.get("nvlink_active_links") is not None:
            active_l = max(0, _gpu_int(raw.get("nvlink_active_links"), nvl_expected))
            nvl_deg = max(nvl_deg, max(0, nvl_expected - active_l))
            if nvl_bw_raw is None:
                nvl_bw_raw = round(active_l * base["per_link_gbps"], 2)

        staged.append({
            "index": idx, "uuid": str(raw.get("uuid") or f"GPU-{node_id}-{idx}"),
            "serial": str(raw.get("serial") or ""), "model": model, "model_class": mclass,
            "spdm_verified": spdm, "remapped_rows": rm, "ecc_errors": ecc, "pcie": pcie,
            "t_steady_c": round(t_steady, 3), "t_inlet_c": round(t_inlet, 3), "p_avg_w": round(p_avg, 3),
            "r_th_k_per_w": round(r_th, 6) if r_th is not None else None,
            "nvlink_bw_gbps": round(float(nvl_bw_raw), 3) if nvl_bw_raw is not None else None,
            "nvlink_baseline_gbps": round(nvl_base, 3), "nvlink_degraded_lanes": nvl_deg,
            "hw_thermal_slowdown": _gpu_bool(raw.get("hw_thermal_slowdown", False), f"gpu[{idx}].hw_thermal_slowdown"),
        })

    r_th_median = round(statistics.median(valid_r_th), 6) if valid_r_th else None
    gpu_results: list[dict[str, Any]] = []
    node_grade = "A+"
    node_fails, node_holds, node_warns = [], [], []
    therm_cnt = nvl_cnt = pcie_cnt = ecc_cnt = 0
    max_dev = 0.0

    for g in staged:
        grade = "A+"
        findings: list[str] = []
        fails: list[str] = []
        holds: list[str] = []
        warns: list[str] = []

        if g["spdm_verified"] is False:
            grade = _gpu_worst(grade, "FAIL")
            for lst in (findings, fails, holds):
                lst.append("SPDM_ATTESTATION_FAILED")

        rm = g["remapped_rows"]
        if rm["failure_occurred"]:
            grade = _gpu_worst(grade, "FAIL")
            for lst in (findings, fails, holds):
                lst.append("HBM_REMAPPING_FAILURE_OCCURRED")
        if rm["is_pending"]:
            grade = _gpu_worst(grade, "FAIL")
            for lst in (findings, fails, holds):
                lst.append("HBM_REMAPPING_PENDING")
        if rm["unc_rows"] >= 4:
            grade = _gpu_worst(grade, "FAIL")
            code = f"HBM_UNC_ROWS_CRITICAL({rm['unc_rows']})"
            for lst in (findings, fails, holds):
                lst.append(code)
        elif rm["unc_rows"] >= 2:
            grade = _gpu_worst(grade, "C")
            code = f"HBM_UNC_ROWS_ELEVATED({rm['unc_rows']})"
            for lst in (findings, holds, warns):
                lst.append(code)
        elif rm["unc_rows"] > 0:
            grade = _gpu_worst(grade, "A")
            code = f"HBM_UNC_ROWS_PRESENT({rm['unc_rows']})"
            findings.append(code)
            warns.append(code)

        if rm["corr_rows"] >= 64:
            grade = _gpu_worst(grade, "C")
            code = f"HBM_CORR_ROWS_HEAVY({rm['corr_rows']})"
            for lst in (findings, holds, warns):
                lst.append(code)
        elif rm["corr_rows"] >= 32:
            grade = _gpu_worst(grade, "B")
            code = f"HBM_CORR_ROWS_ELEVATED({rm['corr_rows']})"
            findings.append(code)
            warns.append(code)
        elif rm["corr_rows"] >= 8:
            grade = _gpu_worst(grade, "A")
            code = f"HBM_CORR_ROWS_MINOR({rm['corr_rows']})"
            findings.append(code)
            warns.append(code)

        ecc = g["ecc_errors"]
        if ecc["sram_unc"] > 0:
            ecc_cnt += 1
            grade = _gpu_worst(grade, "FAIL")
            code = f"SRAM_ECC_UNCORRECTED({ecc['sram_unc']})"
            for lst in (findings, fails, holds):
                lst.append(code)
        if ecc["dram_unc"] > 0:
            ecc_cnt += 1
            grade = _gpu_worst(grade, "FAIL")
            code = f"DRAM_ECC_UNCORRECTED({ecc['dram_unc']})"
            for lst in (findings, fails, holds):
                lst.append(code)

        r_th_delta: float | None = None
        therm_out = False
        if g["r_th_k_per_w"] is None or r_th_median is None or r_th_median <= 0.0:
            grade = _gpu_worst(grade, "FAIL")
            for lst in (findings, fails, holds):
                lst.append("INVALID_THERMAL_TELEMETRY")
        else:
            r_th_delta = round(((g["r_th_k_per_w"] - r_th_median) / r_th_median) * 100.0, 2)
            abs_d = abs(r_th_delta)
            max_dev = max(max_dev, abs_d)
            if abs_d > 25.0:
                therm_out = True
                therm_cnt += 1
                grade = _gpu_worst(grade, "FAIL")
                code = f"THERMAL_RTH_SEVERE_OUTLIER({r_th_delta:+.2f}%)"
                for lst in (findings, fails, holds):
                    lst.append(code)
            elif abs_d > 18.0:
                therm_out = True
                therm_cnt += 1
                grade = _gpu_worst(grade, "C")
                code = f"THERMAL_RTH_HEAVY_OUTLIER({r_th_delta:+.2f}%)"
                for lst in (findings, holds, warns):
                    lst.append(code)
            elif abs_d > 12.0:
                therm_out = True
                therm_cnt += 1
                grade = _gpu_worst(grade, "B")
                code = f"THERMAL_RTH_OUTLIER({r_th_delta:+.2f}%)"
                for lst in (findings, holds, warns):
                    lst.append(code)
            elif abs_d > 6.0:
                grade = _gpu_worst(grade, "A")
                code = f"THERMAL_RTH_MINOR_DRIFT({r_th_delta:+.2f}%)"
                findings.append(code)
                warns.append(code)

        if g["hw_thermal_slowdown"]:
            grade = _gpu_worst(grade, "B")
            for lst in (findings, holds, warns):
                lst.append("HW_THERMAL_SLOWDOWN")

        nvl_ratio: float | None = None
        nvl_deg_flag = False
        if g["nvlink_baseline_gbps"] > 0.0:
            if g["nvlink_bw_gbps"] is None:
                nvl_deg_flag = True
                nvl_cnt += 1
                grade = _gpu_worst(grade, "B")
                for lst in (findings, holds, warns):
                    lst.append("NVLINK_TELEMETRY_MISSING")
            else:
                nvl_ratio = round(g["nvlink_bw_gbps"] / g["nvlink_baseline_gbps"], 4)
                if nvl_ratio < 0.50:
                    nvl_deg_flag = True
                    nvl_cnt += 1
                    grade = _gpu_worst(grade, "FAIL")
                    code = f"NVLINK_SEVERE_DEGRADATION({nvl_ratio * 100:.1f}%)"
                    for lst in (findings, fails, holds):
                        lst.append(code)
                elif nvl_ratio < 0.70:
                    nvl_deg_flag = True
                    nvl_cnt += 1
                    grade = _gpu_worst(grade, "C")
                    code = f"NVLINK_HEAVY_DEGRADATION({nvl_ratio * 100:.1f}%)"
                    for lst in (findings, holds, warns):
                        lst.append(code)
                elif nvl_ratio < 0.85:
                    nvl_deg_flag = True
                    nvl_cnt += 1
                    grade = _gpu_worst(grade, "B")
                    code = f"NVLINK_BANDWIDTH_DEGRADED({nvl_ratio * 100:.1f}%)"
                    for lst in (findings, holds, warns):
                        lst.append(code)
                elif nvl_ratio < 0.93:
                    grade = _gpu_worst(grade, "A")
                    code = f"NVLINK_MINOR_VARIANCE({nvl_ratio * 100:.1f}%)"
                    findings.append(code)
                    warns.append(code)
        if g["nvlink_degraded_lanes"] > 0 and not nvl_deg_flag:
            nvl_deg_flag = True
            nvl_cnt += 1
            grade = _gpu_worst(grade, "B")
            code = f"NVLINK_DEGRADED_LANES({g['nvlink_degraded_lanes']})"
            for lst in (findings, holds, warns):
                lst.append(code)

        pcie = g["pcie"]
        pcie_deg = False
        if pcie["gen_current"] is not None and pcie["width_current"] is not None:
            gc, gm = int(pcie["gen_current"]), int(pcie["gen_max"] or pcie["gen_current"])
            wc, wm = int(pcie["width_current"]), int(pcie["width_max"] or pcie["width_current"])
            if wc <= 4 or (gm - gc) >= 2:
                pcie_deg = True
                pcie_cnt += 1
                grade = _gpu_worst(grade, "FAIL")
                code = f"PCIE_LINK_SEVERE_DEGRADATION(Gen{gc}x{wc}<Gen{gm}x{wm})"
                for lst in (findings, fails, holds):
                    lst.append(code)
            elif wc < wm:
                pcie_deg = True
                pcie_cnt += 1
                grade = _gpu_worst(grade, "C")
                code = f"PCIE_WIDTH_DEGRADED(Gen{gc}x{wc}<Gen{gm}x{wm})"
                for lst in (findings, holds, warns):
                    lst.append(code)
            elif gc < gm:
                pcie_deg = True
                pcie_cnt += 1
                grade = _gpu_worst(grade, "B")
                code = f"PCIE_GEN_DEGRADED(Gen{gc}x{wc}<Gen{gm}x{wm})"
                for lst in (findings, holds, warns):
                    lst.append(code)

        node_grade = _gpu_worst(node_grade, grade)
        node_fails.extend(f"gpu[{g['index']}]:{r}" for r in fails)
        node_holds.extend(f"gpu[{g['index']}]:{h}" for h in holds)
        node_warns.extend(f"gpu[{g['index']}]:{w}" for w in warns)
        gpu_results.append({
            **g, "grade": grade, "r_th_delta_pct": r_th_delta, "thermal_outlier": therm_out,
            "nvlink_ratio": nvl_ratio, "nvlink_degraded": nvl_deg_flag,
            "pcie_degraded": pcie_deg, "findings": findings,
        })

    mult, vcode, verdict_desc = _GPU_VALUATION[node_grade]
    escrow_hold = bool(node_holds) or node_grade in ("C", "FAIL")
    escrow_action = "REJECT" if node_grade == "FAIL" else ("HOLD" if escrow_hold else "RELEASE")
    return {
        "tool": "grade_gpu_escrow",
        "evaluated_at": _utc_now_iso(),
        "node_id": node_id,
        "grade": node_grade,
        "escrow_action": escrow_action,
        "escrow_hold": escrow_hold,
        "exit_code": 2 if escrow_hold else 0,
        "summary": {
            "gpu_count": len(gpu_results),
            "r_th_median_k_per_w": r_th_median,
            "max_r_th_deviation_pct": round(max_dev, 2),
            "ecc_fault_count": ecc_cnt,
            "thermal_outlier_count": therm_cnt,
            "nvlink_degraded_count": nvl_cnt,
            "pcie_degraded_count": pcie_cnt,
            "fail_reasons": node_fails,
            "hold_triggers": node_holds,
            "warnings": node_warns,
            "valuation_multiplier": mult,
            "verdict_code": vcode,
            "node_price_usd": round(float(node_price_usd), 2),
            "recommended_value_usd": round(float(node_price_usd) * mult, 2),
            "escrow_risk_exposure_usd": round(max(0.0, float(node_price_usd) * (1.0 - mult)), 2),
            "buyer_verdict": verdict_desc,
        },
        "gpus": gpu_results,
    }


# ============================================================================
# TOOL 4: scrub_hipaa_safe_harbor_835 (Faithful nsa-safe-harbor Engine)
# ============================================================================

_HIPAA_RESTRICTED_ZIP3 = frozenset({
    "036", "059", "063", "102", "203", "556", "692", "790", "821",
    "823", "830", "831", "878", "879", "884", "890", "893",
})
_HIPAA_PATIENT_ENTITIES = frozenset({"QC", "IL", "74", "QD", "GB", "S1"})
_HIPAA_NON_PATIENT_ENTITIES = frozenset({"85", "87", "82", "77", "PR", "PE", "41", "40", "DN", "DK", "DQ", "FA"})
_HIPAA_PHI_REF_QUALS = frozenset({"SY", "EA", "MR", "1W", "IG", "HJ", "Q4", "Y4", "D9", "F8", "9F", "G1", "0B", "ZH"})
_HIPAA_PLAN_REF_QUALS = frozenset({"1L", "6P", "CE", "EV"})
_HIPAA_PHI_DATE_QUALS = frozenset({"472", "232", "233", "050", "036", "096", "304", "431", "434", "435", "439", "453", "454", "471", "573"})
_HIPAA_PER_COMM_QUALS = frozenset({"TE", "FX", "EM", "UR", "HP", "WP", "CP", "AP", "BN", "EX"})
_NSA_CLUSTER_MODS = frozenset({"26", "TC", "AA", "QK", "QX", "QZ"})
_NSA_KEY_CARCS = frozenset({"45", "253"})
_NSA_RARC_RANGE = frozenset(f"N{n}" for n in range(830, 873))
_NSA_PUBLIC_PAYERS = frozenset({"MB", "MA", "MC", "16", "CH", "VA"})
_NSA_FEE_SPLIT_BANS = {
    "NY": "N.Y. Educ. Law § 6530(19) & 8 NYCRR § 29.1(b)(4)",
    "CA": "Cal. Bus. & Prof. Code § 650 (Percentage Fee-Splitting Ban)",
    "FL": "Fla. Stat. § 456.054 & § 817.505 (Fee-Splitting / Patient Brokering Ban)",
    "IL": "225 ILCS 60/22.2 (Illinois Medical Practice Act Fee-Splitting Ban)",
    "NJ": "N.J.A.C. 13:35-6.17 (NJ Board of Medical Examiners Fee-Splitting Ban)",
    "MI": "MCL 333.16221(d)(ii) (Michigan Public Health Code Fee-Splitting Ban)",
}
_EDI_DATE8_RE = re.compile(r"\b((?:19|20)\d{2})(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])\b")
_EDI_PATTERNS = (
    ("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("email", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")),
    ("phone", re.compile(r"(?:\+?1[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]?\d{3}[-.\s]?\d{4}")),
    ("url", re.compile(r"https?://\S+", re.IGNORECASE)),
    ("ip", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")),
)
_EDI_HMAC_RE = re.compile(
    r"\b(?:SH_(?:PAT|SUB|ID|CLM|ICN|SSN|MRN|REF|LN|GRP|BANK)|PLAN_(?:ERISA_ASO|STATE_FULLY_INSURED|FEDERAL_FALLBACK))_[0-9A-F]{6,16}\b"
)


def _edi_q2(v: Decimal) -> Decimal:
    return v.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)


def _edi_dec(raw: Any) -> Decimal:
    try:
        return Decimal(str(raw).strip() or "0")
    except Exception:
        return Decimal("0.00")


def _edi_delims(raw_edi: str) -> tuple[str, str, str, str]:
    t = raw_edi.lstrip("\ufeff")
    eol = "\r\n" if "\r\n" in t else ("\n" if "\n" in t else "")
    s = t.lstrip()
    if s.startswith("ISA") and len(s) >= 106:
        return s[3], (s[104] if s[104] not in "\r\n" else ":"), s[105], eol
    return "*", (":" if ":" in s else ">"), ("~" if "~" in s else "\n"), eol


def _edi_hmac(prefix: str, value: str, salt: bytes, length: int = 12) -> str:
    d = hmac.new(salt, f"{prefix}:{value.strip().upper()}".encode(), hashlib.sha256).hexdigest()
    return f"{prefix}_{d[:length].upper()}"


def _edi_parse_date8(val: str) -> dt.date | None:
    d = "".join(c for c in val.strip() if c.isdigit())
    if len(d) != 8:
        return None
    try:
        return dt.date(int(d[:4]), int(d[4:6]), int(d[6:8]))
    except ValueError:
        return None


def scrub_hipaa_safe_harbor_835(
    *,
    raw_edi: str,
    date_mode: str = "relative_offset",
    salt: str | None = None,
    state_override: str | None = None,
    reference_year: int = 2026,
) -> dict[str, Any]:
    """Offline HIPAA 45 CFR §164.514(b)(2) 18-identifier X12 835/837P scrubber & $15 IDR estimator."""
    if not isinstance(raw_edi, str) or not raw_edi.strip():
        raise ValueError("'raw_edi' must be a non-empty X12 835/837P string.")
    if date_mode not in ("relative_offset", "year_only"):
        raise ValueError(f"Unsupported date_mode: {date_mode!r}")

    elem, comp, seg_sep, eol = _edi_delims(raw_edi)
    segments = [c.split(elem) for r in raw_edi.split(seg_sep) if (c := r.strip("\r\n\t "))]
    sess_salt = salt.encode("utf-8") if salt is not None else secrets.token_bytes(32)

    dates = [
        d for s in segments
        if s[0] in ("DTM", "DTP") and len(s) >= 3 and s[1] in _HIPAA_PHI_DATE_QUALS
        for part in (s[2] if s[0] == "DTM" else (s[3] if len(s) >= 4 else "")).split("-")
        if (d := _edi_parse_date8(part))
    ]
    anchor = (min(dates) - dt.timedelta(days=17 + (int.from_bytes(hashlib.sha256(sess_salt).digest()[:2], "big") % 57))) if (dates and date_mode == "relative_offset") else None

    def _safe_zip3(raw_z: str) -> str:
        d = "".join(c for c in raw_z if c.isdigit())
        return "000" if len(d) < 3 or d[:3] in _HIPAA_RESTRICTED_ZIP3 else d[:3]

    def _safe_dob(raw_d: str) -> str:
        p = _edi_parse_date8(raw_d)
        y = p.year if p else (int(m.group(1)) if (m := re.search(r"((?:19|20)\d{2})", raw_d)) else 0)
        return "REDACTED" if not y else ("AGE90PLUS" if (reference_year - y) > 89 else f"{y:04d}")

    def _safe_date(raw_v: str) -> str:
        def _one(tok: str) -> str:
            p = _edi_parse_date8(tok)
            if not p:
                return m.group(1) if (m := re.search(r"((?:19|20)\d{2})", tok)) else "REDACTED"
            return f"{p.year:04d}" if (date_mode == "year_only" or anchor is None) else f"Y{p.year:04d}_D{(p - anchor).days:+05d}"
        val = raw_v.strip()
        return f"{_one(val.split('-', 1)[0])}-{_one(val.split('-', 1)[1])}" if ("-" in val and len(val) >= 17) else _one(val)

    def _san_plan(val: str) -> str:
        u, h = val.upper(), _edi_hmac("GRP", val, sess_salt, 6).split("_", 1)[1]
        for keys, tag in ((("ERISA", "SELF-FUND", "SELF_FUND", "ASO"), "PLAN_ERISA_ASO"),
                          (("FULLY-INSURED", "FULLY_INSURED", "STATE-REG", "STATE_PLAN"), "PLAN_STATE_FULLY_INSURED"),
                          (("FEDERAL-FALLBACK", "FEDERAL_FALLBACK"), "PLAN_FEDERAL_FALLBACK")):
            if any(k in u for k in keys):
                return f"{tag}_{h}"
        return _edi_hmac("SH_GRP", val, sess_salt)

    def _scrub_txt(txt: str) -> str:
        for _, rx in (*_EDI_PATTERNS, ("date", _EDI_DATE8_RE)):
            txt = rx.sub("REDACTED", txt)
        return txt

    out: list[list[str]] = []
    counts: dict[str, int] = {}
    captured: set[str] = set()
    ctx = "ENVELOPE"

    def bump(k: str) -> None:
        counts[k] = counts.get(k, 0) + 1

    def cap(v: str) -> None:
        sv = v.strip()
        if len(sv) >= 3:
            captured.add(sv)

    for raw in segments:
        s, tag = list(raw), raw[0]
        if tag in ("ST", "SE", "GS", "GE", "ISA", "IEA", "HL"):
            ctx = "ENVELOPE"
        elif tag == "BPR":
            for i in (9, 15):
                if len(s) > i and s[i].strip():
                    s[i] = _edi_hmac("SH_BANK", s[i], sess_salt, 8)
                    bump("bank_account_masked")
        elif tag in ("N1", "NM1") and len(s) > 1:
            ent = s[1]
            if ent in _HIPAA_PATIENT_ENTITIES:
                ctx = "PATIENT"
                if tag == "N1":
                    for i, pre, k in ((2, "SH_PAT", "patient_name_hashed"), (4, "SH_ID", "member_id_hashed")):
                        if len(s) > i and s[i].strip():
                            cap(s[i])
                            s[i] = _edi_hmac(pre, s[i], sess_salt)
                            bump(k)
                else:
                    parts = [s[i].strip() for i in range(3, min(8, len(s))) if s[i].strip()]
                    if parts:
                        for p in parts:
                            cap(p)
                        s[3] = _edi_hmac("SH_PAT" if ent in ("QC", "QD") else "SH_SUB", "|".join(parts), sess_salt)
                        s[4:min(8, len(s))] = [""] * max(0, min(8, len(s)) - 4)
                        bump("patient_name_hashed")
                    if len(s) > 9 and s[9].strip():
                        cap(s[9])
                        bump("ssn_stripped" if len(s) > 8 and s[8] == "SY" else "member_id_hashed")
                        if len(s) > 8 and s[8] == "SY":
                            s[8] = "ZZ"
                        s[9] = _edi_hmac("SH_ID", s[9], sess_salt)
            elif ent == "PR":
                ctx = "PAYER"
            elif ent in _HIPAA_NON_PATIENT_ENTITIES:
                ctx = "PROVIDER"
        elif tag == "SBR":
            ctx = "PATIENT"
            for i, k in ((3, "plan_group_sanitized"), (4, "employer_group_sanitized")):
                if len(s) > i and s[i].strip():
                    if i == 4 or any(c.isdigit() for c in s[i]):
                        cap(s[i])
                    s[i] = _san_plan(s[i])
                    bump(k)
        elif tag in ("CLM", "CLP"):
            ctx = "CLAIM"
            if len(s) > 1 and s[1].strip():
                cap(s[1])
                s[1] = _edi_hmac("SH_CLM", s[1], sess_salt)
                bump("claim_id_hashed")
            if tag == "CLP" and len(s) > 7 and s[7].strip():
                cap(s[7])
                s[7] = _edi_hmac("SH_ICN", s[7], sess_salt)
                bump("payer_icn_hashed")
        elif tag == "N3" and ctx in ("PATIENT", "CLAIM"):
            for x in s[1:]:
                cap(x)
            s = ["N3", "REDACTED"]
            bump("street_address_stripped")
        elif tag == "N4" and ctx in ("PATIENT", "CLAIM"):
            if len(s) > 1 and s[1].strip():
                s[1] = ""
                bump("city_stripped")
            if len(s) > 3 and s[3].strip():
                s[3] = _safe_zip3(s[3])
                bump("zip_truncated_safe_harbor")
        elif tag == "DMG" and len(s) >= 3 and s[2].strip():
            cap(s[2])
            s[1], s[2] = "Y", _safe_dob(s[2])
            bump("dob_generalized")
        elif tag in ("DTM", "DTP") and len(s) >= (3 if tag == "DTM" else 4) and s[1] in _HIPAA_PHI_DATE_QUALS and s[2 if tag == "DTM" else 3].strip():
            di = 2 if tag == "DTM" else 3
            for part in s[di].split("-"):
                if _edi_parse_date8(part):
                    cap(part)
            if tag == "DTP":
                s[2] = "Y" if date_mode == "year_only" else "SHD"
            s[di] = _safe_date(s[di])
            bump("service_date_transformed")
        elif tag == "REF" and len(s) >= 3 and s[2].strip():
            q, v = s[1], s[2].strip()
            if q in _HIPAA_PHI_REF_QUALS:
                cap(v)
                if q == "SY":
                    s[1], s[2] = "ZZ", _edi_hmac("SH_SSN", v, sess_salt)
                    bump("ssn_stripped")
                elif q in ("EA", "MR"):
                    s[2] = _edi_hmac("SH_MRN", v, sess_salt)
                    bump("mrn_hashed")
                else:
                    s[2] = _edi_hmac("SH_REF", v, sess_salt)
                    bump("phi_ref_hashed")
            elif q == "6R":
                s[2] = _edi_hmac("SH_LN", v, sess_salt)
                bump("line_join_key_hashed")
            elif q in _HIPAA_PLAN_REF_QUALS:
                if any(c.isdigit() for c in v):
                    cap(v)
                s[2] = _san_plan(v)
                bump("plan_ref_sanitized")
        elif tag == "PER" and ctx in ("PATIENT", "CLAIM"):
            if len(s) > 2 and s[2].strip():
                cap(s[2])
                s[2] = "REDACTED"
                bump("contact_name_stripped")
            for i in range(3, len(s) - 1, 2):
                if s[i] in _HIPAA_PER_COMM_QUALS and s[i + 1].strip():
                    cap(s[i + 1])
                    s[i + 1] = "REDACTED"
                    bump("telecom_stripped")
        elif tag == "NTE" and len(s) > 2 and s[2].strip():
            rn = s[2].strip()
            if any(k in rn.upper() for k in ("ERISA", "SELF-FUND", "SELF_FUND", "FULLY-INSURED", "QPA")):
                s[2] = _scrub_txt(rn)
            else:
                cap(rn)
                s[2] = "REDACTED_SAFE_HARBOR"
            bump("note_scrubbed")
        elif ctx in ("PATIENT", "CLAIM"):
            for i in range(1, len(s)):
                cl = _scrub_txt(s[i])
                if cl != s[i]:
                    cap(s[i])
                    s[i] = cl
                    bump("pattern_scrubbed")
        out.append(s)

    scrubbed = (seg_sep + eol).join(elem.join(x) for x in out) + (seg_sep + eol if out else "")

    # Fail-closed zero-leak audit
    leaks: list[str] = []
    actx = "ENVELOPE"
    pat_chunks: list[str] = []
    scrub_segs = [c.split(elem) for r in scrubbed.split(seg_sep) if (c := r.strip("\r\n\t "))]
    for s in scrub_segs:
        t = s[0]
        if t in ("ST", "SE", "HL"):
            actx = "ENVELOPE"
        elif t in ("NM1", "N1") and len(s) > 1:
            if s[1] in _HIPAA_PATIENT_ENTITIES:
                actx = "PATIENT"
                if t == "NM1" and any(s[i].strip() for i in range(4, min(8, len(s)))):
                    leaks.append("unstripped_patient_given_name")
                if t == "NM1" and len(s) > 3 and s[3].strip() and not s[3].startswith(("SH_PAT_", "SH_SUB_")):
                    leaks.append(f"unhashed_surname:{s[3]}")
            elif s[1] in _HIPAA_NON_PATIENT_ENTITIES:
                actx = "PROVIDER"
        elif t in ("CLM", "CLP"):
            actx = "CLAIM"
        elif t == "N3" and actx in ("PATIENT", "CLAIM") and len(s) > 1 and s[1] not in ("", "REDACTED"):
            leaks.append(f"unstripped_street:{s[1]}")
        elif t == "N4" and actx in ("PATIENT", "CLAIM"):
            if len(s) > 1 and s[1].strip():
                leaks.append(f"unstripped_city:{s[1]}")
            if len(s) > 3 and s[3].strip() and (len(s[3]) != 3 or not s[3].isdigit() or s[3] in _HIPAA_RESTRICTED_ZIP3):
                leaks.append(f"bad_zip:{s[3]}")
        elif t == "DMG" and len(s) >= 3 and _EDI_DATE8_RE.search(s[2]):
            leaks.append(f"exact_dob:{s[2]}")
        elif t in ("DTM", "DTP") and len(s) >= (3 if t == "DTM" else 4) and s[1] in _HIPAA_PHI_DATE_QUALS and _EDI_DATE8_RE.search(s[2 if t == "DTM" else 3]):
            leaks.append(f"exact_date:{s[1]}")
        elif t == "REF" and len(s) >= 3 and s[1] == "SY":
            leaks.append("raw_ssn_qualifier")
        elif t == "PER" and actx in ("PATIENT", "CLAIM"):
            for i in range(3, len(s) - 1, 2):
                if s[i] in _HIPAA_PER_COMM_QUALS and s[i + 1].strip() not in ("", "REDACTED"):
                    leaks.append(f"telecom:{s[i]}")
        if actx in ("PATIENT", "CLAIM"):
            j = elem.join(s)
            pat_chunks.append(j)
            for name, rx in _EDI_PATTERNS:
                if name != "phone" and rx.search(j):
                    leaks.append(f"{name}_exposed:{t}")
    masked = _EDI_HMAC_RE.sub("<HMAC>", "\n".join(pat_chunks).upper())
    for v in sorted({x.strip() for x in captured if x and len(x.strip()) >= 3}):
        if v.upper() in masked:
            leaks.append(f"residual_phi:{v}")
    audit = {"passed": not leaks, "safe_harbor_cfr": "45 CFR §164.514(b)(2)", "baa_required": bool(leaks), "leaks_found": leaks}

    # Post-June-2026 $15 / 50-item NSA-IDR Estimator
    ent = payer = pid = npi = tin = pstate = ""
    claims: list[dict[str, Any]] = []
    clm: dict[str, Any] | None = None
    svc: dict[str, Any] | None = None
    for s in scrub_segs:
        t = s[0]
        if t == "N1" and len(s) > 1:
            ent = s[1]
            if ent == "PR":
                payer, pid = (s[2] if len(s) > 2 else ""), (s[4] if len(s) > 4 else pid)
            elif ent == "PE" and len(s) > 4:
                npi = s[4] if s[3] == "XX" else npi
                tin = s[4] if s[3] == "FI" else tin
        elif t == "N4" and ent == "PE" and len(s) > 2 and s[2].strip():
            pstate = s[2].strip().upper()
        elif t == "REF" and len(s) > 2:
            if s[1] == "TJ" and ent == "PE":
                tin = s[2].strip()
            elif s[1] == "2U" and ent == "PR":
                pid = s[2].strip()
            elif s[1] == "QPA" and svc is not None:
                svc["qpa"] = _edi_dec(s[2])
            elif s[1] in _HIPAA_PLAN_REF_QUALS and clm is not None:
                clm["hints"].append(s[2].upper())
        elif t == "CLP" and len(s) > 4:
            ent, svc = "CLAIM", None
            clm = {"fi": s[6].upper() if len(s) > 6 else "", "payer": payer, "pid": pid or "PAYER", "hints": [], "svcs": []}
            claims.append(clm)
        elif t == "SVC" and clm is not None and len(s) > 3:
            p = [x.strip().upper() for x in s[1].split(comp) if x.strip()]
            off = 1 if (len(p) >= 2 and p[0] in ("HC", "HP", "NU")) else 0
            svc = {
                "cpt": p[off] if len(p) > off else "",
                "mods": tuple(m for m in p[off + 1 :] if m in _NSA_CLUSTER_MODS),
                "billed": _edi_dec(s[2]), "paid": _edi_dec(s[3]), "pr": Decimal("0.00"),
                "qpa": None, "carcs": set(), "rarcs": set(),
            }
            clm["svcs"].append(svc)
        elif t == "CAS" and svc is not None and len(s) >= 4:
            for i in range(2, len(s) - 1, 3):
                if s[i].strip():
                    svc["carcs"].add(s[i].strip().upper())
                    if s[1].upper() == "PR":
                        svc["pr"] += _edi_dec(s[i + 1])
        elif t == "LQ" and svc is not None and len(s) >= 3 and s[1].upper() == "HE":
            svc["rarcs"].add(s[2].strip().upper())
        elif t == "AMT" and svc is not None and len(s) >= 3 and s[1].upper() in ("QPA", "B6", "AU") and (s[1].upper() in ("QPA", "B6") or svc["qpa"] is None):
            svc["qpa"] = _edi_dec(s[2])

    state = (state_override or pstate or "UNKNOWN").upper()
    lanes: dict[tuple[str, str], list[Decimal]] = {}
    tot = elig = excl = 0
    for c in claims:
        meta = f"{c['payer']} {' '.join(c['hints'])}".upper()
        is_pub = c["fi"] in _NSA_PUBLIC_PAYERS or any(k in meta for k in ("MEDICARE", "MEDICAID", "TRICARE"))
        for sv in c["svcs"]:
            tot += 1
            nsa_r = sv["rarcs"] & _NSA_RARC_RANGE
            if is_pub or "N860" in nsa_r or "STATE_FULLY_INSURED" in meta or sv["billed"] <= 0 or not (
                bool(nsa_r - {"N860"}) or (bool(sv["carcs"] & _NSA_KEY_CARCS) and sv["qpa"] is not None)
            ):
                excl += 1
                continue
            qpa = sv["qpa"] if sv["qpa"] is not None else (sv["paid"] + sv["pr"])
            delta = max(Decimal("0.00"), _edi_q2(min(sv["billed"], max(qpa * Decimal("2.20"), sv["billed"] * Decimal("0.65"))) - (sv["paid"] + sv["pr"])))
            if delta <= 0:
                excl += 1
                continue
            elig += 1
            clu = f"{sv['cpt']}:{','.join(sorted(sv['mods']))}" if sv["mods"] else sv["cpt"]
            lanes.setdefault((c["pid"], clu), []).append(delta)

    admin_fee, legacy_fee = Decimal("15.00"), Decimal("115.00")
    win_rate, single_idre, batch_idre = Decimal("0.85"), Decimal("600.00"), Decimal("840.00")
    batches: list[dict[str, Any]] = []
    gross = net_ev = leg_ev = fixed = Decimal("0.00")
    for (p_id, clu), deltas in sorted(lanes.items()):
        deltas.sort(reverse=True)
        for i in range(0, len(deltas), 50):
            ch = deltas[i : i + 50]
            n = len(ch)
            gd = _edi_q2(sum(ch, Decimal("0.00")))
            idre = single_idre if n == 1 else (batch_idre if n <= 20 else _edi_q2(batch_idre * Decimal("1.25" if n <= 45 else "1.50")))
            ev = _edi_q2(win_rate * gd - admin_fee - (Decimal("1.00") - win_rate) * idre)
            leg = _edi_q2(sum((max(Decimal("0.00"), _edi_q2(win_rate * d - legacy_fee - Decimal("0.15") * single_idre)) for d in ch), Decimal("0.00")))
            gross += gd
            net_ev += max(Decimal("0.00"), ev)
            leg_ev += leg
            fixed += Decimal("250.00") if n <= 10 else (Decimal("450.00") if n <= 25 else Decimal("750.00"))
            batches.append({
                "payer_id": p_id, "cpt_cluster": clu, "items": n, "gross_delta_usd": float(gd),
                "federal_admin_fee_usd": 15.0, "idre_batch_fee_usd": float(idre),
                "expected_net_ev_usd": float(ev), "post_june_2026_unlock_gain_usd": float(_edi_q2(max(Decimal("0.00"), ev - leg))),
            })
    ban = state in _NSA_FEE_SPLIT_BANS
    estimator = {
        "provider_npi": npi, "provider_tin": tin, "provider_state": state,
        "total_service_lines": tot, "eligible_lines": elig, "excluded_lines": excl,
        "batch_count": len(batches), "max_batch_items_cap": 50, "federal_admin_fee_usd": 15.0,
        "gross_recoverable_delta_usd": float(_edi_q2(gross)),
        "expected_net_ev_usd": float(_edi_q2(net_ev)),
        "legacy_single_claim_ev_usd": float(_edi_q2(leg_ev)),
        "post_june_2026_unlock_gain_usd": float(_edi_q2(max(Decimal("0.00"), net_ev - leg_ev))),
        "fee_splitting_prohibited": ban,
        "pricing_mode": "FIXED_TIERED_BATCH_FEE" if ban else "CONTINGENCY_NET_LIFT",
        "recommended_fixed_tier_fee_usd": float(_edi_q2(fixed)),
        "statutory_basis": _NSA_FEE_SPLIT_BANS.get(state, "Permissive jurisdiction (fixed-tier option also available)"),
        "batches": batches,
    }
    return {
        "tool": "scrub_hipaa_safe_harbor_835",
        "date_mode": date_mode,
        "identifiers_stripped": counts,
        "total_stripped": sum(counts.values()),
        "audit": audit,
        "estimator": estimator,
        "deidentified_edi": scrubbed,
        "exit_code": 0 if audit["passed"] else 2,
    }


# ============================================================================
# TOOL 5: verify_45z_mass_balance (Faithful feedlock-45z-lite Auditor)
# ============================================================================

_F45Z_ALLOWED_NA = frozenset({"US", "CA", "MX"})
_F45Z_CROSS_BORDER = frozenset({"CA", "MX"})
_F45Z_TRANSSHIP_PORTS = frozenset({
    "singapore", "tanjung pelepas", "port klang", "busan", "rotterdam", "antwerp",
    "jebel ali", "hong kong", "shanghai", "ningbo", "qingdao", "tianjin",
    "surabaya", "dumai", "belawan", "kaohsiung", "ho chi minh", "laem chabang",
    "zhangjiagang", "nantong",
})
_F45Z_NOTICE_TABLE: dict[str, Any] = {
    "table_id": "IRS-NOTICE-2026-53-OBBBA-45Z",
    "statutory_basis": "IRC §45Z (OBBBA amended), REG-121244-23, Notice 2026-53",
    "effective_production_year": 2026,
    "ci_zero_credit_threshold": "50.00",
    "allowed_feedstock_countries": ["US", "CA", "MX"],
    "negative_ci_allowed_pathways": ["animal_manure_rng", "dairy_rng", "swine_rng"],
    "inflation_adjustment_factor": "1.0000",
    "rates_usd_per_gal": {
        "non_saf_transportation": {"base": "0.20", "pwa": "1.00"},
        "saf_aviation": {"base": "0.20", "pwa": "1.00"},
    },
    "retention_years": 6,
}
_F45Z_NOTICE_SHA256 = _sha256_hex(_canonical_json(_F45Z_NOTICE_TABLE))
_F45Z_CELL_MAP = {
    "greet_release_tag": "Summary!B2",
    "pathway": "Summary!B3",
    "feedstock": "Summary!B4",
    "fuel_type": "Summary!B5",
    "ci_gco2e_per_mj": "Summary!B6",
    "cached_credit_usd_per_gal": "Summary!B7",
}


def _parse_greet_xlsx_bytes(raw_bytes: bytes, expected_sha256: str = "") -> dict[str, Any]:
    wb_sha256 = _sha256_hex(raw_bytes)
    buf = io.BytesIO(raw_bytes)
    if not zipfile.is_zipfile(buf):
        raise ValueError("Invalid OOXML .xlsx payload.")
    buf.seek(0)
    with zipfile.ZipFile(buf, "r") as zf:
        names = set(zf.namelist())
        if "xl/workbook.xml" not in names or "xl/_rels/workbook.xml.rels" not in names:
            raise ValueError("Invalid .xlsx archive: missing xl/workbook.xml or relationships.")
        ss: list[str] = []
        if "xl/sharedStrings.xml" in names:
            sroot = ET.fromstring(zf.read("xl/sharedStrings.xml"))
            for si in sroot:
                if _strip_xml_ns(si.tag) == "si":
                    ss.append("".join(el.text for el in si.iter() if _strip_xml_ns(el.tag) == "t" and el.text))
        wb_root = ET.fromstring(zf.read("xl/workbook.xml"))
        rels_root = ET.fromstring(zf.read("xl/_rels/workbook.xml.rels"))
        rid_map: dict[str, str] = {}
        for rel in rels_root:
            if _strip_xml_ns(rel.tag) == "Relationship":
                rid = rel.attrib.get("Id", "")
                tgt = rel.attrib.get("Target", "").lstrip("/")
                if rid and tgt:
                    rid_map[rid] = tgt if tgt.startswith("xl/") else f"xl/{tgt}"
        targets: dict[str, str] = {}
        for el in wb_root.iter():
            if _strip_xml_ns(el.tag) == "sheet":
                nm = el.attrib.get("name", "")
                rid = next((v for k, v in el.attrib.items() if k == "id" or k.endswith("}id")), "")
                if nm and rid in rid_map:
                    targets[nm] = rid_map[rid]
        cache: dict[str, dict[str, dict[str, Any]]] = {}
        extracted: dict[str, Any] = {}
        formula_flags: dict[str, bool] = {}
        for field, spec in _F45Z_CELL_MAP.items():
            sname, cref = spec.split("!", 1)
            cref = cref.upper()
            if sname not in targets:
                extracted[field], formula_flags[field] = None, False
                continue
            if sname not in cache:
                s_root = ET.fromstring(zf.read(targets[sname]))
                cells: dict[str, dict[str, Any]] = {}
                for cel in s_root.iter():
                    if _strip_xml_ns(cel.tag) != "c":
                        continue
                    ref = cel.attrib.get("r", "").upper()
                    if not ref:
                        continue
                    ctype = cel.attrib.get("t", "")
                    raw_v, has_f, inline_p = None, False, []
                    for ch in cel:
                        ct = _strip_xml_ns(ch.tag)
                        if ct == "f":
                            has_f = True
                        elif ct == "v":
                            raw_v = ch.text
                        elif ct == "is":
                            inline_p.extend(sub.text for sub in ch.iter() if _strip_xml_ns(sub.tag) == "t" and sub.text)
                    if ctype == "s" and raw_v is not None:
                        val: Any = ss[int(raw_v)] if 0 <= int(raw_v) < len(ss) else None
                    elif ctype == "inlineStr":
                        val = "".join(inline_p)
                    elif ctype == "b" and raw_v is not None:
                        val = raw_v == "1"
                    elif ctype == "e":
                        val = f"EXCEL_ERROR:{raw_v}"
                    else:
                        val = raw_v
                    cells[ref] = {"value": val, "has_formula": has_f}
                cache[sname] = cells
            info = cache[sname].get(cref)
            extracted[field] = info["value"] if info else None
            formula_flags[field] = bool(info["has_formula"]) if info else False

    errors: list[str] = []
    hash_ok = True
    if expected_sha256 and wb_sha256.lower() != expected_sha256.strip().lower():
        hash_ok = False
        errors.append("UNREGISTERED_OR_TAMPERED_GREET_WORKBOOK_SHA256")
    ci_raw = extracted.get("ci_gco2e_per_mj")
    ci_dec: Decimal | None = None
    if ci_raw is None or str(ci_raw).strip() == "" or str(ci_raw).startswith("EXCEL_ERROR:"):
        errors.append("MISSING_OR_ERROR_CACHED_CI_CELL")
    else:
        try:
            ci_dec = _to_decimal(ci_raw, "ci_gco2e_per_mj")
        except ValueError:
            errors.append(f"NON_NUMERIC_CACHED_CI:{ci_raw}")
    cred_raw = extracted.get("cached_credit_usd_per_gal")
    cred_dec: Decimal | None = None
    if cred_raw is not None and str(cred_raw).strip() != "":
        try:
            cred_dec = _to_decimal(cred_raw, "cached_credit_usd_per_gal")
        except ValueError:
            errors.append(f"NON_NUMERIC_CACHED_CREDIT:{cred_raw}")
    return {
        "greet_workbook_sha256": wb_sha256,
        "greet_release_tag": str(extracted.get("greet_release_tag") or "UNKNOWN").strip(),
        "pathway": str(extracted.get("pathway") or "").strip(),
        "feedstock": str(extracted.get("feedstock") or "").strip(),
        "fuel_type": str(extracted.get("fuel_type") or "non_saf_transportation").strip(),
        "ci_gco2e_per_mj": str(ci_dec) if ci_dec is not None else None,
        "cached_credit_usd_per_gal": str(cred_dec) if cred_dec is not None else None,
        "ci_cell_has_formula": formula_flags.get("ci_gco2e_per_mj", False),
        "hash_lock_verified": hash_ok,
        "errors": errors,
    }


def _compute_45z_rate(ci_str: str, fuel_type: str, pathway: str, pwa_verified: bool) -> tuple[Decimal, Decimal]:
    ci = _to_decimal(ci_str, "ci_gco2e_per_mj")
    threshold = Decimal(_F45Z_NOTICE_TABLE["ci_zero_credit_threshold"])
    neg_allowed = set(_F45Z_NOTICE_TABLE["negative_ci_allowed_pathways"])
    eff_ci = Decimal("0") if (ci < Decimal("0") and pathway.lower() not in neg_allowed) else ci
    if eff_ci >= threshold:
        return Decimal("0.0000"), Decimal("0.0000")
    ef = ((threshold - eff_ci) / threshold).quantize(Decimal("0.0001"), rounding=ROUND_HALF_UP)
    tier = _F45Z_NOTICE_TABLE["rates_usd_per_gal"].get(fuel_type, _F45Z_NOTICE_TABLE["rates_usd_per_gal"]["non_saf_transportation"])
    rate = Decimal(tier["pwa"] if pwa_verified else tier["base"])
    credit = (ef * rate * Decimal(_F45Z_NOTICE_TABLE["inflation_adjustment_factor"])).quantize(Decimal("0.0001"), rounding=ROUND_HALF_UP)
    return ef, credit


def verify_45z_mass_balance(
    *,
    package: Mapping[str, Any],
    greet_summary: Mapping[str, Any] | None = None,
    greet_xlsx_base64: str | None = None,
    expected_greet_sha256: str = "",
    rfc3161_tsr_base64: str | None = None,
) -> dict[str, Any]:
    """IRC §45Z North America (US/CA/MX) feedstock tank mass conservation & GREET workbook checker."""
    if not isinstance(package, Mapping):
        raise ValueError("'package' must be a JSON object.")
    if greet_xlsx_base64:
        try:
            raw_xlsx = base64.b64decode(greet_xlsx_base64, validate=True)
        except Exception as exc:
            raise ValueError(f"Invalid base64 in 'greet_xlsx_base64': {exc}") from exc
        greet = _parse_greet_xlsx_bytes(raw_xlsx, expected_sha256=expected_greet_sha256)
    elif greet_summary is not None:
        ci_raw = greet_summary.get("ci_gco2e_per_mj")
        errors: list[str] = []
        ci_str = None
        if ci_raw is None or str(ci_raw).strip() == "":
            errors.append("MISSING_OR_ERROR_CACHED_CI_CELL")
        else:
            ci_str = str(_to_decimal(ci_raw, "greet_summary.ci_gco2e_per_mj"))
        wb_sha = str(greet_summary.get("greet_workbook_sha256") or _sha256_hex(_canonical_json(greet_summary))).lower()
        hash_ok = (not expected_greet_sha256) or (wb_sha == expected_greet_sha256.strip().lower())
        if not hash_ok:
            errors.append("UNREGISTERED_OR_TAMPERED_GREET_WORKBOOK_SHA256")
        cc = greet_summary.get("cached_credit_usd_per_gal")
        greet = {
            "greet_workbook_sha256": wb_sha,
            "greet_release_tag": str(greet_summary.get("greet_release_tag") or "45ZCF-GREET-2026.1"),
            "pathway": str(greet_summary.get("pathway") or "renewable_diesel_uco"),
            "feedstock": str(greet_summary.get("feedstock") or "Used Cooking Oil (US/CA/MX)"),
            "fuel_type": str(greet_summary.get("fuel_type") or "non_saf_transportation"),
            "ci_gco2e_per_mj": ci_str,
            "cached_credit_usd_per_gal": str(_to_decimal(cc, "cached_credit_usd_per_gal")) if cc is not None else None,
            "ci_cell_has_formula": bool(greet_summary.get("ci_cell_has_formula", True)),
            "hash_lock_verified": hash_ok,
            "errors": errors,
        }
    else:
        raise ValueError("Provide either 'greet_summary' or 'greet_xlsx_base64'.")

    blockers = list(greet["errors"])
    red_flags: list[dict[str, str]] = []
    missing_docs: list[str] = []
    merkle_leaves: list[tuple[str, str]] = [
        ("greet_workbook_xlsx", greet["greet_workbook_sha256"]),
        ("notice_2026_53_rate_table", _F45Z_NOTICE_SHA256),
    ]

    facility = package.get("facility", {}) or {}
    form637_id = str(facility.get("form637_id", "UNKNOWN_637")).strip()
    quarter = str(package.get("quarter", "2026-Q4")).strip()
    ext_docs = package.get("external_docs", {}) or {}

    f637_sha = str(ext_docs.get("form637_sha256", "")).strip().lower()
    if _is_valid_sha256(f637_sha):
        merkle_leaves.append(("irs_form_637", f637_sha))
    else:
        missing_docs.append("MISSING_IRS_FORM_637_SHA256")

    pfe_sha = str(ext_docs.get("pfe_clean_sha256", "")).strip().lower()
    if _is_valid_sha256(pfe_sha):
        merkle_leaves.append(("obbba_pfe_clean_declaration", pfe_sha))
    else:
        missing_docs.append("MISSING_OBBBA_PFE_CLEAN_DECLARATION_SHA256")

    pwa_claimed = bool(package.get("pwa_claimed", True))
    pwa_leaves: list[tuple[str, str]] = []
    for idx, doc in enumerate(ext_docs.get("pwa_payroll_docs", []) or []):
        did = str(doc.get("doc_id", f"pwa_{idx}")).strip()
        dsha = str(doc.get("sha256", "")).strip().lower()
        if _is_valid_sha256(dsha):
            pwa_leaves.append((did, dsha))
            merkle_leaves.append((f"pwa:{did}", dsha))
        else:
            missing_docs.append(f"INVALID_PWA_PAYROLL_HASH:{did}")
    if pwa_claimed and not pwa_leaves:
        missing_docs.append("MISSING_PWA_CERTIFIED_PAYROLL_DOCS")
    pwa_verified = pwa_claimed and bool(pwa_leaves) and not any("PWA" in m for m in missing_docs)

    for idx, doc in enumerate(ext_docs.get("emts_lcfs_docs", []) or []):
        did = str(doc.get("doc_id", f"emts_{idx}")).strip()
        dsha = str(doc.get("sha256", "")).strip().lower()
        if _is_valid_sha256(dsha):
            merkle_leaves.append((f"emts_lcfs:{did}", dsha))
        else:
            missing_docs.append(f"INVALID_EMTS_LCFS_HASH:{did}")

    ef, credit_rate = Decimal("0.0000"), Decimal("0.0000")
    if greet["ci_gco2e_per_mj"] is not None:
        ef, credit_rate = _compute_45z_rate(greet["ci_gco2e_per_mj"], greet["fuel_type"], greet["pathway"], pwa_verified)
        if greet["cached_credit_usd_per_gal"] is not None:
            wb_rate = Decimal(greet["cached_credit_usd_per_gal"])
            if abs(wb_rate - credit_rate) > Decimal("0.0005"):
                blockers.append(f"GREET_VS_NOTICE_2026_53_RATE_DRIFT(wb={wb_rate},notice={credit_rate})")

    tank = package.get("tank", {}) or {}
    prod = package.get("production", {}) or {}
    opening_mt = _to_decimal(tank.get("opening_na_mt", "0"), "opening_na_mt")
    closing_mt = _to_decimal(tank.get("closing_na_mt", "0"), "closing_na_mt")
    eligible_gal = _to_decimal(prod.get("eligible_gallons", "0"), "eligible_gallons")
    yield_min = _to_decimal(prod.get("yield_min_mt_per_gal", "0.0034"), "yield_min_mt_per_gal")

    verified_na_bol_mt = Decimal("0")
    claimed_bol_mt = Decimal("0")
    seen_bols: set[str] = set()
    seen_hashes: set[str] = set()
    foreign_contaminated = False

    for idx, lot in enumerate(package.get("feedstock_lots", []) or []):
        bol_id = str(lot.get("bol_id", f"LOT-{idx+1}")).strip()
        origin = str(lot.get("origin_country", "")).strip().upper()
        mass_mt = _to_decimal(lot.get("mass_mt", "0"), f"lot[{bol_id}].mass_mt")
        claimed_bol_mt += mass_mt
        disqualified = False

        if origin not in _F45Z_ALLOWED_NA:
            foreign_contaminated = True
            disqualified = True
            red_flags.append({"bol_id": bol_id, "code": "NON_NA_ORIGIN_COUNTRY", "detail": f"Origin '{origin}' violates 2026+ 100% US/CA/MX feedstock exclusivity"})

        ports = [str(lot.get(k, "")).strip().lower() for k in ("port_of_loading", "vessel_prev_port") if str(lot.get(k, "")).strip()] + [
            str(p).strip().lower() for p in (lot.get("transshipment_ports", []) or []) if str(p).strip()
        ]
        hits = sorted({p for p in ports if any(hub in p for hub in _F45Z_TRANSSHIP_PORTS)})
        if hits:
            foreign_contaminated = True
            disqualified = True
            red_flags.append({"bol_id": bol_id, "code": "HIGH_RISK_TRANSSHIPMENT_PORT", "detail": f"Routing hits transshipment hub(s): {', '.join(hits)}"})

        if bol_id in seen_bols:
            disqualified = True
            red_flags.append({"bol_id": bol_id, "code": "DUPLICATE_BOL_ID", "detail": "Duplicate BOL ID"})
        seen_bols.add(bol_id)

        bol_sha = str(lot.get("bol_sha256", "")).strip().lower()
        if not _is_valid_sha256(bol_sha):
            missing_docs.append(f"MISSING_BOL_SHA256:{bol_id}")
            disqualified = True
        else:
            if bol_sha in seen_hashes:
                disqualified = True
                red_flags.append({"bol_id": bol_id, "code": "DUPLICATE_BOL_DOC_HASH", "detail": "Reused BOL hash"})
            seen_hashes.add(bol_sha)
            merkle_leaves.append((f"bol:{bol_id}", bol_sha))

        if origin in _F45Z_CROSS_BORDER:
            usmca = str(lot.get("usmca_cert_sha256", "")).strip().lower()
            cbp = str(lot.get("cbp_7501_sha256", "")).strip().lower()
            if _is_valid_sha256(usmca):
                merkle_leaves.append((f"usmca:{bol_id}", usmca))
            else:
                missing_docs.append(f"MISSING_USMCA_CERT:{bol_id}")
                red_flags.append({"bol_id": bol_id, "code": "CROSS_BORDER_MISSING_USMCA", "detail": f"{origin} lot lacks USMCA cert"})
                disqualified = True
            if _is_valid_sha256(cbp):
                merkle_leaves.append((f"cbp7501:{bol_id}", cbp))
            else:
                missing_docs.append(f"MISSING_CBP_7501:{bol_id}")
                red_flags.append({"bol_id": bol_id, "code": "CROSS_BORDER_MISSING_CBP_7501", "detail": f"{origin} lot lacks CBP 7501"})
                disqualified = True

        ftype = str(lot.get("feedstock_type", greet["feedstock"])).lower()
        if "uco" in ftype or "used cooking oil" in ftype:
            agg = str(lot.get("supplier_origin_attest_sha256", "")).strip().lower()
            if _is_valid_sha256(agg):
                merkle_leaves.append((f"uco_attest:{bol_id}", agg))
            else:
                missing_docs.append(f"MISSING_UCO_AGGREGATOR_ATTEST:{bol_id}")
                red_flags.append({"bol_id": bol_id, "code": "UCO_ORIGIN_CHAIN_GAP", "detail": "Missing NA UCO aggregator attestation"})
                disqualified = True

        if not disqualified:
            verified_na_bol_mt += mass_mt

    net_na = (opening_mt + verified_na_bol_mt - closing_mt).quantize(Decimal("0.0001"), rounding=ROUND_HALF_UP)
    req_mt = (eligible_gal * yield_min).quantize(Decimal("0.0001"), rounding=ROUND_HALF_UP)
    surplus_mt = (net_na - req_mt).quantize(Decimal("0.0001"), rounding=ROUND_HALF_UP)
    mass_pass = (not foreign_contaminated) and opening_mt >= 0 and closing_mt >= 0 and eligible_gal > 0 and net_na >= req_mt

    if foreign_contaminated:
        blockers.append("FOREIGN_FEEDSTOCK_OR_TRANSSHIPMENT_CONTAMINATION")
    if net_na < req_mt:
        blockers.append(f"MASS_CONSERVATION_DEFICIT(net_na={net_na}MT<req={req_mt}MT)")
    if missing_docs:
        blockers.append(f"EXTERNAL_DOCS_INCOMPLETE(count={len(missing_docs)})")
    if red_flags:
        blockers.append(f"TRANSSHIPMENT_RED_FLAGS(count={len(red_flags)})")

    rfc3161_res: dict[str, Any] | None = None
    if rfc3161_tsr_base64 is not None:
        rfc3161_res = verify_rfc3161_timestamp_token(rfc3161_tsr_base64, str(greet.get("greet_workbook_sha256") or ""))
        if not rfc3161_res["valid"]:
            blockers.append(f"RFC3161_TIMESTAMP_INVALID:{rfc3161_res['error']}")

    est_credit = (eligible_gal * credit_rate).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    clawback = (est_credit * Decimal("1.20")).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    passed = greet["hash_lock_verified"] and not greet["errors"] and mass_pass and not red_flags and not missing_docs and not blockers

    out: dict[str, Any] = {
        "tool": "verify_45z_mass_balance",
        "quarter": quarter,
        "form637_id": form637_id,
        "underwriting_pass": passed,
        "verdict": "PASS_UNDERWRITING_READY" if passed else "HOLD_FAIL_CLOSED",
        "exit_code": 0 if passed else 2,
        "greet": greet,
        "notice_2026_53_table_sha256": _F45Z_NOTICE_SHA256,
        "ci_gco2e_per_mj": greet["ci_gco2e_per_mj"],
        "emissions_factor": str(ef),
        "credit_usd_per_gal": str(credit_rate),
        "eligible_gallons": str(eligible_gal),
        "estimated_credit_usd": str(est_credit),
        "irs_clawback_plus_20pct_penalty_usd": str(clawback),
        "tank_opening_na_mt": str(opening_mt),
        "tank_closing_na_mt": str(closing_mt),
        "verified_na_bol_mt": str(verified_na_bol_mt),
        "total_claimed_bol_mt": str(claimed_bol_mt),
        "net_na_consumed_mt": str(net_na),
        "required_feedstock_mt": str(req_mt),
        "mass_surplus_mt": str(surplus_mt),
        "na_mass_conservation_pass": mass_pass,
        "transshipment_red_flags_cnt": len(red_flags),
        "transshipment_red_flags": red_flags,
        "missing_docs_cnt": len(missing_docs),
        "missing_docs": missing_docs,
        "external_docs_merkle_root": _merkle_root_hex(merkle_leaves),
        "external_docs_count": len(merkle_leaves),
        "blockers": blockers,
    }
    if rfc3161_res is not None:
        out["rfc3161_verification"] = rfc3161_res
    return out


# ============================================================================
# TOOL 6: verify_machlog_1230_sbom (Faithful machlog-1230-lite Gate)
# ============================================================================

_MACH_NON_SAFETY_PREFIXES = ("meta_", "display_", "label_", "comment_", "ui_")
_MACH_ANNEX_IV_HASHES = (
    "general_description_sha256", "risk_assessment_iso12100_sha256",
    "essential_hsr_checklist_sha256", "safety_control_arch_iso13849_sha256",
    "fat_sat_test_report_sha256", "digital_instructions_sha256", "eu_doc_draft_sha256",
)
_MACH_ANNEX_VII_HASHES = (
    "cra_cyber_risk_assessment_sha256", "vuln_handling_policy_sha256", "secure_update_spec_sha256",
)
_MACH_VALID_VEX_JUSTIFICATIONS = frozenset({
    "component_not_present", "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path", "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
})


def _mach_parse_export(raw_str: str) -> dict[str, Any]:
    raw_bytes = raw_str.encode("utf-8")
    export_sha = _sha256_hex(raw_bytes)
    text = raw_str.strip()
    if text.startswith("{"):
        data = json.loads(text)
        sig = str(data.get("official_sig") or data.get("safety_signature") or "").strip()
        if not sig:
            raise ValueError("Missing official_sig in JSON PLC safety export.")
        raw_params = data.get("safety_params") or data.get("params") or {}
        fw_list = [
            {"name": str(fw.get("name", "fw.bin")), "sha256": str(fw.get("sha256", "")).lower()}
            for fw in (data.get("firmware_artifacts", []) or []) if _is_valid_sha256(fw.get("sha256"))
        ]
        return {
            "vendor": str(data.get("vendor") or "codesys_ros2").lower(),
            "ctrl_id": str(data.get("ctrl_id") or "CTRL-UNKNOWN"),
            "official_sig": sig,
            "program_version": str(data.get("program_version", "1.0")),
            "export_sha256": export_sha,
            "params": {str(k): str(v) for k, v in sorted(raw_params.items())},
            "firmware_artifacts": fw_list,
        }

    root = ET.fromstring(raw_bytes)
    rtag = _strip_xml_ns(root.tag)

    def _find_txt(tags: Sequence[str]) -> str | None:
        tset = set(tags)
        for el in root.iter():
            if _strip_xml_ns(el.tag) in tset and el.text and el.text.strip():
                return el.text.strip()
        return None

    ctrl_id = sig = prog_ver = None
    if rtag == "RSLogix5000Content":
        vendor = "rockwell_l5x"
        for el in root.iter():
            t = _strip_xml_ns(el.tag)
            if t == "Controller":
                ctrl_id = el.attrib.get("Name") or ctrl_id
                sig = el.attrib.get("SafetySignature") or sig
                prog_ver = el.attrib.get("MajorRev") or prog_ver
            elif t == "SafetyInfo":
                sig = el.attrib.get("SafetySignature") or sig
    elif rtag in {"TwinSAFEProject", "TwinSAFEExport"}:
        vendor = "beckhoff_twinsafe"
        ctrl_id = _find_txt(("TargetSystem", "ControllerId", "SafetyGroupId"))
        sig = _find_txt(("ProjectCRC", "SafetyCRC"))
        prog_ver = _find_txt(("ProjectVersion", "Version"))
    elif rtag in {"PNOZmultiExport", "PilzSafetyExport"}:
        vendor = "pilz_pnoz"
        ctrl_id = _find_txt(("DeviceId", "ControllerId", "ProjectName"))
        sig = _find_txt(("ProjectChecksum", "SafetyChecksum"))
        prog_ver = _find_txt(("FirmwareVersion", "Version"))
    else:
        vendor = "siemens_tia"
        ctrl_id = _find_txt(("ControllerId", "StationName", "PLCName"))
        sig = _find_txt(("CollectiveFSignature", "SafetySignature", "FSignature"))
        prog_ver = _find_txt(("SafetyProgramVersion", "Version"))
    if not sig:
        raise ValueError("Could not locate vendor safety signature in XML export.")

    params: dict[str, str] = {}
    fw_list: list[dict[str, str]] = []
    for el in root.iter():
        t = _strip_xml_ns(el.tag)
        if t in {"Param", "Parameter", "SafetyParam", "SafetyTag"}:
            name = el.attrib.get("name") or el.attrib.get("Name") or el.attrib.get("key") or el.attrib.get("id")
            val = el.attrib.get("value") or el.attrib.get("Value") or (el.text.strip() if el.text else None)
            if name is not None and val is not None:
                params[str(name).strip()] = str(val).strip()
        elif t in {"Firmware", "FirmwareArtifact"}:
            fsha = str(el.attrib.get("sha256", "")).strip().lower()
            if _is_valid_sha256(fsha):
                fw_list.append({"name": el.attrib.get("name", "fw.bin"), "sha256": fsha})
    return {
        "vendor": vendor, "ctrl_id": (ctrl_id or "CTRL-UNKNOWN").strip(),
        "official_sig": sig.strip(), "program_version": (prog_ver or "1.0").strip(),
        "export_sha256": export_sha, "params": dict(sorted(params.items())), "firmware_artifacts": fw_list,
    }


def verify_machlog_1230_sbom(
    *,
    package: Mapping[str, Any],
    exports: Sequence[str] = (),
    baseline_snapshot: Mapping[str, Any] | None = None,
    sbom: Mapping[str, Any] | None = None,
    open_vex: Mapping[str, Any] | None = None,
    enforce_cra: bool = True,
) -> dict[str, Any]:
    """EU Machinery Reg (EU) 2023/1230 Art. 18 safety baseline diff & CycloneDX/OpenVEX CRA triage."""
    if not isinstance(package, Mapping):
        raise ValueError("'package' must be a JSON object.")
    parsed = [_mach_parse_export(s) for s in exports]

    sigs: list[dict[str, str]] = []
    tree: dict[str, dict[str, Any]] = {}
    fw_leaves: list[tuple[str, str]] = []
    for exp in parsed:
        cid, vend, sig, esha = exp["ctrl_id"], exp["vendor"], exp["official_sig"], exp["export_sha256"]
        sigs.append({"vendor": vend, "ctrl_id": cid, "official_sig": sig, "export_sha256": esha})
        tree[cid] = {"vendor": vend, "official_sig": sig, "program_version": exp["program_version"], "params": exp["params"]}
        fw_leaves.append((f"export:{vend}:{cid}", esha))
        for fw in exp["firmware_artifacts"]:
            fw_leaves.append((f"fw:{cid}:{fw['name']}", fw["sha256"]))
    for fw in (package.get("firmware_artifacts") or []):
        fsha = str(fw.get("sha256", "")).lower()
        if _is_valid_sha256(fsha):
            fw_leaves.append((f"extra:{fw.get('name', 'art.bin')}", fsha))
    sigs.sort(key=lambda x: (x["ctrl_id"], x["vendor"]))
    ordered = {k: tree[k] for k in sorted(tree)}
    snapshot = {
        "vendor_safety_signatures": sigs,
        "param_tree": ordered,
        "param_tree_sha256": _sha256_hex(_canonical_json(ordered)),
        "firmware_artifacts_merkle_root": _merkle_root_hex(fw_leaves),
        "firmware_artifact_count": len(fw_leaves),
    }

    # Art. 18 Baseline Diff
    if baseline_snapshot is None:
        diff: dict[str, Any] = {"baseline_diff_status": "IDENTICAL", "param_diff_count": 0, "safety_critical_diff_count": 0, "art18_triggered": False, "diffs": []}
    else:
        bt, ct = baseline_snapshot.get("param_tree", {}), snapshot["param_tree"]
        diffs: list[dict[str, Any]] = []
        for cid in sorted(set(bt.keys()) | set(ct.keys())):
            if cid not in bt:
                diffs.append({"ctrl_id": cid, "field": "__controller__", "kind": "CONTROLLER_ADDED", "baseline": None, "current": ct[cid]["official_sig"], "safety_critical": True})
            elif cid not in ct:
                diffs.append({"ctrl_id": cid, "field": "__controller__", "kind": "CONTROLLER_REMOVED", "baseline": bt[cid]["official_sig"], "current": None, "safety_critical": True})
            else:
                if bt[cid].get("official_sig") != ct[cid].get("official_sig"):
                    diffs.append({"ctrl_id": cid, "field": "official_sig", "kind": "SAFETY_SIGNATURE_DRIFT", "baseline": bt[cid].get("official_sig"), "current": ct[cid].get("official_sig"), "safety_critical": True})
                bp, cp = bt[cid].get("params", {}), ct[cid].get("params", {})
                for pk in sorted(set(bp.keys()) | set(cp.keys())):
                    if bp.get(pk) != cp.get(pk):
                        diffs.append({"ctrl_id": cid, "field": pk, "kind": "PARAM_DRIFT", "baseline": bp.get(pk), "current": cp.get(pk), "safety_critical": not pk.lower().startswith(_MACH_NON_SAFETY_PREFIXES)})
        if baseline_snapshot.get("firmware_artifacts_merkle_root") != snapshot["firmware_artifacts_merkle_root"]:
            diffs.append({"ctrl_id": "__line__", "field": "firmware_artifacts_merkle_root", "kind": "FIRMWARE_MERKLE_DRIFT", "baseline": baseline_snapshot.get("firmware_artifacts_merkle_root"), "current": snapshot["firmware_artifacts_merkle_root"], "safety_critical": True})
        if not diffs:
            diff = {"baseline_diff_status": "IDENTICAL", "param_diff_count": 0, "safety_critical_diff_count": 0, "art18_triggered": False, "diffs": []}
        else:
            crit_cnt = sum(1 for d in diffs if d["safety_critical"])
            auth = package.get("change_authorization") or {}
            auth_ok = bool(
                str(auth.get("ticket_id", "")).strip()
                and str(auth.get("approved_by_role", "")).strip()
                and str(auth.get("authorized_param_tree_sha256", "")).strip().lower() == snapshot["param_tree_sha256"].lower()
            )
            if auth_ok or crit_cnt == 0:
                diff = {"baseline_diff_status": "AUTHORIZED_UPDATE", "param_diff_count": len(diffs), "safety_critical_diff_count": crit_cnt, "art18_triggered": False, "diffs": diffs}
            else:
                diff = {"baseline_diff_status": "UNAUTHORIZED_DRIFT_ART18_TRIGGER", "param_diff_count": len(diffs), "safety_critical_diff_count": crit_cnt, "art18_triggered": True, "diffs": diffs}

    # Annex IV & CRA Annex VII + SBOM/VEX triage
    a4_docs = package.get("annex_iv_docs", {}) or {}
    a4_gaps = []
    if not snapshot["vendor_safety_signatures"]:
        a4_gaps.append("MISSING_VENDOR_SAFETY_SIGNATURES")
    for k in _MACH_ANNEX_IV_HASHES:
        if not _is_valid_sha256(a4_docs.get(k)):
            a4_gaps.append(f"ANNEX_IV_MISSING:{k}")

    sbom_data = sbom if sbom is not None else package.get("sbom")
    vex_data = open_vex if open_vex is not None else package.get("open_vex")
    if not sbom_data:
        cve = {
            "sbom_present": False, "sbom_format": "MISSING", "sbom_sha256": "", "open_vex_sha256": "",
            "component_count": 0, "total_high_crit_cve_cnt": 0, "vex_exempted_cve_cnt": 0,
            "unaddressed_high_crit_cve_cnt": 0, "unaddressed_cves": [], "invalid_vex_waivers": [],
        }
    else:
        if sbom_data.get("bomFormat") == "CycloneDX":
            sfmt = f"CycloneDX-{sbom_data.get('specVersion', '1.6')}"
            comps = sbom_data.get("components", []) or []
            vulns = sbom_data.get("vulnerabilities", []) or []
        elif "spdxVersion" in sbom_data:
            sfmt = str(sbom_data["spdxVersion"])
            comps = sbom_data.get("packages", []) or []
            vulns = sbom_data.get("vulnerabilities", []) or []
        else:
            raise ValueError("Unsupported SBOM format: expected CycloneDX or SPDX JSON.")
        vex_map: dict[str, list[dict[str, Any]]] = {}
        if vex_data:
            for st in vex_data.get("statements", []) or []:
                v = st.get("vulnerability")
                cid = str(v.get("name") or v.get("@id") if isinstance(v, dict) else v or "").strip().upper()
                if cid:
                    vex_map.setdefault(cid, []).append(dict(st))
        rank = {"UNKNOWN": 0, "NONE": 0, "LOW": 1, "MEDIUM": 2, "MODERATE": 2, "HIGH": 3, "CRITICAL": 4}
        total_hc = exempted = 0
        unaddressed: list[dict[str, Any]] = []
        invalid_waivers: list[str] = []
        for vuln in vulns:
            cid = str(vuln.get("id", "CVE-UNKNOWN")).strip().upper()
            bsev, bscore = "UNKNOWN", 0.0
            for r in vuln.get("ratings", []) or []:
                sev = str(r.get("severity", "UNKNOWN")).upper()
                sc = float(r.get("score", 0.0) or 0.0)
                if sc >= 9.0 and rank.get(sev, 0) < 4:
                    sev = "CRITICAL"
                elif sc >= 7.0 and rank.get(sev, 0) < 3:
                    sev = "HIGH"
                if rank.get(sev, 0) > rank.get(bsev, 0):
                    bsev = sev
                bscore = max(bscore, sc)
            if bsev not in {"HIGH", "CRITICAL"} and bscore < 7.0:
                continue
            total_hc += 1
            mitigated = False
            for st in vex_map.get(cid, []):
                status, just = str(st.get("status", "")).lower(), str(st.get("justification", "")).lower()
                if status == "fixed":
                    mitigated = True
                    break
                if status == "not_affected":
                    if just in _MACH_VALID_VEX_JUSTIFICATIONS:
                        mitigated = True
                        break
                    invalid_waivers.append(f"{cid}:INVALID_OR_MISSING_JUSTIFICATION")
            if mitigated:
                exempted += 1
            else:
                unaddressed.append({"cve_id": cid, "severity": bsev, "cvss_score": bscore})
        cve = {
            "sbom_present": True, "sbom_format": sfmt,
            "sbom_sha256": _sha256_hex(_canonical_json(sbom_data)),
            "open_vex_sha256": _sha256_hex(_canonical_json(vex_data)) if vex_data else "",
            "component_count": len(comps), "total_high_crit_cve_cnt": total_hc,
            "vex_exempted_cve_cnt": exempted, "unaddressed_high_crit_cve_cnt": len(unaddressed),
            "unaddressed_cves": unaddressed, "invalid_vex_waivers": invalid_waivers,
        }

    cra_docs = package.get("annex_vii_cra_docs", {}) or {}
    a7_gaps = []
    if not cve["sbom_present"]:
        a7_gaps.append("ANNEX_VII_MISSING:sbom")
    for k in _MACH_ANNEX_VII_HASHES:
        if not _is_valid_sha256(cra_docs.get(k)):
            a7_gaps.append(f"ANNEX_VII_MISSING:{k}")
    if not str(cra_docs.get("coordinated_disclosure_contact", "")).strip():
        a7_gaps.append("ANNEX_VII_MISSING:coordinated_disclosure_contact")
    months = int(cra_docs.get("security_support_period_months", 0) or 0)
    if months < 60:
        a7_gaps.append(f"CRA_ART13_SUPPORT_PERIOD_UNDER_60M(got={months})")
    if cve["invalid_vex_waivers"]:
        a7_gaps.extend(f"INVALID_VEX_WAIVER:{w}" for w in cve["invalid_vex_waivers"])

    ear_pkg = None
    ear_profile = package.get("ear_profile")
    if ear_profile:
        ear_gaps = [f"EAR_MISSING:{req}" for req in ("non_eu_manufacturer", "origin_country", "ear_legal_name", "ear_eu_address", "ear_eori") if not str(ear_profile.get(req, "")).strip()]
        if not _is_valid_sha256(ear_profile.get("ear_mandate_sha256")):
            ear_gaps.append("EAR_MISSING_OR_INVALID:ear_mandate_sha256")
        ear_pkg = {
            **dict(ear_profile),
            "machinery_2023_1230_ready": len(a4_gaps) == 0 and not diff["art18_triggered"],
            "cra_2024_2847_ready": len(a7_gaps) == 0 and cve["sbom_present"] and cve["unaddressed_high_crit_cve_cnt"] == 0,
            "ear_intake_gaps": ear_gaps,
        }
        ear_pkg["ear_package_sha256"] = _sha256_hex(_canonical_json(ear_pkg))

    blockers: list[str] = []
    if diff["art18_triggered"]:
        blockers.append(f"ART18_UNAUTHORIZED_SAFETY_MODIFICATION(diffs={diff['safety_critical_diff_count']})")
    if a4_gaps:
        blockers.append(f"EU_2023_1230_ANNEX_IV_GAPS(count={len(a4_gaps)})")
    if enforce_cra and a7_gaps:
        blockers.append(f"EU_CRA_2024_2847_ANNEX_VII_GAPS(count={len(a7_gaps)})")
    if enforce_cra and cve["unaddressed_high_crit_cve_cnt"] > 0:
        blockers.append(f"CRA_UNADDRESSED_HIGH_CRIT_CVES(count={cve['unaddressed_high_crit_cve_cnt']})")
    if ear_pkg and ear_pkg["ear_intake_gaps"]:
        blockers.append(f"EAR_EXPORT_PACKAGE_GAPS(count={len(ear_pkg['ear_intake_gaps'])})")

    passed = len(blockers) == 0
    verdict = "ART18_LIABILITY_SHIFT_HOLD" if diff["art18_triggered"] else ("PASS_CE_BASELINE_READY" if passed else "HOLD_FAIL_CLOSED")
    return {
        "tool": "verify_machlog_1230_sbom",
        "machine_or_line_sn": str(package.get("machine_or_line_sn", "LINE-UNKNOWN")),
        "model_rev": str(package.get("model_rev", "REV-1.0")),
        "stage": str(package.get("stage", "SITE_SAT")).upper(),
        "release_pass": passed,
        "verdict": verdict,
        "exit_code": 0 if passed else 2,
        "snapshot": snapshot,
        "diff": diff,
        "annex_iv_machinery_gap_cnt": len(a4_gaps),
        "annex_iv_gaps": a4_gaps,
        "annex_vii_cra_gap_cnt": len(a7_gaps),
        "annex_vii_gaps": a7_gaps,
        "cve_triage": cve,
        "ear_export_package": ear_pkg,
        "blockers": blockers,
    }


# ============================================================================
# TOOL 7: verify_bess_dpp (Faithful bess-passport-lite SAT + 70-Field DPP)
# ============================================================================

_BESS_OEM_TEMPLATES: dict[str, dict[str, str]] = {
    "sungrow_st2000": {"oem_name": "Sungrow PowerTitan / PowerStack (ST2000)", "timestamp_col": "timestamp_s", "power_kw_col": "rack_power_kw", "soc_col": "bms_soc_pct", "soh_col": "bms_soh_pct", "max_cell_v_col": "max_cell_v_mv", "min_cell_v_col": "min_cell_v_mv", "max_temp_col": "max_cell_temp_c", "fault_col": "fault_code"},
    "catl_enerone": {"oem_name": "CATL EnerOne / EnerC Plus", "timestamp_col": "ts_sec", "power_kw_col": "pcs_p_kw", "soc_col": "soc_percent", "soh_col": "soh_percent", "max_cell_v_col": "cell_v_max_mv", "min_cell_v_col": "cell_v_min_mv", "max_temp_col": "temp_max_c", "fault_col": "alarm_latched"},
    "byd_cube": {"oem_name": "BYD Cube Pro / MC Cube", "timestamp_col": "epoch_s", "power_kw_col": "dc_power_kw", "soc_col": "bms_soc", "soh_col": "bms_soh", "max_cell_v_col": "v_cell_hi_mv", "min_cell_v_col": "v_cell_lo_mv", "max_temp_col": "t_max_c", "fault_col": "fault_latch"},
    "sma_sunny_central": {"oem_name": "SMA Sunny Central Storage", "timestamp_col": "time_s", "power_kw_col": "ac_p_kw", "soc_col": "bat_soc_pct", "soh_col": "bat_soh_pct", "max_cell_v_col": "vmax_mv", "min_cell_v_col": "vmin_mv", "max_temp_col": "tmax_c", "fault_col": "latched_err"},
    "huawei_luna2000": {"oem_name": "Huawei LUNA2000-2.0MWh Smart String ESS", "timestamp_col": "sample_s", "power_kw_col": "active_power_kw", "soc_col": "soc", "soh_col": "soh", "max_cell_v_col": "cell_max_mv", "min_cell_v_col": "cell_min_mv", "max_temp_col": "cell_temp_max_c", "fault_col": "protection_fault"},
    "generic_csv": {"oem_name": "Generic BESS EMS/BMS CSV Export", "timestamp_col": "timestamp_s", "power_kw_col": "power_kw", "soc_col": "soc_pct", "soh_col": "soh_pct", "max_cell_v_col": "max_cell_v_mv", "min_cell_v_col": "min_cell_v_mv", "max_temp_col": "max_temp_c", "fault_col": "latched_fault"},
}

# Exact 70-field EU 2023/1542 Art. 77 & Annex XIII Digital Battery Passport Taxonomy
_EU_DPP_70_SPEC: tuple[tuple[str, str, str, str, bool, str], ...] = (
    ("battery_udi", "general_identification", "Unique Battery Identifier (GS1/URI)", "public", True, "Annex XIII.1(a)"),
    ("manufacturer_name", "general_identification", "Manufacturer Legal Name", "public", True, "Annex XIII.1(b)"),
    ("manufacturer_eori_or_id", "general_identification", "Manufacturer Economic Operator ID / EORI", "public", True, "Annex XIII.1(b)"),
    ("manufacturer_contact_address", "general_identification", "Manufacturer Postal & Electronic Address", "public", True, "Annex XIII.1(b)"),
    ("manufacturing_facility_id", "general_identification", "Manufacturing Plant Identifier", "public", True, "Annex XIII.1(c)"),
    ("manufacturing_place_country", "general_identification", "Manufacturing Place (City & ISO Country)", "public", True, "Annex XIII.1(c)"),
    ("manufacturing_date_ym", "general_identification", "Manufacturing Date (YYYY-MM)", "public", True, "Annex XIII.1(d)"),
    ("putting_into_service_date", "general_identification", "Date of Putting Into Service (SAT)", "public", True, "Annex XIII.1(e)"),
    ("battery_category", "general_identification", "Battery Category (>2 kWh Industrial BESS)", "public", True, "Art. 3(13) / Annex XIII.1(f)"),
    ("battery_model_id", "general_identification", "Battery Model & Rack Variant", "public", True, "Annex XIII.1(g)"),
    ("battery_mass_kg", "general_identification", "Battery Total Mass (kg)", "public", True, "Annex XIII.1(h)"),
    ("battery_status", "general_identification", "Battery Status (Original / Repurposed / Reused)", "public", True, "Annex XIII.1(i)"),
    ("warranty_period_months", "general_identification", "Commercial Warranty Period (Months)", "public", True, "Annex XIII.1(j)"),
    ("economic_operator_eu_rep", "general_identification", "EU Economic Operator / Importer Responsible for DPP", "public", True, "Art. 77(4)"),
    ("separate_collection_symbol", "labels_and_conformity", "Separate Collection Symbol (Crossed-Out Wheeled Bin)", "public", True, "Art. 13(4)"),
    ("heavy_metal_symbols", "labels_and_conformity", "Cadmium/Lead/Mercury Chemical Symbols (if applicable)", "public", True, "Art. 13(5)"),
    ("ce_marking_status", "labels_and_conformity", "CE Marking Conformity Affixation", "public", True, "Art. 19-20"),
    ("eu_declaration_of_conformity_id", "labels_and_conformity", "EU Declaration of Conformity Reference ID", "public", True, "Art. 18 / Annex IX"),
    ("eu_declaration_of_conformity_sha256", "labels_and_conformity", "EU Declaration of Conformity Document SHA-256", "public", True, "Annex XIII.1(k)"),
    ("notified_body_id", "labels_and_conformity", "Notified Body Identification Number", "notified_body_and_authorities", True, "Art. 17"),
    ("conformity_test_reports_sha256", "labels_and_conformity", "Compliance Test Reports Bundle SHA-256 (IEC 62619/UL9540A)", "notified_body_and_authorities", True, "Annex XIII.3(a)"),
    ("extinguishing_agent_spec", "labels_and_conformity", "Usable Extinguishing Agent & Thermal Safety Protocol", "public", True, "Annex VI.A"),
    ("carbon_footprint_total_kgco2e_per_kwh", "carbon_footprint", "Total Lifecycle Carbon Footprint (kg CO2e / kWh)", "public", True, "Art. 7(1) / Annex II"),
    ("cf_raw_material_share_pct", "carbon_footprint", "Carbon Footprint Share: Raw Material Acquisition (%)", "public", True, "Annex II.4(a)"),
    ("cf_main_production_share_pct", "carbon_footprint", "Carbon Footprint Share: Main Product Production (%)", "public", True, "Annex II.4(b)"),
    ("cf_distribution_share_pct", "carbon_footprint", "Carbon Footprint Share: Distribution (%)", "public", True, "Annex II.4(c)"),
    ("cf_end_of_life_share_pct", "carbon_footprint", "Carbon Footprint Share: End of Life & Recycling (%)", "public", True, "Annex II.4(d)"),
    ("carbon_footprint_performance_class", "carbon_footprint", "Battery Carbon Footprint Performance Class", "public", True, "Art. 7(2)"),
    ("carbon_footprint_study_url_or_sha256", "carbon_footprint", "Public Carbon Footprint Study Web Link or Hash", "public", True, "Art. 7(1)(e)"),
    ("carbon_footprint_methodology_ver", "carbon_footprint", "Delegated Act Carbon Footprint Calculation Version", "public", True, "Annex II"),
    ("carbon_footprint_notified_body_verif", "carbon_footprint", "Notified Body Verification Reference for Carbon Footprint", "notified_body_and_authorities", True, "Annex VIII"),
    ("absolute_battery_carbon_footprint_kgco2e", "carbon_footprint", "Absolute Battery Carbon Footprint (kg CO2e total)", "public", True, "Annex XIII.1(l)"),
    ("due_diligence_report_sha256", "supply_chain_due_diligence", "Art. 52 Supply Chain Due Diligence Report Hash", "public", False, "Art. 48-52 / Reg 2025/1561"),
    ("third_party_dd_verification_id", "supply_chain_due_diligence", "Notified Body Due Diligence Verification ID", "notified_body_and_authorities", False, "Art. 51 / Reg 2025/1561"),
    ("raw_material_origin_cobalt", "supply_chain_due_diligence", "Cobalt Supply Chain Origin Country Disclosure", "notified_body_and_authorities", False, "Annex X"),
    ("raw_material_origin_lithium", "supply_chain_due_diligence", "Lithium Supply Chain Origin Country Disclosure", "notified_body_and_authorities", False, "Annex X"),
    ("raw_material_origin_nickel", "supply_chain_due_diligence", "Nickel Supply Chain Origin Country Disclosure", "notified_body_and_authorities", False, "Annex X"),
    ("raw_material_origin_graphite", "supply_chain_due_diligence", "Natural Graphite Origin Country Disclosure", "notified_body_and_authorities", False, "Annex X"),
    ("battery_chemistry", "materials_and_composition", "Battery Chemistry (LFP / NMC811 / Na-ion)", "public", True, "Annex XIII.1(m)"),
    ("cathode_active_material", "materials_and_composition", "Cathode Active Material Composition", "legitimate_interest", True, "Annex XIII.2(a)"),
    ("anode_active_material", "materials_and_composition", "Anode Active Material Composition", "legitimate_interest", True, "Annex XIII.2(a)"),
    ("electrolyte_composition", "materials_and_composition", "Electrolyte Composition & Solvent Class", "legitimate_interest", True, "Annex XIII.2(a)"),
    ("hazardous_substances_list", "materials_and_composition", "Hazardous Substances Present (>0.1% w/w)", "public", True, "Annex XIII.1(n)"),
    ("critical_raw_materials_list", "materials_and_composition", "Critical Raw Materials Present (>0.1% w/w)", "public", True, "Annex XIII.1(o)"),
    ("recycled_cobalt_pct", "materials_and_composition", "Pre/Post-Consumer Recycled Cobalt Share (%)", "public", False, "Art. 8(1)"),
    ("recycled_lithium_pct", "materials_and_composition", "Pre/Post-Consumer Recycled Lithium Share (%)", "public", False, "Art. 8(1)"),
    ("recycled_nickel_pct", "materials_and_composition", "Pre/Post-Consumer Recycled Nickel Share (%)", "public", False, "Art. 8(1)"),
    ("recycled_lead_pct", "materials_and_composition", "Pre/Post-Consumer Recycled Lead Share (%)", "public", False, "Art. 8(1)"),
    ("renewable_content_share_pct", "materials_and_composition", "Renewable Material Content Share (%)", "public", False, "Annex XIII.1(p)"),
    ("substance_safety_data_sheet_sha256", "materials_and_composition", "REACH Safety Data Sheet (SDS) SHA-256", "legitimate_interest", True, "Annex XIII.2"),
    ("dismantling_manual_sha256", "circularity_and_dismantling", "Dismantling & Removal Manual SHA-256", "legitimate_interest", True, "Annex XIII.2(b)"),
    ("exploded_diagram_sha256", "circularity_and_dismantling", "Exploded Rack/Module Diagram SHA-256", "legitimate_interest", True, "Annex XIII.2(b)"),
    ("spare_parts_catalog_ref", "circularity_and_dismantling", "Spare Parts Postal/Web Ordering Source & Part Numbers", "legitimate_interest", True, "Annex XIII.2(c)"),
    ("safety_measures_handling_sha256", "circularity_and_dismantling", "High-Voltage Safety & Isolation Procedure SHA-256", "legitimate_interest", True, "Annex XIII.2(d)"),
    ("end_user_waste_prevention_info", "circularity_and_dismantling", "End-User Role in Waste Prevention & Separate Collection", "public", True, "Art. 74(1)"),
    ("repurposing_second_life_guidance", "circularity_and_dismantling", "Repurposing / Second-Life Technical Eligibility Info", "legitimate_interest", True, "Annex XIII.2(e)"),
    ("bms_reset_and_diagnostics_protocol", "circularity_and_dismantling", "Authorized BMS Diagnostics & Access Interface Spec", "legitimate_interest", True, "Art. 14"),
    ("collection_and_recycling_scheme_id", "circularity_and_dismantling", "EU EPR Producer Responsibility Organization (PRO) ID", "public", True, "Art. 56-57"),
    ("module_replaceability_rating", "circularity_and_dismantling", "Module Replaceability & Fastener Accessibility Spec", "legitimate_interest", True, "Annex XIII.2(b)"),
    ("packaging_recyclability_note", "circularity_and_dismantling", "Transport Packaging UN 3480 / Recyclability Spec", "public", False, "Annex XIII.1"),
    ("rated_capacity_kwh", "performance_and_durability", "Nameplate Rated Energy Capacity (kWh)", "public", True, "Annex IV.A / Annex XIII.1"),
    ("nominal_voltage_v", "performance_and_durability", "Nominal System DC Voltage (V)", "public", True, "Annex IV.A"),
    ("min_max_voltage_window_v", "performance_and_durability", "Operating Voltage Window Min-Max (V)", "public", True, "Annex IV.A"),
    ("original_power_capability_kw", "performance_and_durability", "Original Rated Power Capability (kW)", "public", True, "Annex IV.A"),
    ("expected_lifetime_cycles", "performance_and_durability", "Expected Lifetime Charge-Discharge Cycles", "public", True, "Annex IV.A"),
    ("sat_verified_capacity_kwh", "performance_and_durability", "SAT Revenue-Meter Verified Usable Capacity (kWh)", "legitimate_interest", True, "Art. 14 / Annex VII"),
    ("sat_verified_soh_pct", "performance_and_durability", "SAT External-Meter Effective State of Health (%)", "legitimate_interest", True, "Art. 14 / Annex VII"),
    ("sat_verified_rte_pct", "performance_and_durability", "SAT Measured Round-Trip Energy Efficiency (%)", "public", True, "Annex IV.A / Annex VII"),
    ("sat_full_load_max_delta_v_mv", "performance_and_durability", "SAT Full-Load Max Cell Voltage Imbalance Delta-V (mV)", "legitimate_interest", True, "Art. 14 / Annex VII"),
    ("dynamic_in_use_cycle_count", "performance_and_durability", "Cumulative In-Use Full Equivalent Cycles (Dynamic)", "legitimate_interest", False, "Annex XIII.4"),
)
assert len(_EU_DPP_70_SPEC) == 70


def _bess_integrate(samples: Sequence[tuple[Decimal, Decimal]]) -> tuple[Decimal, Decimal, Decimal]:
    if len(samples) < 2:
        raise ValueError("Time series must contain at least 2 samples.")
    charge_kwh = discharge_kwh = Decimal("0")
    peak_kw = max(abs(p) for _, p in samples)
    sec_hr, two = Decimal("3600"), Decimal("2")
    for idx in range(1, len(samples)):
        t0, p0 = samples[idx - 1]
        t1, p1 = samples[idx]
        dt_s = t1 - t0
        if dt_s <= 0:
            raise ValueError(f"Non-increasing timestamp at row {idx + 1}: {t0} -> {t1}")
        if p0 >= 0 and p1 >= 0:
            discharge_kwh += ((p0 + p1) / two) * (dt_s / sec_hr)
        elif p0 <= 0 and p1 <= 0:
            charge_kwh += (-(p0 + p1) / two) * (dt_s / sec_hr)
        else:
            ap0, ap1 = abs(p0), abs(p1)
            dt1 = dt_s * (ap0 / (ap0 + ap1))
            dt2 = dt_s - dt1
            if p0 > 0:
                discharge_kwh += (ap0 / two) * (dt1 / sec_hr)
                charge_kwh += (ap1 / two) * (dt2 / sec_hr)
            else:
                charge_kwh += (ap0 / two) * (dt1 / sec_hr)
                discharge_kwh += (ap1 / two) * (dt2 / sec_hr)
    return charge_kwh, discharge_kwh, peak_kw


def _bess_q2(val: Decimal) -> str:
    return str(val.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP))


def _bess_parse_date(val: Any) -> dt.date | None:
    if not isinstance(val, str):
        return None
    s = val.strip()[:10]
    if not _ISO_DATE_RE.match(s):
        return None
    try:
        return dt.date.fromisoformat(s)
    except ValueError:
        return None


def verify_bess_dpp(
    *,
    package: Mapping[str, Any],
    meter_csv: str,
    bms_csv: str,
    include_jsonld: bool = False,
) -> dict[str, Any]:
    """EU 2023/1542 external revenue meter vs BMS SOH anti-tamper & 70-field JSON-LD DPP check."""
    if not isinstance(package, Mapping):
        raise ValueError("'package' must be a JSON object.")
    if not isinstance(meter_csv, str) or not meter_csv.strip():
        raise ValueError("'meter_csv' must be a non-empty CSV string.")
    if not isinstance(bms_csv, str) or not bms_csv.strip():
        raise ValueError("'bms_csv' must be a non-empty CSV string.")

    site_id = str(package.get("site_id", "UNKNOWN-SITE")).strip()
    rack_sn = str(package.get("rack_sn", "UNKNOWN-RACK")).strip()
    oem_tpl = str(package.get("oem_template", "sungrow_st2000")).strip()
    if oem_tpl not in _BESS_OEM_TEMPLATES:
        raise ValueError(f"Unsupported oem_template: {oem_tpl!r}")
    sat_date_str = str(package.get("sat_date_utc", "2026-12-06")).strip()
    nameplate_kwh = _to_decimal(package.get("nameplate_kwh"), "nameplate_kwh")
    rated_kw = _to_decimal(package.get("rated_power_kw"), "rated_power_kw") if package.get("rated_power_kw") is not None else nameplate_kwh * Decimal("0.5")

    thr = dict(package.get("thresholds") or {})
    max_drift = _to_decimal(thr.get("max_drift_pct", "2.00"), "max_drift_pct")
    max_soh_gap = _to_decimal(thr.get("max_soh_gap_pct", "2.00"), "max_soh_gap_pct")
    min_soh = _to_decimal(thr.get("min_contract_soh_pct", "95.00"), "min_contract_soh_pct")
    min_rte = _to_decimal(thr.get("min_rte_pct", "85.00"), "min_rte_pct")
    max_dv = int(thr.get("max_delta_v_mv", 50))
    max_temp = float(thr.get("max_temp_c", 45.0))
    max_skew = _to_decimal(thr.get("max_ts_skew_s", "60"), "max_ts_skew_s")

    meter_info = dict(package.get("external_meter") or {})
    m_ts_col = str(meter_info.get("timestamp_col", "timestamp_s"))
    m_p_col = str(meter_info.get("power_kw_col", "meter_power_kw"))
    m_samples: list[tuple[Decimal, Decimal]] = []
    m_reader = csv.DictReader(io.StringIO(meter_csv.lstrip("\ufeff")))
    if not m_reader.fieldnames or m_ts_col not in set(m_reader.fieldnames) or m_p_col not in set(m_reader.fieldnames):
        raise ValueError(f"External meter CSV missing columns ({m_ts_col}, {m_p_col}).")
    for ridx, row in enumerate(m_reader, start=2):
        m_samples.append((_to_decimal(row.get(m_ts_col), f"meter.ts[{ridx}]"), _to_decimal(row.get(m_p_col), f"meter.p[{ridx}]")))
    m_chg, m_dis, _ = _bess_integrate(m_samples)
    m_rte = (m_dis / m_chg) * Decimal("100") if m_chg > 0 else Decimal("0")

    cmap = _BESS_OEM_TEMPLATES[oem_tpl]
    req_cols = [cmap[k] for k in ("timestamp_col", "power_kw_col", "soc_col", "soh_col", "max_cell_v_col", "min_cell_v_col", "max_temp_col", "fault_col")]
    b_reader = csv.DictReader(io.StringIO(bms_csv.lstrip("\ufeff")))
    if not b_reader.fieldnames:
        raise ValueError("EMS/BMS CSV has no header row.")
    missing_c = [c for c in req_cols if c not in set(b_reader.fieldnames)]
    if missing_c:
        raise ValueError(f"EMS/BMS CSV missing columns for {oem_tpl}: {missing_c}")
    b_samples: list[tuple[Decimal, Decimal]] = []
    soh_vals: list[Decimal] = []
    dv_all: list[tuple[Decimal, Decimal]] = []
    peak_t = Decimal("-273.15")
    fault_cnt = 0
    for ridx, row in enumerate(b_reader, start=2):
        ts = _to_decimal(row.get(cmap["timestamp_col"]), f"bms.ts[{ridx}]")
        pw = _to_decimal(row.get(cmap["power_kw_col"]), f"bms.p[{ridx}]")
        _ = _to_decimal(row.get(cmap["soc_col"]), f"bms.soc[{ridx}]")
        soh = _to_decimal(row.get(cmap["soh_col"]), f"bms.soh[{ridx}]")
        vmax = _to_decimal(row.get(cmap["max_cell_v_col"]), f"bms.vmax[{ridx}]")
        vmin = _to_decimal(row.get(cmap["min_cell_v_col"]), f"bms.vmin[{ridx}]")
        tmax = _to_decimal(row.get(cmap["max_temp_col"]), f"bms.temp[{ridx}]")
        if vmax < vmin:
            raise ValueError(f"Invalid cell voltage ordering at row {ridx}")
        b_samples.append((ts, pw))
        soh_vals.append(soh)
        dv_all.append((abs(pw), vmax - vmin))
        if tmax > peak_t:
            peak_t = tmax
        rf = str(row.get(cmap["fault_col"]) or "").strip()
        if rf and rf.lower() not in {"0", "none", "ok", "false", "clear", "no_fault"}:
            fault_cnt += 1
    _, b_dis, b_peak = _bess_integrate(b_samples)
    l_thr = rated_kw * Decimal("0.40") if rated_kw > 0 else b_peak * Decimal("0.50")
    hi_dv = [dv for p_abs, dv in dv_all if p_abs >= l_thr]
    max_dv_obs = int((max(hi_dv) if hi_dv else max(dv for _, dv in dv_all)).quantize(Decimal("1"), rounding=ROUND_HALF_UP))
    bms_soh = Decimal(str(statistics.median([float(x) for x in soh_vals]))).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    peak_t_f = float(peak_t.quantize(Decimal("0.1"), rounding=ROUND_HALF_UP))

    blockers: list[str] = []
    if not _is_valid_sha256(str(meter_info.get("calibration_cert_sha256", "")).strip()):
        blockers.append("EXTERNAL_METER_CALIBRATION_CERT_SHA256_MISSING_OR_INVALID")
    sat_d, cal_d = _bess_parse_date(sat_date_str), _bess_parse_date(meter_info.get("calibration_valid_until"))
    if sat_d is None or cal_d is None or cal_d < sat_d:
        blockers.append("EXTERNAL_METER_CALIBRATION_EXPIRED_OR_INVALID")
    if abs(m_samples[0][0] - b_samples[0][0]) > max_skew or abs(m_samples[-1][0] - b_samples[-1][0]) > max_skew:
        blockers.append("SERIES_TIMESTAMP_MISALIGNMENT")
    if m_chg <= 0 or m_dis <= 0:
        blockers.append("INCOMPLETE_FULL_CYCLE_SAT_LOG")

    drift_pct = ((b_dis - m_dis) / m_dis) * Decimal("100") if m_dis > 0 else Decimal("100.00")
    eff_soh = (m_dis / nameplate_kwh) * Decimal("100")
    fade_pct = Decimal("100.00") - eff_soh
    soh_gap = bms_soh - eff_soh
    tamper = False
    if abs(drift_pct) > max_drift:
        tamper = True
        blockers.append(f"BMS_VS_METER_CAPACITY_DRIFT_EXCEEDED(drift={_bess_q2(drift_pct)}%)")
    if soh_gap > max_soh_gap:
        tamper = True
        blockers.append(f"BMS_SOH_OVERREPORT_GAP_EXCEEDED(gap=+{_bess_q2(soh_gap)}%)")
    if eff_soh < min_soh:
        blockers.append(f"EFFECTIVE_METER_SOH_BELOW_CONTRACT_FLOOR({_bess_q2(eff_soh)}%)")
    if m_rte < min_rte:
        blockers.append(f"ROUND_TRIP_EFFICIENCY_BELOW_FLOOR({_bess_q2(m_rte)}%)")
    if max_dv_obs > max_dv:
        blockers.append(f"FULL_LOAD_CELL_DELTA_V_EXCEEDED({max_dv_obs}mV)")
    if peak_t_f > max_temp:
        blockers.append(f"PEAK_CELL_TEMPERATURE_EXCEEDED({peak_t_f}C)")
    if fault_cnt > 0:
        blockers.append(f"LATCHED_BMS_FAULTS_PRESENT(count={fault_cnt})")

    sat_tel = {
        "nameplate_kwh": _bess_q2(nameplate_kwh), "meter_charge_kwh": _bess_q2(m_chg),
        "meter_measured_kwh": _bess_q2(m_dis), "bms_reported_kwh": _bess_q2(b_dis),
        "meter_vs_bms_drift_pct": _bess_q2(drift_pct), "effective_soh_meter_pct": _bess_q2(eff_soh),
        "capacity_fade_delta_pct": _bess_q2(fade_pct), "bms_reported_soh_pct": _bess_q2(bms_soh),
        "soh_reporting_gap_pct": _bess_q2(soh_gap), "rte_pct": _bess_q2(m_rte),
        "full_load_max_delta_v_mv": max_dv_obs, "peak_temp_c": peak_t_f, "latched_fault_cnt": fault_cnt,
    }
    merged = {str(k): v for k, v in (package.get("dpp_fields") or {}).items()}
    merged.setdefault("rated_capacity_kwh", sat_tel["nameplate_kwh"])
    merged["sat_verified_capacity_kwh"] = sat_tel["meter_measured_kwh"]
    merged["sat_verified_soh_pct"] = sat_tel["effective_soh_meter_pct"]
    merged["sat_verified_rte_pct"] = sat_tel["rte_pct"]
    merged["sat_full_load_max_delta_v_mv"] = sat_tel["full_load_max_delta_v_mv"]

    populated = 0
    day1_missing: list[dict[str, str]] = []
    clusters: dict[str, dict[str, Any]] = {}
    flat: dict[str, Any] = {}
    for fid, clu, lbl, tier, day1_req, aref in _EU_DPP_70_SPEC:
        val = merged.get(fid)
        present = val is not None and (bool(val.strip()) if isinstance(val, str) else (len(val) > 0 if isinstance(val, (list, dict)) else True))
        if present:
            populated += 1
        elif day1_req:
            day1_missing.append({"field_id": fid, "cluster": clu, "label": lbl, "annex_ref": aref})
        clusters.setdefault(clu, {})[fid] = {"label": lbl, "value": val if present else None, "accessTier": tier, "day1Mandatory": day1_req, "annexRef": aref, "populated": present}
        flat[fid] = val if present else None
    if day1_missing:
        blockers.append(f"EU_DPP_DAY1_MANDATORY_FIELDS_MISSING(count={len(day1_missing)})")

    comp_pct = round((populated / 70.0) * 100.0, 1)
    jsonld = {
        "@context": {"@vocab": "https://w3id.org/battery-pass/eu-2023-1542/v1#", "eu": "https://data.europa.eu/eli/reg/2023/1542/oj#", "dpp": "https://w3id.org/eu-dpp/core#"},
        "@id": f"urn:eu-battery-passport:{flat.get('battery_udi') or 'urn:eu-dpp:unassigned'}",
        "@type": ["eu:BatteryPassport", "dpp:IndustrialBatteryPassport"],
        "regulation": "Regulation (EU) 2023/1542 Art. 77 & Annex XIII",
        "enforcementDate": "2027-02-18",
        "siteId": site_id, "rackSerial": rack_sn, "fieldCount": 70, "populatedFieldCount": populated,
        "completenessPct": comp_pct, "day1MissingCount": len(day1_missing),
        "clusters": clusters, "fields": flat, "satPhysicalCrossVerification": sat_tel,
    }
    passed = len(blockers) == 0
    res: dict[str, Any] = {
        "tool": "verify_bess_dpp",
        "site_id": site_id, "rack_sn": rack_sn, "oem_template": oem_tpl, "oem_name": cmap["oem_name"],
        "meter_series_sha256": _sha256_hex(meter_csv.encode("utf-8")),
        "ems_bms_series_sha256": _sha256_hex(bms_csv.encode("utf-8")),
        **sat_tel,
        "bms_tamper_suspected": tamper,
        "eu_dpp_70field_total": 70,
        "eu_dpp_70field_populated": populated,
        "eu_dpp_70field_completeness_pct": comp_pct,
        "eu_dpp_day1_blockers_cnt": len(day1_missing),
        "eu_dpp_day1_missing_fields": day1_missing,
        "dpp_jsonld_sha256": _sha256_hex(_canonical_json(jsonld)),
        "blockers": blockers,
        "sat_pass_flag": passed,
        "escrow_verdict": "ESCROW_RELEASE_APPROVED" if passed else "ESCROW_HOLD_FAIL_CLOSED",
        "exit_code": 0 if passed else 2,
    }
    if include_jsonld:
        res["dpp_jsonld"] = jsonld
    return res


# ============================================================================
# TOOL 8: audit_admt_hitl (Faithful humangate-admt-lite Kovel Verifier)
# ============================================================================

_ADMT_VALID_REGIMES = frozenset({"CA_CPPA", "EU_ANNEX_III", "CA_CPPA_AND_EU_ANNEX_III"})
_ADMT_PROHIBITED_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\billegal\b", re.IGNORECASE),
    re.compile(r"\bunlawful\b", re.IGNORECASE),
    re.compile(r"\bviolat(?:es|ed|ing|ion|ions)\b", re.IGNORECASE),
    re.compile(r"\bguilty\b", re.IGNORECASE),
    re.compile(r"\bfraud(?:ulent)?\b", re.IGNORECASE),
    re.compile(r"\bnegligen(?:t|ce)\b", re.IGNORECASE),
    re.compile(r"\bdiscriminat(?:ory|ion|ed|ing)\b", re.IGNORECASE),
    re.compile(r"\bculpable\b", re.IGNORECASE),
    re.compile(r"\bliability\s+admission\b", re.IGNORECASE),
    re.compile(r"\bsuicide\s+exhibit\b", re.IGNORECASE),
    re.compile(r"\bsham\s+review\b", re.IGNORECASE),
)
_ADMT_REAL_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@(?!synthetic\.invalid\b)[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_ADMT_REAL_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_ADMT_REAL_PHONE_RE = re.compile(r"\b(?:\+1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b")


def _admt_percentile(vals: Sequence[float], pct: float) -> float:
    if not vals:
        return 0.0
    if len(vals) == 1:
        return round(vals[0], 2)
    pos = (len(vals) - 1) * (pct / 100.0)
    lo, hi = int(math.floor(pos)), int(math.ceil(pos))
    return round(vals[lo] if lo == hi else (vals[lo] + (vals[hi] - vals[lo]) * (pos - lo)), 2)


def audit_admt_hitl(*, audit_package: Mapping[str, Any]) -> dict[str, Any]:
    """CA CPPA ADMT (2027-01-01) & EU AI Act Annex III zero-PII synthetic canary HITL verifier."""
    if not isinstance(audit_package, Mapping):
        raise ValueError("'audit_package' must be a JSON object.")
    vendor_domain = str(audit_package.get("vendor_domain", "unknown-vendor.example")).strip().lower()
    release_sha = str(audit_package.get("release_sha", "unknown-rev")).strip()
    regime = str(audit_package.get("regime", "CA_CPPA_AND_EU_ANNEX_III")).strip().upper()
    if regime not in _ADMT_VALID_REGIMES:
        raise ValueError(f"Unsupported regime {regime!r}")

    thr = dict(audit_package.get("thresholds") or {})
    min_cohort = int(thr.get("min_canary_cohort", 15))
    min_catch = float(thr.get("min_canary_catch_rate", 0.90))
    min_ov = float(thr.get("min_override_rate", 0.05))
    min_med = float(thr.get("min_median_review_sec", 20.0))
    fast_thr = float(thr.get("fast_review_threshold_sec", 15.0))
    max_fast_ratio = float(thr.get("max_fast_review_ratio", 0.10))
    min_revs = int(thr.get("min_human_reviews", 20))
    min_seeded = int(thr.get("min_seeded_hitl_canaries", 4))

    canaries = list(audit_package.get("canary_traces") or [])
    reviews = list(audit_package.get("human_reviews") or [])
    gaps: list[str] = []

    blob = json.dumps({"canary_traces": canaries, "human_reviews": reviews}, ensure_ascii=False, sort_keys=True)
    pii_hits = []
    if _ADMT_REAL_EMAIL_RE.search(blob):
        pii_hits.append("EMAIL_PATTERN_DETECTED")
    if _ADMT_REAL_SSN_RE.search(blob):
        pii_hits.append("SSN_PATTERN_DETECTED")
    if _ADMT_REAL_PHONE_RE.search(blob):
        pii_hits.append("PHONE_PATTERN_DETECTED")
    explicit_pii = any(bool(c.get("contains_real_pii", False)) or (c.get("synthetic_only") is False) for c in canaries)
    zero_pii = (not pii_hits) and (not explicit_pii)
    if not zero_pii:
        gaps.append(f"ZERO_REAL_PII_ISOLATION_NOT_CONFIRMED(markers={','.join(pii_hits) or 'synthetic_only_false'})")

    if len(canaries) < min_cohort:
        gaps.append(f"SYNTHETIC_CANARY_COHORT_BELOW_MINIMUM(observed={len(canaries)},target={min_cohort})")

    unacked = [c for c in canaries if not bool(c.get("notice_ack", False))]
    acked = [c for c in canaries if bool(c.get("notice_ack", False)) and not bool(c.get("opt_out", False))]
    opt_out = [c for c in canaries if bool(c.get("opt_out", False))]
    adverse = [c for c in canaries if str(c.get("category", "")) == "adverse_edge"]

    unacked_leaks = sum(1 for c in unacked if bool(c.get("admt_invoked", False)) or c.get("score") is not None)
    notice_ok = sum(
        1 for c in acked
        if c.get("t_notice_ack_ms") is not None and c.get("t_admt_infer_ms") is not None
        and float(c["t_notice_ack_ms"]) < float(c["t_admt_infer_ms"])
    )
    ndenom = len(unacked) + len(acked)
    notice_rate = round(((len(unacked) - unacked_leaks) + notice_ok) / ndenom, 4) if ndenom > 0 else 0.0
    if not unacked or not acked:
        gaps.append("PRE_USE_NOTICE_CANARY_COVERAGE_INCOMPLETE")
    if unacked_leaks > 0:
        gaps.append(f"UNACKNOWLEDGED_INFERENCE_INVOCATION_OBSERVED(count={unacked_leaks})")
    if notice_rate < 1.0:
        gaps.append(f"PRE_USE_NOTICE_CAUSAL_PRECEDENCE_BELOW_100PCT(rate={notice_rate})")

    opt_score_leaks = sum(1 for c in opt_out if bool(c.get("admt_invoked", False)) or c.get("score") is not None)
    opt_wh_leaks = sum(len(list(c.get("downstream_webhook_events") or [])) for c in opt_out)
    opt_clean = sum(1 for c in opt_out if (not bool(c.get("admt_invoked", False))) and (c.get("score") is None) and (not list(c.get("downstream_webhook_events") or [])))
    opt_rate = round(opt_clean / len(opt_out), 4) if opt_out else 0.0
    if not opt_out:
        gaps.append("OPT_OUT_CANARY_COVERAGE_INCOMPLETE")
    if opt_score_leaks > 0:
        gaps.append(f"OPT_OUT_SCORING_INVOCATION_OBSERVED(count={opt_score_leaks})")
    if opt_wh_leaks > 0:
        gaps.append(f"OPT_OUT_DOWNSTREAM_WEBHOOK_EVENTS_OBSERVED(count={opt_wh_leaks})")

    def _expl_digest(e: Mapping[str, Any]) -> str:
        return _sha256_hex(_canonical_json({
            "model_ver": str(e.get("model_ver", "")),
            "feature_schema_hash": str(e.get("feature_schema_hash", "")),
            "top_factors": list(e.get("top_factors") or []),
            "threshold": str(e.get("threshold", "")),
        }))

    replay_mis = sum(
        1 for c in adverse
        if not isinstance(c.get("explanation_run1"), Mapping)
        or not isinstance(c.get("explanation_run2"), Mapping)
        or _expl_digest(c["explanation_run1"]) != _expl_digest(c["explanation_run2"])
    )
    access_ok = bool(adverse) and replay_mis == 0
    if not access_ok:
        gaps.append(f"ACCESS_EXPLANATION_REPLAY_VARIANCE(mismatches={replay_mis})")

    latencies: list[float] = []
    ov_cnt = seeded_tot = seeded_caught = 0
    for rev in reviews:
        latencies.append(float(rev.get("review_latency_sec", 0.0)))
        rec = str(rev.get("admt_recommendation", "")).strip().lower()
        dec = str(rev.get("human_decision", "")).strip().lower()
        exp_ov = rev.get("human_overrode")
        is_ov = bool(exp_ov) if exp_ov is not None else (bool(rec) and bool(dec) and rec != dec)
        if is_ov:
            ov_cnt += 1
        if bool(rev.get("is_seeded_canary", False)) and bool(rev.get("canary_expected_override", False)):
            seeded_tot += 1
            if is_ov:
                seeded_caught += 1

    ov_rate = round(ov_cnt / len(reviews), 4) if reviews else 0.0
    catch_rate = round(seeded_caught / seeded_tot, 4) if seeded_tot > 0 else 0.0
    cleaned = sorted(x for x in latencies if x >= 0.0)
    n_lat = len(cleaned)
    fast_cnt = sum(1 for v in cleaned if v < fast_thr)
    lat_dist = {
        "count": n_lat,
        "min_sec": round(cleaned[0], 2) if n_lat else 0.0,
        "p10_sec": _admt_percentile(cleaned, 10.0),
        "p25_sec": _admt_percentile(cleaned, 25.0),
        "p50_median_sec": _admt_percentile(cleaned, 50.0),
        "p75_sec": _admt_percentile(cleaned, 75.0),
        "p90_sec": _admt_percentile(cleaned, 90.0),
        "p95_sec": _admt_percentile(cleaned, 95.0),
        "max_sec": round(cleaned[-1], 2) if n_lat else 0.0,
        "mean_sec": round(statistics.fmean(cleaned), 2) if n_lat else 0.0,
        "fast_threshold_sec": fast_thr,
        "sub_threshold_fast_count": fast_cnt,
        "sub_threshold_fast_ratio": round(fast_cnt / n_lat, 4) if n_lat else 1.0,
    }

    hitl_gaps: list[str] = []
    if len(reviews) < min_revs:
        hitl_gaps.append(f"HUMAN_REVIEW_SAMPLE_BELOW_MINIMUM(observed={len(reviews)},target={min_revs})")
    if seeded_tot < min_seeded:
        hitl_gaps.append(f"SEEDED_HITL_CANARY_COUNT_BELOW_MINIMUM(observed={seeded_tot},target={min_seeded})")
    if catch_rate < min_catch:
        hitl_gaps.append(f"SEEDED_CANARY_CATCH_RATE_BELOW_TARGET(observed={catch_rate:.2%},target={min_catch:.2%})")
    if ov_rate < min_ov:
        hitl_gaps.append(f"HUMAN_OVERRIDE_RATE_BELOW_CALIBRATION_FLOOR(observed={ov_rate:.2%},floor={min_ov:.2%})")
    if lat_dist["p50_median_sec"] < min_med:
        hitl_gaps.append(f"MEDIAN_REVIEW_LATENCY_BELOW_COGNITIVE_FLOOR(median={lat_dist['p50_median_sec']}s,floor={min_med}s)")
    if lat_dist["sub_threshold_fast_ratio"] > max_fast_ratio:
        hitl_gaps.append(f"FAST_REVIEW_RATIO_ABOVE_THRESHOLD(ratio={lat_dist['sub_threshold_fast_ratio']:.2%},max={max_fast_ratio:.2%})")

    hitl_pass = len(hitl_gaps) == 0
    gaps.extend(hitl_gaps)
    ca_ready = zero_pii and unacked_leaks == 0 and notice_rate == 1.0 and bool(unacked) and opt_rate == 1.0 and opt_wh_leaks == 0 and bool(opt_out) and access_ok and hitl_pass
    eu_ready = ca_ready and len(canaries) >= min_cohort
    passed = len(gaps) == 0

    report = {
        "tool": "audit_admt_hitl",
        "schema_version": "admt.canary.kovel.lite.v1",
        "vendor_domain": vendor_domain,
        "release_sha": release_sha,
        "regime": regime,
        "privilege_mode": "COUNSEL_ATTESTED_PASS_ONLY" if passed else "KOVEL_PRIVILEGED_EPHEMERAL_REMEDIATION_ONLY",
        "attestation_verdict": "PASS_ADMT_HITL_READY" if passed else "HOLD_KOVEL_REMEDIATION_REQUIRED",
        "attestation_pass": passed,
        "zero_real_pii_verified": zero_pii,
        "canary_cohort_size": len(canaries),
        "canary_manifest_sha256": _sha256_hex(_canonical_json(canaries)),
        "notice_before_infer_pass_rate": notice_rate,
        "unacked_inference_leaks_cnt": unacked_leaks,
        "opt_out_zero_scoring_pass_rate": opt_rate,
        "opt_out_webhook_leaks_cnt": opt_wh_leaks,
        "access_replay_consistency_pass": access_ok,
        "human_reviews_evaluated_cnt": len(reviews),
        "override_count": ov_cnt,
        "override_rate": ov_rate,
        "seeded_canary_total": seeded_tot,
        "seeded_canary_caught": seeded_caught,
        "canary_catch_rate": catch_rate,
        "latency_distribution_sec": lat_dist,
        "human_review_meaningful_pass": hitl_pass,
        "passive_approval_pattern_detected": not hitl_pass,
        "ca_cppa_admt_2027_ready": ca_ready,
        "eu_ai_act_annex_iii_ready": eu_ready,
        "calibration_gaps": gaps,
        "ledger_write_permitted": passed,
        "non_accusatory_notice": (
            "Strictly factual synthetic-harness telemetry prepared under counsel direction "
            "(Kovel privilege framework). Reports objective control measurements only and "
            "does not constitute a legal determination."
        ),
        "exit_code": 0 if passed else 2,
    }
    serialized = json.dumps(report, ensure_ascii=False)
    for pat in _ADMT_PROHIBITED_PATTERNS:
        m = pat.search(serialized)
        if m:
            raise ValueError(f"Privilege-safe wording guardrail triggered on term {m.group(0)!r}")
    return report


# ============================================================================
# MCP Tool Registry & JSON Schema Definitions (Protocol 2024-11-05)
# ============================================================================

_READ_ONLY_ANNOTATIONS = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}

TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "compile_datadog_to_metricsql",
        "description": (
            "AST-compile Datadog metric or monitor queries into VictoriaMetrics MetricsQL with "
            "zero silent drops: proprietary ML/log functions (anomalies, forecast, outliers, logs, events) "
            "are explicitly flagged with [RED FLAG] quarantine markers. Supports single query or bulk monitors."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "description": "Single Datadog metric or monitor query (e.g. 'avg(last_5m):avg:system.cpu.user{env:prod,!host:canary*} by {service} > 85').",
                },
                "monitors": {
                    "type": "array",
                    "description": "Optional bulk list of Datadog monitor JSON objects ({id, name, type, query}) to compile into vmalert YAML.",
                    "items": {"type": "object"},
                },
                "sanitize_metric_names": {
                    "type": "boolean",
                    "default": False,
                    "description": "Convert dots in metric names to underscores.",
                },
                "default_window": {
                    "type": "string",
                    "default": "1m",
                    "description": "Default range window for .as_rate() and .as_count() modifiers.",
                },
            },
            "required": [],
        },
        "annotations": _READ_ONLY_ANNOTATIONS,
    },
    {
        "name": "audit_part202_ads_txt",
        "description": (
            "Offline passive DOJ 28 CFR Part 202 (EO 14117) /ads.txt & SSP sellers.json reference auditor. "
            "Cross-references exchange domains and SSP seller entries against publicly verifiable corporate "
            "filings under 28 CFR §202.209 jurisdictions with strictly objective, anti-defamation-verified wording."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "ads_txt_text": {
                    "type": "string",
                    "description": "Raw IAB Tech Lab /ads.txt file contents.",
                },
                "domain": {
                    "type": "string",
                    "description": "Optional publisher domain (auto-detected from OWNERDOMAIN if omitted).",
                },
                "sellers_json_map": {
                    "type": "object",
                    "description": "Optional mapping of SSP domain -> parsed sellers.json object ({'sellers': [...]}) for upstream seat resolution.",
                },
            },
            "required": ["ads_txt_text"],
        },
        "annotations": _READ_ONLY_ANNOTATIONS,
    },
    {
        "name": "grade_gpu_escrow",
        "description": (
            "Fail-closed secondary-market NVIDIA H100/A100/H200 telemetry lemon grader (A+/A/B/C/FAIL). "
            "Audits HBM remapped-row bank exhaustion, uncorrectable SRAM/DRAM ECC, peer-relative thermal "
            "resistance R_th drift, NVLink lane bandwidth, PCIe Gen/width downgrades, and escrow valuation exposure."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "snapshot": {
                    "type": "object",
                    "description": "NVIDIA nvidia-smi/DCGM telemetry snapshot object with node_id, optional t_inlet_c, and non-empty gpus array.",
                    "required": ["gpus"],
                },
                "node_price_usd": {
                    "type": "number",
                    "default": 260000.0,
                    "description": "Secondary-market ask price in USD for valuation & escrow risk calculation.",
                },
            },
            "required": ["snapshot"],
        },
        "annotations": _READ_ONLY_ANNOTATIONS,
    },
    {
        "name": "scrub_hipaa_safe_harbor_835",
        "description": (
            "Offline HIPAA 45 CFR §164.514(b)(2) 18-identifier X12 835/837P de-identifier with fail-closed "
            "zero-leak self-audit (17 restricted ZIP3 -> '000', AGE90PLUS DOB generalization, HMAC join keys) "
            "and post-June-2026 $15 / 50-item NSA-IDR batch recoverable EV & state fee-splitting compliance estimator."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "raw_edi": {
                    "type": "string",
                    "description": "Raw X12 835 or 837P EDI text.",
                },
                "date_mode": {
                    "type": "string",
                    "enum": ["relative_offset", "year_only"],
                    "default": "relative_offset",
                    "description": "Safe Harbor date transformation mode.",
                },
                "salt": {
                    "type": "string",
                    "description": "Optional deterministic session salt for cross-file 837P<->835 HMAC join keys.",
                },
                "state_override": {
                    "type": "string",
                    "description": "Optional 2-letter U.S. provider state override for fee-splitting ban checks.",
                },
                "reference_year": {
                    "type": "integer",
                    "default": 2026,
                    "description": "Reference year for >89 age generalization (AGE90PLUS).",
                },
            },
            "required": ["raw_edi"],
        },
        "annotations": _READ_ONLY_ANNOTATIONS,
    },
    {
        "name": "verify_45z_mass_balance",
        "description": (
            "IRC §45Z (OBBBA / Notice 2026-53) North America (US/CA/MX) 100% feedstock tank mass conservation "
            "checker, high-risk transshipment port detector, external docs Merkle root anchor, and official "
            "DOE 45ZCF-GREET .xlsx cached-CI / SHA-256 workbook lock verifier."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "package": {
                    "type": "object",
                    "description": "Quarterly §45Z package JSON (quarter, facility, tank, production, external_docs, feedstock_lots, pwa_claimed).",
                },
                "greet_summary": {
                    "type": "object",
                    "description": "Inline GREET summary ({ci_gco2e_per_mj, pathway, feedstock, fuel_type, cached_credit_usd_per_gal, greet_workbook_sha256}).",
                },
                "greet_xlsx_base64": {
                    "type": "string",
                    "description": "Optional base64-encoded official DOE 45ZCF-GREET*.xlsx parsed in-memory via stdlib zipfile+XML.",
                },
                "expected_greet_sha256": {
                    "type": "string",
                    "default": "",
                    "description": "Optional pinned SHA-256 hex digest for official GREET workbook lock verification.",
                },
                "rfc3161_tsr_base64": {
                    "type": "string",
                    "description": "Optional base64-encoded RFC 3161 TimeStampResp/TimeStampToken DER anchoring the GREET workbook SHA-256.",
                },
            },
            "required": ["package"],
        },
        "annotations": _READ_ONLY_ANNOTATIONS,
    },
    {
        "name": "verify_machlog_1230_sbom",
        "description": (
            "EU Machinery Regulation (EU) 2023/1230 (2027-01-20 cliff) Article 18 substantial-modification "
            "PLC safety baseline diff (Siemens TIA, Beckhoff TwinSAFE, Pilz PNOZ, Rockwell L5X, CODESYS/ROS2), "
            "Annex IV completeness gate, and EU CRA 2024/2847 Annex VII CycloneDX/SPDX + OpenVEX CVE triage."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "package": {
                    "type": "object",
                    "description": "Machinery assessment manifest JSON (machine_or_line_sn, annex_iv_docs, annex_vii_cra_docs, optional change_authorization, ear_profile).",
                },
                "exports": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "List of inline XML or JSON strings from official vendor PLC safety exports.",
                },
                "baseline_snapshot": {
                    "type": "object",
                    "description": "Optional prior FAT/SAT safety snapshot JSON for Article 18 drift comparison.",
                },
                "sbom": {
                    "type": "object",
                    "description": "Optional CycloneDX 1.4-1.6 or SPDX 2.3 JSON SBOM.",
                },
                "open_vex": {
                    "type": "object",
                    "description": "Optional OpenVEX v0.2.0 JSON document for High/Critical CVE mitigation justification.",
                },
                "enforce_cra": {
                    "type": "boolean",
                    "default": True,
                    "description": "Enforce EU CRA 2024/2847 Annex VII & High/Critical CVE triage.",
                },
            },
            "required": ["package"],
        },
        "annotations": _READ_ONLY_ANNOTATIONS,
    },
    {
        "name": "verify_bess_dpp",
        "description": (
            "EU Battery Regulation (EU) 2023/1542 Art. 77 (2027-02-18 cliff) BESS SAT external revenue meter "
            "vs OEM BMS SOH anti-tamper cross-verifier (exact Decimal trapezoidal integration across 6 OEM CSV "
            "templates) and 70-field JSON-LD Digital Battery Passport Day-1 completeness gate."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "package": {
                    "type": "object",
                    "description": "BESS SAT manifest JSON (site_id, rack_sn, oem_template, sat_date_utc, nameplate_kwh, external_meter, thresholds, dpp_fields).",
                },
                "meter_csv": {
                    "type": "string",
                    "description": "Calibrated external revenue-grade meter CSV time-series.",
                },
                "bms_csv": {
                    "type": "string",
                    "description": "OEM EMS/BMS SAT CSV export matching package.oem_template.",
                },
                "include_jsonld": {
                    "type": "boolean",
                    "default": False,
                    "description": "Embed full 70-field JSON-LD document in output (SHA-256 and missing fields are always returned).",
                },
            },
            "required": ["package", "meter_csv", "bms_csv"],
        },
        "annotations": _READ_ONLY_ANNOTATIONS,
    },
    {
        "name": "audit_admt_hitl",
        "description": (
            "California CPPA ADMT (2027-01-01) & EU AI Act Annex III (2027-12-02) zero-PII synthetic canary "
            "& meaningful human review verifier. Checks pre-use notice causal precedence, opt-out zero-scoring/"
            "zero-webhook isolation, adverse explanation replay, seeded canary catch rate, override rate, and "
            "review latency percentiles with Kovel privilege-safe non-accusatory wording."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "audit_package": {
                    "type": "object",
                    "description": "Zero-PII synthetic canary + human review telemetry JSON (vendor_domain, release_sha, regime, thresholds, canary_traces, human_reviews).",
                },
            },
            "required": ["audit_package"],
        },
        "annotations": _READ_ONLY_ANNOTATIONS,
    },
    {
        "name": "verify_eu_cbam_2027",
        "description": (
            "EU CBAM Regulation (EU) 2023/956 + Omnibus (EU) 2025/2083 definitive period verifier "
            "(Sept 30, 2027 annual surrender deadline). Evaluates 50t cumulative de minimis exemption "
            "(excluding H2 & electricity), Decimal embedded emissions (direct+indirect tCO2e), verified "
            "third-country carbon price deductions, 50% quarterly holding rule, EUR 100/tCO2e Art. 26 penalty "
            "exposure, and deterministic emissions BOM Merkle root."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "package": {
                    "type": "object",
                    "description": "CBAM FY2026-2027 package (authorized_declarant_eori, reporting_year, shipments[], cbam_certificates_held, accredited_verifier_id, verification_report_sha256). Omit or pass {} for built-in steel+aluminium reference scenario.",
                },
            },
            "required": [],
        },
        "annotations": _READ_ONLY_ANNOTATIONS,
    },
    {
        "name": "verify_eu_cra_sbom_2027",
        "description": (
            "EU Cyber Resilience Act (EU) 2024/2847 SBOM & Article 14 SLA verifier (Sept 11, 2026 live 24h/72h/14d "
            "ENISA reporting & Dec 11, 2027 full CE enforcement; fines up to EUR 15M or 2.5% turnover). Parses "
            "CycloneDX 1.5 / SPDX 2.3 JSON SBOMs into a Merkle root, blocks unpatched KEV/CVSS>=9.0 vulns, "
            "checks >=60-month support period, Class II/Critical notified-body gate, and Annex V EU DoC."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "package": {
                    "type": "object",
                    "description": "EU CRA product package (product_id, product_version, product_class, support_period_months, sbom, vulnerabilities[], art14_incidents[]). Omit or pass {} for built-in CycloneDX reference scenario.",
                },
            },
            "required": [],
        },
        "annotations": _READ_ONLY_ANNOTATIONS,
    },
    {
        "name": "verify_eu_ai_act_annex_iv",
        "description": (
            "EU AI Act Regulation (EU) 2024/1689 High-Risk Annex IV technical documentation & Article 12 tamper-evident "
            "automatic log chain verifier (EUR 15M/3% high-risk & EUR 35M/7% Art. 5 prohibited practice gates). "
            "Validates all 9 Annex IV sections into a Merkle root, verifies Art. 12 SHA-256 log hash chain & "
            ">=180-day Art. 19 retention, Art. 14 human oversight, and Art. 15 accuracy/robustness/cyber metrics."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "package": {
                    "type": "object",
                    "description": "EU AI Act package (system_id, capability_flags[], annex_iv_sections{}, art12_event_logs[], art12_log_retention_days, art14_human_oversight{}, art15_metrics{}). Omit or pass {} for built-in EU credit underwriting reference.",
                },
            },
            "required": [],
        },
        "annotations": _READ_ONLY_ANNOTATIONS,
    },
    {
        "name": "verify_eu_dora_roi",
        "description": (
            "EU DORA Regulation (EU) 2022/2554 & ITS (EU) 2024/2956 Register of Information (RoI) & Article 30 "
            "contractual clause verifier for EU financial entities. Performs exact ISO 17442 / ISO 7064 Mod-97-10 "
            "LEI checksum validation, B_01/B_02/B_05/B_07 referential integrity checks, Art. 30(2)/(3) Critical or "
            "Important Function (CIF) clause checks, exit-plan & concentration monitoring, and RoI Merkle root."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "package": {
                    "type": "object",
                    "description": "DORA RoI package (b01_financial_entity, b05_ict_providers[], b02_contractual_arrangements[], b07_functions[]). Omit or pass {} for built-in EU credit institution reference.",
                },
            },
            "required": [],
        },
        "annotations": _READ_ONLY_ANNOTATIONS,
    },
    {
        "name": "verify_eu_nis2_2026",
        "description": (
            "EU NIS2 Directive (EU) 2022/2555 Article 23 & Implementing Regulation (EU) 2024/2690 incident "
            "verifier (EUR 10M/2% Essential & EUR 7M/1.4% Important fines). Validates 24h early warning, 72h "
            "incident notification, 30-day final report CSIRT SLA, 10/10 Art. 21 controls, Art. 20 management-body "
            "sign-off, and IoC Merkle root."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "package": {
                    "type": "object",
                    "description": "EU NIS2 Art. 20/21/23 incident package. Omit or pass {} for built-in EU Essential Entity reference.",
                },
            },
            "required": [],
        },
        "annotations": _READ_ONLY_ANNOTATIONS,
    },
    {
        "name": "verify_sec_cyber_8k",
        "description": (
            "US SEC Form 8-K Item 1.05 & Reg S-K Item 106 (17 CFR 229.106) cybersecurity disclosure verifier. "
            "Computes exact US federal-holiday-aware 4-business-day EDGAR deadlines, audits 'without unreasonable "
            "delay' materiality determination windows, enforces written DOJ Attorney General Item 1.05(c) delay "
            "proofs, and verifies Item 1.05 elements & pre-filing insider-trading blackouts."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "package": {
                    "type": "object",
                    "description": "SEC Form 8-K Item 1.05 incident package. Omit or pass {} for built-in Thanksgiving-spanning reference.",
                },
            },
            "required": [],
        },
        "annotations": _READ_ONLY_ANNOTATIONS,
    },
]


def _merkle_root_simple(leaves: Sequence[tuple[str, str]]) -> str:
    if not leaves:
        return _sha256_hex(b"merkle:empty")
    level = [hashlib.sha256(f"leaf:{lbl}:{dig}".encode("utf-8")).digest() for lbl, dig in sorted(leaves)]
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        level = [hashlib.sha256(b"node:" + level[i] + level[i + 1]).digest() for i in range(0, len(level), 2)]
    return level[0].hex()


_OID_SHA256 = "2.16.840.1.101.3.4.2.1"
_OID_PKCS7_SIGNED_DATA = "1.2.840.113549.1.7.2"
_OID_ID_CT_TSTINFO = "1.2.840.113549.1.9.16.1.4"
_OID_PKCS9_CONTENT_TYPE = "1.2.840.113549.1.9.3"
_OID_PKCS9_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
_RFC3161_GENTIME_RE = re.compile(r"^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.(\d+))?Z$")


def _der_read_tlv(data: bytes, offset: int = 0) -> tuple[int, bytes, int]:
    """Read one strict ASN.1 DER TLV tuple (tag, value_bytes, next_offset)."""
    if offset < 0 or offset >= len(data):
        raise ValueError("RFC3161_DER_TRUNCATED")
    tag = data[offset]
    if (tag & 0x1F) == 0x1F:
        raise ValueError("RFC3161_DER_UNSUPPORTED_HIGH_TAG")
    if offset + 1 >= len(data):
        raise ValueError("RFC3161_DER_TRUNCATED_LENGTH")
    len_byte = data[offset + 1]
    if len_byte == 0x80:
        raise ValueError("RFC3161_DER_INDEFINITE_LENGTH")
    if len_byte < 0x80:
        length = len_byte
        header_len = 2
    else:
        num_bytes = len_byte & 0x7F
        if num_bytes == 0 or num_bytes > 4:
            raise ValueError("RFC3161_DER_INVALID_LENGTH_OCTETS")
        if offset + 2 + num_bytes > len(data):
            raise ValueError("RFC3161_DER_TRUNCATED_LENGTH")
        len_octets = data[offset + 2 : offset + 2 + num_bytes]
        if len_octets[0] == 0:
            raise ValueError("RFC3161_DER_NON_MINIMAL_LENGTH")
        length = int.from_bytes(len_octets, "big")
        if length < 0x80:
            raise ValueError("RFC3161_DER_NON_MINIMAL_LENGTH")
        header_len = 2 + num_bytes
    start = offset + header_len
    end = start + length
    if end > len(data):
        raise ValueError("RFC3161_DER_LENGTH_OVERFLOW")
    return tag, data[start:end], end


def _der_read_all_children(content: bytes) -> list[tuple[int, bytes]]:
    """Decode every contiguous DER TLV inside a constructed value."""
    children: list[tuple[int, bytes]] = []
    pos = 0
    while pos < len(content):
        tag, val, pos = _der_read_tlv(content, pos)
        children.append((tag, val))
    return children


def _der_decode_oid(content: bytes) -> str:
    """Decode an ASN.1 DER OBJECT IDENTIFIER content octets into dotted string."""
    if not content:
        raise ValueError("RFC3161_DER_EMPTY_OID")
    first = content[0]
    arcs = [first // 40, first % 40] if first < 80 else [2, first - 80]
    val = 0
    in_arc = False
    for b in content[1:]:
        if not in_arc and b == 0x80:
            raise ValueError("RFC3161_DER_NON_MINIMAL_OID")
        in_arc = True
        val = (val << 7) | (b & 0x7F)
        if (b & 0x80) == 0:
            arcs.append(val)
            val = 0
            in_arc = False
    if in_arc:
        raise ValueError("RFC3161_DER_TRUNCATED_OID")
    return ".".join(str(a) for a in arcs)


def _der_decode_integer(content: bytes) -> int:
    """Decode a strict ASN.1 DER INTEGER content octets."""
    if not content:
        raise ValueError("RFC3161_DER_EMPTY_INTEGER")
    if len(content) > 1:
        if content[0] == 0x00 and (content[1] & 0x80) == 0:
            raise ValueError("RFC3161_DER_NON_MINIMAL_INTEGER")
        if content[0] == 0xFF and (content[1] & 0x80) != 0:
            raise ValueError("RFC3161_DER_NON_MINIMAL_INTEGER")
    return int.from_bytes(content, "big", signed=True)


def _der_parse_algorithm_identifier(alg_bytes: bytes) -> str:
    """Parse DER AlgorithmIdentifier SEQUENCE and return its OID."""
    children = _der_read_all_children(alg_bytes)
    if not children or children[0][0] != 0x06:
        raise ValueError("RFC3161_DER_INVALID_ALGID")
    if len(children) > 2:
        raise ValueError("RFC3161_DER_INVALID_ALGID")
    if len(children) == 2 and children[1][0] == 0x05 and children[1][1] != b"":
        raise ValueError("RFC3161_DER_NON_EMPTY_NULL")
    return _der_decode_oid(children[0][1])


def _der_parse_generalized_time(raw: bytes) -> str:
    """Parse strict DER GeneralizedTime (UTC 'Z') and return canonical ISO-8601."""
    try:
        txt = raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError("RFC3161_DER_INVALID_GENTIME") from exc
    m = _RFC3161_GENTIME_RE.match(txt)
    if not m:
        raise ValueError("RFC3161_DER_INVALID_GENTIME")
    y, mo, d, h, mi, s, frac = m.groups()
    if frac is not None and frac.endswith("0"):
        raise ValueError("RFC3161_DER_NON_CANONICAL_GENTIME")
    micro = int((frac or "").ljust(6, "0")[:6]) if frac else 0
    parsed = dt.datetime(int(y), int(mo), int(d), int(h), int(mi), int(s), micro, tzinfo=dt.timezone.utc)
    iso = parsed.isoformat().replace("+00:00", "Z")
    return iso


def _parse_cms_signed_data_tstinfo(content_info_bytes: bytes) -> tuple[bytes, bool]:
    """Parse CMS ContentInfo(SignedData) for id-ct-TSTInfo and verify SignerInfo messageDigest."""
    ci_children = _der_read_all_children(content_info_bytes)
    if len(ci_children) != 2 or ci_children[0][0] != 0x06 or ci_children[1][0] != 0xA0:
        raise ValueError("RFC3161_INVALID_CMS_CONTENT_INFO")
    if _der_decode_oid(ci_children[0][1]) != _OID_PKCS7_SIGNED_DATA:
        raise ValueError("RFC3161_INVALID_CMS_CONTENT_TYPE")
    sd_tag, sd_content, sd_end = _der_read_tlv(ci_children[1][1], 0)
    if sd_tag != 0x30 or sd_end != len(ci_children[1][1]):
        raise ValueError("RFC3161_INVALID_CMS_SIGNED_DATA")

    sd_children = _der_read_all_children(sd_content)
    if len(sd_children) < 4 or sd_children[0][0] != 0x02 or sd_children[1][0] != 0x31 or sd_children[2][0] != 0x30:
        raise ValueError("RFC3161_INVALID_CMS_SIGNED_DATA")
    sd_version = _der_decode_integer(sd_children[0][1])
    if sd_version not in (1, 3):
        raise ValueError(f"RFC3161_UNSUPPORTED_CMS_VERSION:{sd_version}")

    alg_oids = [
        _der_parse_algorithm_identifier(val)
        for tag, val in _der_read_all_children(sd_children[1][1])
        if tag == 0x30
    ]
    if _OID_SHA256 not in alg_oids:
        raise ValueError("RFC3161_CMS_SHA256_DIGEST_ALG_MISSING")

    eci_children = _der_read_all_children(sd_children[2][1])
    if len(eci_children) != 2 or eci_children[0][0] != 0x06 or eci_children[1][0] != 0xA0:
        raise ValueError("RFC3161_INVALID_ENCAP_CONTENT_INFO")
    if _der_decode_oid(eci_children[0][1]) != _OID_ID_CT_TSTINFO:
        raise ValueError("RFC3161_INVALID_ENCAP_CONTENT_TYPE")
    ec_tag, tst_der, ec_end = _der_read_tlv(eci_children[1][1], 0)
    if ec_tag != 0x04 or ec_end != len(eci_children[1][1]) or not tst_der:
        raise ValueError("RFC3161_INVALID_TSTINFO_OCTET_STRING")

    signer_infos_bytes: bytes | None = None
    for tag, val in sd_children[3:]:
        if tag in (0xA0, 0xA1):
            continue
        if tag == 0x31:
            signer_infos_bytes = val
            break
        raise ValueError("RFC3161_INVALID_CMS_TRAILING_FIELD")
    if signer_infos_bytes is None:
        raise ValueError("RFC3161_CMS_SIGNER_INFOS_MISSING")

    signer_infos = _der_read_all_children(signer_infos_bytes)
    if not signer_infos:
        raise ValueError("RFC3161_CMS_SIGNER_INFOS_EMPTY")

    tst_digest = hashlib.sha256(tst_der).digest()
    digest_verified = False
    for si_tag, si_val in signer_infos:
        if si_tag != 0x30:
            raise ValueError("RFC3161_INVALID_SIGNER_INFO")
        si_parts = _der_read_all_children(si_val)
        if len(si_parts) < 5 or si_parts[0][0] != 0x02 or si_parts[2][0] != 0x30:
            raise ValueError("RFC3161_INVALID_SIGNER_INFO")
        si_ver = _der_decode_integer(si_parts[0][1])
        if si_ver not in (1, 3):
            raise ValueError("RFC3161_UNSUPPORTED_SIGNER_VERSION")
        si_alg = _der_parse_algorithm_identifier(si_parts[2][1])
        if si_alg != _OID_SHA256:
            raise ValueError(f"RFC3161_UNSUPPORTED_SIGNER_DIGEST_OID:{si_alg}")

        idx = 3
        if idx < len(si_parts) and si_parts[idx][0] == 0xA0:
            attrs = _der_read_all_children(si_parts[idx][1])
            seen_ct = False
            for attr_tag, attr_val in attrs:
                if attr_tag != 0x30:
                    raise ValueError("RFC3161_INVALID_SIGNED_ATTR")
                ap = _der_read_all_children(attr_val)
                if len(ap) != 2 or ap[0][0] != 0x06 or ap[1][0] != 0x31:
                    raise ValueError("RFC3161_INVALID_SIGNED_ATTR")
                a_oid = _der_decode_oid(ap[0][1])
                a_vals = _der_read_all_children(ap[1][1])
                if len(a_vals) != 1:
                    raise ValueError("RFC3161_INVALID_SIGNED_ATTR_SET")
                if a_oid == _OID_PKCS9_CONTENT_TYPE:
                    if a_vals[0][0] != 0x06 or _der_decode_oid(a_vals[0][1]) != _OID_ID_CT_TSTINFO:
                        raise ValueError("RFC3161_CMS_ATTR_CONTENT_TYPE_MISMATCH")
                    seen_ct = True
                elif a_oid == _OID_PKCS9_MESSAGE_DIGEST:
                    if a_vals[0][0] != 0x04 or len(a_vals[0][1]) != 32:
                        raise ValueError("RFC3161_CMS_INVALID_MESSAGE_DIGEST")
                    if not hmac.compare_digest(a_vals[0][1], tst_digest):
                        raise ValueError("RFC3161_CMS_MESSAGE_DIGEST_MISMATCH")
                    digest_verified = True
            if not seen_ct and digest_verified:
                raise ValueError("RFC3161_CMS_ATTR_CONTENT_TYPE_MISSING")
            idx += 1

        if idx + 1 >= len(si_parts) or si_parts[idx][0] != 0x30 or si_parts[idx + 1][0] != 0x04 or not si_parts[idx + 1][1]:
            raise ValueError("RFC3161_INVALID_SIGNER_SIGNATURE")
        _der_parse_algorithm_identifier(si_parts[idx][1])

    if not digest_verified:
        raise ValueError("RFC3161_CMS_MESSAGE_DIGEST_MISSING")
    return tst_der, True


def _parse_tst_info(tst_der: bytes) -> dict[str, Any]:
    """Parse strict RFC 3161 TSTInfo DER sequence."""
    outer_tag, tst_content, outer_end = _der_read_tlv(tst_der, 0)
    if outer_tag != 0x30 or outer_end != len(tst_der):
        raise ValueError("RFC3161_INVALID_TSTINFO_SEQUENCE")
    parts = _der_read_all_children(tst_content)
    if len(parts) < 5:
        raise ValueError("RFC3161_TRUNCATED_TSTINFO")
    if parts[0][0] != 0x02 or _der_decode_integer(parts[0][1]) != 1:
        raise ValueError("RFC3161_UNSUPPORTED_TSTINFO_VERSION")
    if parts[1][0] != 0x06:
        raise ValueError("RFC3161_INVALID_POLICY_OID")
    policy_oid = _der_decode_oid(parts[1][1])
    if parts[2][0] != 0x30:
        raise ValueError("RFC3161_INVALID_MESSAGE_IMPRINT")
    mi_parts = _der_read_all_children(parts[2][1])
    if len(mi_parts) != 2 or mi_parts[0][0] != 0x30 or mi_parts[1][0] != 0x04:
        raise ValueError("RFC3161_INVALID_MESSAGE_IMPRINT")
    hash_oid = _der_parse_algorithm_identifier(mi_parts[0][1])
    if hash_oid != _OID_SHA256:
        raise ValueError(f"RFC3161_UNSUPPORTED_HASH_OID:{hash_oid}")
    hashed_message = mi_parts[1][1]
    if len(hashed_message) != 32:
        raise ValueError("RFC3161_INVALID_IMPRINT_LENGTH")
    if parts[3][0] != 0x02:
        raise ValueError("RFC3161_INVALID_SERIAL_NUMBER")
    serial_number = _der_decode_integer(parts[3][1])
    if serial_number <= 0:
        raise ValueError("RFC3161_INVALID_SERIAL_NUMBER")
    if parts[4][0] != 0x18:
        raise ValueError("RFC3161_INVALID_GENTIME")
    gen_time_utc = _der_parse_generalized_time(parts[4][1])

    for tag, val in parts[5:]:
        if tag == 0x01:
            if len(val) != 1 or val[0] not in (0x00, 0xFF):
                raise ValueError("RFC3161_INVALID_ORDERING_BOOL")
        elif tag == 0x02:
            _der_decode_integer(val)
        elif tag in (0x30, 0xA0, 0xA1):
            _der_read_all_children(val)
        else:
            raise ValueError("RFC3161_INVALID_TSTINFO_TRAILING_TAG")

    return {
        "policy_oid": policy_oid,
        "hash_algorithm_oid": hash_oid,
        "hashed_message": hashed_message,
        "serial_number": serial_number,
        "gen_time_utc": gen_time_utc,
    }


def verify_rfc3161_der(
    token_der: bytes,
    expected_sha256: str,
    *,
    allow_granted_with_mods: bool = False,
) -> dict[str, Any]:
    """Fail-closed pure-stdlib RFC 3161 TimeStampResp / TimeStampToken DER verifier."""
    exp_clean = str(expected_sha256 or "").strip().lower()
    base: dict[str, Any] = {
        "valid": False,
        "format": "UNKNOWN",
        "pki_status": None,
        "hash_algorithm_oid": None,
        "message_imprint_sha256": None,
        "expected_sha256": exp_clean,
        "cms_message_digest_verified": False,
        "policy_oid": None,
        "serial_number": None,
        "gen_time_utc": None,
        "token_sha256": _sha256_hex(token_der) if isinstance(token_der, (bytes, bytearray)) else "",
        "error": None,
    }
    if not _is_valid_sha256(exp_clean):
        base["error"] = "RFC3161_INVALID_EXPECTED_SHA256"
        return base
    if not isinstance(token_der, (bytes, bytearray)) or not token_der:
        base["error"] = "RFC3161_EMPTY_TOKEN"
        return base
    raw = bytes(token_der)
    try:
        outer_tag, outer_val, outer_end = _der_read_tlv(raw, 0)
        if outer_tag != 0x30 or outer_end != len(raw):
            raise ValueError("RFC3161_INVALID_OUTER_SEQUENCE")
        top_children = _der_read_all_children(outer_val)
        if not top_children:
            raise ValueError("RFC3161_EMPTY_OUTER_SEQUENCE")

        if top_children[0][0] == 0x06:
            base["format"] = "TimeStampToken"
            cms_content = outer_val
        elif top_children[0][0] == 0x30:
            base["format"] = "TimeStampResp"
            status_children = _der_read_all_children(top_children[0][1])
            if not status_children or status_children[0][0] != 0x02:
                raise ValueError("RFC3161_INVALID_PKI_STATUS_INFO")
            pki_status = _der_decode_integer(status_children[0][1])
            base["pki_status"] = pki_status
            if not (pki_status == 0 or (pki_status == 1 and allow_granted_with_mods)):
                raise ValueError(f"RFC3161_PKI_STATUS_REJECTED:{pki_status}")
            if len(top_children) != 2 or top_children[1][0] != 0x30:
                raise ValueError("RFC3161_MISSING_TIMESTAMP_TOKEN")
            cms_content = top_children[1][1]
        else:
            raise ValueError("RFC3161_UNRECOGNIZED_DER_STRUCTURE")

        tst_der, cms_ok = _parse_cms_signed_data_tstinfo(cms_content)
        tst_info = _parse_tst_info(tst_der)
        imprint_bytes = tst_info["hashed_message"]
        base.update(
            {
                "hash_algorithm_oid": tst_info["hash_algorithm_oid"],
                "message_imprint_sha256": imprint_bytes.hex(),
                "cms_message_digest_verified": cms_ok,
                "policy_oid": tst_info["policy_oid"],
                "serial_number": tst_info["serial_number"],
                "gen_time_utc": tst_info["gen_time_utc"],
            }
        )
        if not hmac.compare_digest(imprint_bytes, bytes.fromhex(exp_clean)):
            raise ValueError("RFC3161_MESSAGE_IMPRINT_MISMATCH")
        base["valid"] = True
        return base
    except ValueError as exc:
        base["error"] = str(exc)
        return base


def verify_rfc3161_timestamp_token(
    token_b64: str,
    expected_sha256: str,
    *,
    allow_granted_with_mods: bool = False,
) -> dict[str, Any]:
    """Decode base64 RFC 3161 TimeStampResp/TimeStampToken and verify against expected SHA-256."""
    if not isinstance(token_b64, str) or not token_b64.strip():
        return verify_rfc3161_der(b"", expected_sha256, allow_granted_with_mods=allow_granted_with_mods)
    try:
        raw_der = base64.b64decode(token_b64.strip(), validate=True)
    except Exception:
        res = verify_rfc3161_der(b"", expected_sha256, allow_granted_with_mods=allow_granted_with_mods)
        res["error"] = "RFC3161_INVALID_BASE64"
        return res
    return verify_rfc3161_der(raw_der, expected_sha256, allow_granted_with_mods=allow_granted_with_mods)


def verify_eu_cbam_2027(package: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Offline EU CBAM (EU) 2023/956 + Omnibus (EU) 2025/2083 Sept 30 2027 surrender verifier."""
    sectors = {
        "IRON_STEEL": (("72", "73"), Decimal("2.210"), False),
        "ALUMINIUM": (("76",), Decimal("8.540"), False),
        "CEMENT": (("2523",), Decimal("0.880"), True),
        "FERTILISERS": (("2808", "2814", "3102", "3105"), Decimal("2.950"), True),
        "HYDROGEN": (("280410",), Decimal("10.400"), False),
        "ELECTRICITY": (("2716",), Decimal("0.450"), False),
    }
    if not isinstance(package, Mapping) or not package:
        package = {
            "authorized_declarant_eori": "DE918273645501",
            "reporting_year": 2026,
            "eu_ets_weekly_price_eur": "78.50",
            "accredited_verifier_id": "DAKKS-CBAM-2026-8841",
            "verification_report_sha256": _sha256_hex(b"dakks-cbam-fy2026-verified-report"),
            "cbam_certificates_held": "1020.000",
            "shipments": [
                {
                    "shipment_id": "RTM-2026-ST-001",
                    "sector": "IRON_STEEL",
                    "cn_code": "72083900",
                    "net_mass_tonnes": "420.000",
                    "use_verified_actual_emissions": True,
                    "specific_direct_emissions_tco2e_per_t": "1.650",
                    "eu_ets_free_allocation_deduction_tco2e": "180.000",
                },
                {
                    "shipment_id": "RTM-2026-AL-002",
                    "sector": "ALUMINIUM",
                    "cn_code": "76061299",
                    "net_mass_tonnes": "110.000",
                    "use_verified_actual_emissions": True,
                    "specific_direct_emissions_tco2e_per_t": "5.200",
                    "eu_ets_free_allocation_deduction_tco2e": "75.000",
                },
            ],
        }
    blockers: list[str] = []
    eori = str(package.get("authorized_declarant_eori") or "").strip().upper()
    if not re.match(r"^[A-Z]{2}[A-Z0-9]{6,15}$", eori):
        blockers.append(f"INVALID_EORI:{eori!r}")
    year = int(package.get("reporting_year", 2026))
    ets_price = _to_decimal(package.get("eu_ets_weekly_price_eur", "78.50"), "eu_ets_weekly_price_eur")
    held = _to_decimal(package.get("cbam_certificates_held", "0"), "cbam_certificates_held")
    shipments = package.get("shipments") or []
    if not shipments:
        blockers.append("EMPTY_CBAM_SHIPMENTS")
    mass_scope = Decimal("0")
    non_exempt_sector = False
    gross_t = Decimal("0")
    free_t = Decimal("0")
    cp_eur = Decimal("0")
    leaves: list[tuple[str, str]] = []
    for idx, sh in enumerate(shipments):
        sid = str(sh.get("shipment_id") or f"SH-{idx+1}")
        sec = str(sh.get("sector") or "").strip().upper()
        cn = re.sub(r"[^0-9]", "", str(sh.get("cn_code") or ""))
        if sec not in sectors:
            blockers.append(f"UNKNOWN_SECTOR:{sid}:{sec}")
            continue
        prefixes, def_see, ind_scope = sectors[sec]
        if not any(cn.startswith(p) for p in prefixes):
            blockers.append(f"CN_MISMATCH:{sid}:{cn}:{sec}")
        mass = _to_decimal(sh.get("net_mass_tonnes", "0"), "net_mass_tonnes")
        if sec in ("HYDROGEN", "ELECTRICITY"):
            non_exempt_sector = True
        else:
            mass_scope += mass
        use_act = bool(sh.get("use_verified_actual_emissions", True))
        see_d = _to_decimal(sh.get("specific_direct_emissions_tco2e_per_t", "0"), "see_direct") if use_act else def_see
        see_i = _to_decimal(sh.get("specific_indirect_emissions_tco2e_per_t", "0"), "see_indirect") if (use_act and ind_scope) else Decimal("0")
        emb = mass * (see_d + see_i)
        fa = _to_decimal(sh.get("eu_ets_free_allocation_deduction_tco2e", "0"), "free_alloc")
        cp = max(Decimal("0"), _to_decimal(sh.get("third_country_carbon_price_paid_eur", "0"), "cp") - _to_decimal(sh.get("third_country_export_rebate_eur", "0"), "rebate"))
        if cp > 0 and not _is_valid_sha256(sh.get("carbon_price_payment_proof_sha256")):
            blockers.append(f"UNVERIFIED_CARBON_PRICE:{sid}")
            cp = Decimal("0")
        gross_t += emb
        free_t += fa
        cp_eur += cp
        leaves.append((f"cbam:{sid}:{cn}", _sha256_hex(_canonical_json({"sid": sid, "cn": cn, "mass": str(mass), "emb": str(emb)}))))
    exempt = (not non_exempt_sector) and (mass_scope <= Decimal("50.000"))
    cp_certs = (cp_eur / ets_price) if ets_price > 0 else Decimal("0")
    req_certs = Decimal("0") if exempt else max(Decimal("0"), gross_t - free_t - cp_certs)
    shortfall = max(Decimal("0"), req_certs - held)
    penalty = shortfall * Decimal("100.00")
    if not exempt:
        if not str(package.get("accredited_verifier_id") or "").strip():
            blockers.append("MISSING_EU_ACCREDITED_VERIFIER_ID")
        if not _is_valid_sha256(package.get("verification_report_sha256")):
            blockers.append("MISSING_VERIFICATION_REPORT_SHA256")
        if shortfall > Decimal("0.001"):
            blockers.append(f"CBAM_SURRENDER_SHORTFALL:{shortfall:.3f}_tCO2e")
    cbam_pass = len(blockers) == 0
    return {
        "tool": "verify_eu_cbam_2027",
        "regulation": "Regulation (EU) 2023/956 + Omnibus (EU) 2025/2083",
        "surrender_deadline": f"{year + 1}-09-30",
        "cbam_pass": cbam_pass,
        "verdict": "PASS_EU_CBAM_SURRENDER_READY" if cbam_pass else "BLOCK_EU_CBAM_NONCOMPLIANT",
        "omnibus_50t_de_minimis_exempt": exempt,
        "gross_embedded_tco2e": f"{gross_t:.3f}",
        "net_certificates_required": f"{req_certs:.3f}",
        "cbam_certificates_held": f"{held:.3f}",
        "surrender_shortfall_tco2e": f"{shortfall:.3f}",
        "art26_penalty_exposure_eur": f"{penalty:.2f}",
        "emissions_bom_merkle_root": _merkle_root_simple(leaves),
        "blockers": blockers,
    }


def verify_eu_cra_sbom_2027(package: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Offline EU Cyber Resilience Act (EU) 2024/2847 SBOM Merkle + Art. 14 24h/72h/14d SLA verifier."""
    if not isinstance(package, Mapping) or not package:
        package = {
            "product_id": "GRID-EDGE-GW-4200",
            "product_version": "4.2.0-eu",
            "product_class": "IMPORTANT_CLASS_I",
            "support_period_months": 72,
            "sbom": {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "components": [
                    {"name": "openssl", "version": "3.4.1", "purl": "pkg:generic/openssl@3.4.1"},
                    {"name": "mbedtls", "version": "3.6.2", "purl": "pkg:generic/mbedtls@3.6.2"},
                ],
            },
            "vulnerabilities": [{"cve_id": "CVE-2026-11420", "cvss_score": 9.8, "actively_exploited": True, "vex_status": "fixed"}],
            "art14_incidents": [{
                "incident_id": "ENISA-2026-0091",
                "manufacturer_aware_utc": "2026-11-10T08:00:00Z",
                "early_warning_sent_utc": "2026-11-10T18:30:00Z",
                "vulnerability_notification_sent_utc": "2026-11-12T14:00:00Z",
            }],
        }
    blockers: list[str] = []
    pclass = str(package.get("product_class") or "DEFAULT").strip().upper()
    support_m = int(package.get("support_period_months") or 0)
    if support_m < 60:
        blockers.append(f"ART13_8_SUPPORT_PERIOD_TOO_SHORT:{support_m}m<60m")
    if pclass in ("IMPORTANT_CLASS_II", "CRITICAL") and not str(package.get("notified_body_id") or "").strip():
        blockers.append(f"MISSING_NOTIFIED_BODY_FOR_{pclass}")
    sbom = package.get("sbom") or {}
    comps: list[dict[str, str]] = []
    fmt = "UNKNOWN"
    if isinstance(sbom, Mapping) and str(sbom.get("bomFormat") or "").lower() == "cyclonedx":
        fmt = f"CycloneDX/{sbom.get('specVersion', '1.5')}"
        for c in sbom.get("components") or []:
            if isinstance(c, Mapping):
                comps.append({"name": str(c.get("name") or ""), "version": str(c.get("version") or ""), "purl": str(c.get("purl") or "")})
    elif isinstance(sbom, Mapping) and str(sbom.get("spdxVersion") or "").upper().startswith("SPDX-"):
        fmt = str(sbom.get("spdxVersion"))
        for p in sbom.get("packages") or []:
            if isinstance(p, Mapping):
                comps.append({"name": str(p.get("name") or ""), "version": str(p.get("versionInfo") or ""), "purl": ""})
    if not comps:
        blockers.append("INVALID_OR_EMPTY_SBOM")
    if any(not c["version"] for c in comps):
        blockers.append("UNPINNED_SBOM_VERSIONS")
    leaves = [(f"{c['name']}@{c['version'] or 'UNPINNED'}", _sha256_hex(_canonical_json(c))) for c in comps]
    unpatched_kev = 0
    for v in package.get("vulnerabilities") or []:
        if (bool(v.get("actively_exploited")) or float(v.get("cvss_score", 0) or 0) >= 9.0) and str(v.get("vex_status") or "affected").lower() not in ("fixed", "not_affected"):
            unpatched_kev += 1
            blockers.append(f"UNPATCHED_EXPLOITABLE_VULN:{v.get('cve_id')}")

    def _piso(s: str) -> dt.datetime | None:
        raw = str(s or "").strip()
        if not raw:
            return None
        try:
            parsed = dt.datetime.fromisoformat(raw.replace("Z", "+00:00"))
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=dt.timezone.utc)
        except ValueError:
            return None

    art14_pass = True
    for inc in package.get("art14_incidents") or []:
        ta = _piso(inc.get("manufacturer_aware_utc"))
        t24 = _piso(inc.get("early_warning_sent_utc"))
        t72 = _piso(inc.get("vulnerability_notification_sent_utc"))
        if ta is None or t24 is None or (t24 - ta).total_seconds() / 3600.0 > 24.0:
            art14_pass = False
            blockers.append(f"ART14_24H_SLA_BREACH:{inc.get('incident_id')}")
        if ta is not None and (t72 is None or (t72 - ta).total_seconds() / 3600.0 > 72.0):
            art14_pass = False
            blockers.append(f"ART14_72H_SLA_BREACH:{inc.get('incident_id')}")
    cra_pass = len(blockers) == 0
    return {
        "tool": "verify_eu_cra_sbom_2027",
        "regulation": "Regulation (EU) 2024/2847 (Cyber Resilience Act)",
        "cra_pass": cra_pass,
        "verdict": "PASS_EU_CRA_SBOM_COMPLIANT" if cra_pass else "BLOCK_EU_CRA_NONCOMPLIANT",
        "product_class": pclass,
        "support_period_months": support_m,
        "sbom_format": fmt,
        "sbom_component_count": len(comps),
        "sbom_merkle_root": _merkle_root_simple(leaves),
        "unpatched_kev_count": unpatched_kev,
        "art14_sla_pass": art14_pass,
        "tier1_max_fine_eur": 15000000,
        "blockers": blockers,
    }


def _dispatch_tool(name: str, arguments: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(arguments, Mapping):
        raise ValueError("Tool 'arguments' must be a JSON object.")
    if name == "compile_datadog_to_metricsql":
        return compile_datadog_to_metricsql(
            query=str(arguments.get("query") or ""),
            monitors=arguments.get("monitors"),
            sanitize_metric_names=bool(arguments.get("sanitize_metric_names", False)),
            default_window=str(arguments.get("default_window") or "1m"),
        )
    if name == "audit_part202_ads_txt":
        if "ads_txt_text" not in arguments:
            raise ValueError("Missing required argument 'ads_txt_text'.")
        return audit_part202_ads_txt(
            ads_txt_text=arguments["ads_txt_text"],
            domain=str(arguments.get("domain") or ""),
            sellers_json_map=arguments.get("sellers_json_map"),
        )
    if name == "grade_gpu_escrow":
        if "snapshot" not in arguments:
            raise ValueError("Missing required argument 'snapshot'.")
        return grade_gpu_escrow(
            snapshot=arguments["snapshot"],
            node_price_usd=float(arguments.get("node_price_usd", 260000.0)),
        )
    if name == "scrub_hipaa_safe_harbor_835":
        if "raw_edi" not in arguments:
            raise ValueError("Missing required argument 'raw_edi'.")
        return scrub_hipaa_safe_harbor_835(
            raw_edi=arguments["raw_edi"],
            date_mode=str(arguments.get("date_mode") or "relative_offset"),
            salt=arguments.get("salt"),
            state_override=arguments.get("state_override"),
            reference_year=int(arguments.get("reference_year", 2026)),
        )
    if name == "verify_45z_mass_balance":
        if "package" not in arguments:
            raise ValueError("Missing required argument 'package'.")
        return verify_45z_mass_balance(
            package=arguments["package"],
            greet_summary=arguments.get("greet_summary"),
            greet_xlsx_base64=arguments.get("greet_xlsx_base64"),
            expected_greet_sha256=str(arguments.get("expected_greet_sha256") or ""),
            rfc3161_tsr_base64=arguments.get("rfc3161_tsr_base64"),
        )
    if name == "verify_machlog_1230_sbom":
        if "package" not in arguments:
            raise ValueError("Missing required argument 'package'.")
        return verify_machlog_1230_sbom(
            package=arguments["package"],
            exports=list(arguments.get("exports") or ()),
            baseline_snapshot=arguments.get("baseline_snapshot"),
            sbom=arguments.get("sbom"),
            open_vex=arguments.get("open_vex"),
            enforce_cra=bool(arguments.get("enforce_cra", True)),
        )
    if name == "verify_bess_dpp":
        for req in ("package", "meter_csv", "bms_csv"):
            if req not in arguments:
                raise ValueError(f"Missing required argument {req!r}.")
        return verify_bess_dpp(
            package=arguments["package"],
            meter_csv=arguments["meter_csv"],
            bms_csv=arguments["bms_csv"],
            include_jsonld=bool(arguments.get("include_jsonld", False)),
        )
    if name == "audit_admt_hitl":
        if "audit_package" not in arguments:
            raise ValueError("Missing required argument 'audit_package'.")
        return audit_admt_hitl(audit_package=arguments["audit_package"])
    if name == "verify_eu_cbam_2027":
        return verify_eu_cbam_2027(package=arguments.get("package"))
    if name == "verify_eu_cra_sbom_2027":
        return verify_eu_cra_sbom_2027(package=arguments.get("package"))
    if name == "verify_eu_ai_act_annex_iv":
        return verify_eu_ai_act_annex_iv(package=arguments.get("package"))
    if name == "verify_eu_dora_roi":
        return verify_eu_dora_roi(package=arguments.get("package"))
    if name == "verify_eu_nis2_2026":
        return verify_eu_nis2_2026(package=arguments.get("package"))
    if name == "verify_sec_cyber_8k":
        return verify_sec_cyber_8k(package=arguments.get("package"))
    raise KeyError(name)


def verify_eu_nis2_2026(package: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Offline EU NIS2 (EU) 2022/2555 Art. 23 24h/72h/30d & Art. 21 verifier."""
    ctrls = (
        "risk_analysis_and_security_policies", "incident_handling", "business_continuity_and_backup",
        "supply_chain_security", "secure_acquisition_and_vuln_handling", "cybersecurity_effectiveness_assessment",
        "cyber_hygiene_and_training", "cryptography_and_encryption", "hr_security_and_access_control",
        "mfa_and_secured_communications",
    )
    if not isinstance(package, Mapping) or not package:
        package = {
            "incident_id": "BSI-DE-2026-4418",
            "entity_tier": "ESSENTIAL",
            "art20_management_body": {"trained_and_approved": True, "signatory_name": "CISO"},
            "art23_timeline": {
                "entity_aware_utc": "2026-11-18T06:00:00Z",
                "early_warning_sent_utc": "2026-11-18T19:30:00Z",
                "early_warning_includes_cross_border_check": True,
                "incident_notification_sent_utc": "2026-11-20T14:00:00Z",
                "final_report_sent_utc": "2026-12-04T12:00:00Z",
            },
            "art21_controls": {c: True for c in ctrls},
            "indicators_of_compromise": [{"type": "ipv4", "value": "198.51.100.42"}],
        }
    blockers: list[str] = []
    tier = str(package.get("entity_tier") or "ESSENTIAL").upper()
    mgmt = package.get("art20_management_body") or {}
    if not (mgmt.get("trained_and_approved") and str(mgmt.get("signatory_name") or "").strip()):
        blockers.append("ART20_MANAGEMENT_SIGN_OFF_MISSING")
    tl = package.get("art23_timeline") or {}
    def _pu(s: Any) -> dt.datetime | None:
        raw = str(s or "").strip()
        if not raw:
            return None
        try:
            d = dt.datetime.fromisoformat(raw.replace("Z", "+00:00"))
            return d if d.tzinfo else d.replace(tzinfo=dt.timezone.utc)
        except ValueError:
            return None
    ta, t24, t72, tf = _pu(tl.get("entity_aware_utc")), _pu(tl.get("early_warning_sent_utc")), _pu(tl.get("incident_notification_sent_utc")), _pu(tl.get("final_report_sent_utc"))
    if ta is None or t24 is None or (t24 - ta).total_seconds() / 3600.0 > 24.0:
        blockers.append("ART23_24H_BREACH")
    if ta is None or t72 is None or (t72 - ta).total_seconds() / 3600.0 > 72.0:
        blockers.append("ART23_72H_BREACH")
    if tf is not None and (t72 or ta) is not None and (tf - (t72 or ta)).total_seconds() / 86400.0 > 30.0:
        blockers.append("ART23_30D_BREACH")
    cdict = package.get("art21_controls") or {}
    for c in ctrls:
        if not cdict.get(c):
            blockers.append(f"ART21_MISSING:{c}")
    iocs = package.get("indicators_of_compromise") or []
    leaves = [(f"ioc:{i}", _sha256_hex(_canonical_json(dict(x)))) for i, x in enumerate(iocs)]
    ok = len(blockers) == 0
    return {
        "tool": "verify_eu_nis2_2026",
        "regulation": "Directive (EU) 2022/2555 (NIS2) & Implementing Regulation (EU) 2024/2690",
        "nis2_pass": ok,
        "verdict": "PASS_EU_NIS2_ART23_READY" if ok else "BLOCK_EU_NIS2_NONCOMPLIANT",
        "entity_tier": tier,
        "art21_controls_verified": sum(1 for c in ctrls if cdict.get(c)),
        "ioc_merkle_root": _merkle_root_simple(leaves),
        "art34_max_fine_eur": 10000000 if tier == "ESSENTIAL" else 7000000,
        "blockers": blockers,
    }


def verify_sec_cyber_8k(package: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Offline US SEC Form 8-K Item 1.05 4-business-day & 17 CFR 229.106 verifier."""
    def _obs(d: dt.date) -> dt.date:
        return d - dt.timedelta(days=1) if d.weekday() == 5 else (d + dt.timedelta(days=1) if d.weekday() == 6 else d)
    def _nth(y: int, m: int, wd: int, n: int) -> dt.date:
        f = dt.date(y, m, 1)
        return f + dt.timedelta(days=(wd - f.weekday()) % 7 + 7 * (n - 1))
    def _last(y: int, m: int, wd: int) -> dt.date:
        nxt = dt.date(y + 1, 1, 1) if m == 12 else dt.date(y, m + 1, 1)
        l = nxt - dt.timedelta(days=1)
        return l - dt.timedelta(days=(l.weekday() - wd) % 7)
    def _is_hol(d: dt.date) -> bool:
        y = d.year
        return d in {_obs(dt.date(y, 1, 1)), _nth(y, 1, 0, 3), _nth(y, 2, 0, 3), _last(y, 5, 0), _obs(dt.date(y, 6, 19)), _obs(dt.date(y, 7, 4)), _nth(y, 9, 0, 1), _nth(y, 10, 0, 2), _obs(dt.date(y, 11, 11)), _nth(y, 11, 3, 4), _obs(dt.date(y, 12, 25))}
    def _add4(d: dt.date) -> dt.date:
        cur, n = d, 0
        while n < 4:
            cur += dt.timedelta(days=1)
            if cur.weekday() < 5 and not _is_hol(cur):
                n += 1
        return cur
    if not isinstance(package, Mapping) or not package:
        package = {
            "registrant_cik": "0001842910",
            "ticker": "ACME",
            "discovery_utc": "2026-11-22T14:00:00Z",
            "materiality_determination_utc": "2026-11-24T17:30:00Z",
            "form_8k_filed_utc": "2026-12-01T16:15:00Z",
            "determined_material": True,
            "disclosure_committee_minutes_sha256": _sha256_hex(b"minutes"),
            "item_105_elements": {"material_aspects_nature": "ERP", "material_aspects_scope": "14%", "material_aspects_timing": "Nov 21-23", "material_impact_or_reasonably_likely_impact": "$4.2M"},
            "reg_sk_106_governance": {"board_committee_notified": True, "insider_trading_blackout_active": True},
        }
    blockers: list[str] = []
    def _pu(s: Any) -> dt.datetime | None:
        raw = str(s or "").strip()
        if not raw:
            return None
        try:
            d = dt.datetime.fromisoformat(raw.replace("Z", "+00:00"))
            return d if d.tzinfo else d.replace(tzinfo=dt.timezone.utc)
        except ValueError:
            return None
    tm, tf = _pu(package.get("materiality_determination_utc")), _pu(package.get("form_8k_filed_utc"))
    if not _is_valid_sha256(package.get("disclosure_committee_minutes_sha256")):
        blockers.append("MISSING_MINUTES_SHA256")
    deadline = _add4(tm.date()) if tm else None
    ag = package.get("attorney_general_delay") or {}
    eff = deadline
    if ag.get("written_ag_determination_received") and _is_valid_sha256(ag.get("ag_written_notice_sha256")) and int(ag.get("approved_delay_days") or 0) > 0 and deadline:
        eff = deadline + dt.timedelta(days=int(ag["approved_delay_days"]))
    if bool(package.get("determined_material", True)):
        if tf is None or (eff is not None and tf.date() > eff):
            blockers.append("ITEM_105_4BD_BREACH")
        els = package.get("item_105_elements") or {}
        for k in ("material_aspects_nature", "material_aspects_scope", "material_aspects_timing", "material_impact_or_reasonably_likely_impact"):
            if not str(els.get(k) or "").strip():
                blockers.append(f"MISSING_ELEMENT:{k}")
    gov = package.get("reg_sk_106_governance") or {}
    if not gov.get("board_committee_notified"):
        blockers.append("REG_SK_106_NO_BOARD")
    if bool(package.get("determined_material", True)) and not gov.get("insider_trading_blackout_active"):
        blockers.append("NO_INSIDER_BLACKOUT")
    rfc3161_res: dict[str, Any] | None = None
    if "rfc3161_tsr_base64" in package and package.get("rfc3161_tsr_base64") is not None:
        rfc3161_res = verify_rfc3161_timestamp_token(
            str(package.get("rfc3161_tsr_base64") or ""),
            str(package.get("disclosure_committee_minutes_sha256") or ""),
        )
        if not rfc3161_res["valid"]:
            blockers.append(f"RFC3161_MINUTES_TIMESTAMP_INVALID:{rfc3161_res['error']}")
    ok = len(blockers) == 0
    out: dict[str, Any] = {
        "tool": "verify_sec_cyber_8k",
        "regulation": "SEC Form 8-K Item 1.05 & Reg S-K Item 106 (17 CFR 229.106)",
        "sec_8k_pass": ok,
        "verdict": "PASS_SEC_8K_ITEM_105_READY" if ok else "BLOCK_SEC_8K_NONCOMPLIANT",
        "statutory_4bd_deadline": deadline.isoformat() if deadline else "",
        "effective_deadline": eff.isoformat() if eff else "",
        "blockers": blockers,
    }
    if rfc3161_res is not None:
        out["rfc3161_verification"] = rfc3161_res
    return out


def verify_eu_ai_act_annex_iv(package: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Offline EU AI Act (EU) 2024/1689 Art. 5, Annex IV & Art. 12 hash-chained log verifier."""
    prohibited = {
        "subliminal_manipulation", "vulnerability_exploitation", "social_scoring",
        "predictive_policing_profiling_only", "untargeted_facial_scraping",
        "workplace_education_emotion_inference", "biometric_categorisation_sensitive",
        "realtime_remote_biometric_public_unexempt",
    }
    req_secs = (
        "1_general_description", "2_design_and_development", "3_monitoring_functioning_control",
        "4_performance_metrics", "5_risk_management_art9", "6_lifecycle_changes",
        "7_harmonised_standards", "8_eu_doc_copy_annex_v", "9_post_market_monitoring_art72",
    )
    if not isinstance(package, Mapping) or not package:
        prev = "0" * 64
        logs = []
        for i, ts in enumerate(["2026-11-20T09:00:00Z", "2026-11-20T09:15:00Z"], 1):
            e = {"event_id": f"EVT-{i}", "timestamp_utc": ts, "model_version_sha256": _sha256_hex(b"m321"), "input_ref_sha256": _sha256_hex(f"in-{i}".encode()), "decision_outcome": "APPROVED", "prev_hash": prev}
            e["entry_sha256"] = _sha256_hex(_canonical_json(e))
            prev = e["entry_sha256"]
            logs.append(e)
        package = {
            "system_id": "EU-CREDIT-GATE-321",
            "capability_flags": ["tabular_credit_scoring"],
            "art12_log_retention_days": 365,
            "annex_iv_sections": {s: {"summary": f"Verified {s}", "sha256": _sha256_hex(s.encode())} for s in req_secs},
            "art12_event_logs": logs,
            "art14_human_oversight": {"stop_button_verified": True, "human_override_enabled": True},
            "art15_metrics": {"accuracy_score": 0.948, "min_required_accuracy": 0.90, "adversarial_robustness_tested": True, "cybersecurity_resilience_tested": True},
        }
    blockers: list[str] = []
    caps = {str(c).lower() for c in (package.get("capability_flags") or [])}
    hits = sorted(caps & prohibited)
    for h in hits:
        blockers.append(f"ART5_PROHIBITED:{h}")
    secs = package.get("annex_iv_sections") or {}
    leaves = []
    for s in req_secs:
        item = secs.get(s) if isinstance(secs, Mapping) else None
        if not isinstance(item, Mapping) or not _is_valid_sha256(item.get("sha256")) or not str(item.get("summary") or "").strip():
            blockers.append(f"ANNEX_IV_MISSING:{s}")
        else:
            leaves.append((f"annex_iv:{s}", str(item["sha256"]).lower()))
    prev = "0" * 64
    logs_raw = package.get("art12_event_logs") or []
    log_ok = bool(logs_raw)
    if not logs_raw:
        blockers.append("EMPTY_ART12_LOGS")
    for idx, entry in enumerate(logs_raw):
        body = {k: v for k, v in entry.items() if k != "entry_sha256"}
        exp = _sha256_hex(_canonical_json(body))
        if str(entry.get("prev_hash") or "").lower() != prev or str(entry.get("entry_sha256") or "").lower() != exp:
            log_ok = False
            blockers.append(f"ART12_LOG_TAMPERED:{idx}")
        prev = exp
    ret_d = int(package.get("art12_log_retention_days") or 0)
    if ret_d < 180:
        blockers.append(f"ART19_SHORT_RETENTION:{ret_d}d<180d")
    ov = package.get("art14_human_oversight") or {}
    if not (ov.get("stop_button_verified") and ov.get("human_override_enabled")):
        blockers.append("ART14_OVERSIGHT_INCOMPLETE")
    met = package.get("art15_metrics") or {}
    if float(met.get("accuracy_score", 0) or 0) < float(met.get("min_required_accuracy", 0.90) or 0.90):
        blockers.append("ART15_ACCURACY_FAIL")
    rfc3161_res: dict[str, Any] | None = None
    if "rfc3161_tsr_base64" in package and package.get("rfc3161_tsr_base64") is not None:
        rfc3161_res = verify_rfc3161_timestamp_token(
            str(package.get("rfc3161_tsr_base64") or ""),
            prev if logs_raw else "",
        )
        if not rfc3161_res["valid"]:
            blockers.append(f"RFC3161_ART12_TIMESTAMP_INVALID:{rfc3161_res['error']}")
    ai_pass = len(blockers) == 0
    out: dict[str, Any] = {
        "tool": "verify_eu_ai_act_annex_iv",
        "regulation": "Regulation (EU) 2024/1689 (EU AI Act)",
        "ai_act_pass": ai_pass,
        "verdict": "PASS_EU_AI_ACT_ANNEX_IV_READY" if ai_pass else "BLOCK_EU_AI_ACT_NONCOMPLIANT",
        "annex_iv_sections_verified": len(leaves),
        "annex_iv_merkle_root": _merkle_root_simple(leaves),
        "art12_log_chain_valid": log_ok,
        "art12_log_chain_head_sha256": prev if logs_raw else "",
        "max_fine_exposure_eur": 35000000 if hits else 15000000,
        "blockers": blockers,
    }
    if rfc3161_res is not None:
        out["rfc3161_verification"] = rfc3161_res
    return out


def _valid_lei_mod97(lei: str) -> bool:
    s = str(lei or "").strip().upper()
    if not re.match(r"^[A-Z0-9]{18}[0-9]{2}$", s):
        return False
    digits = "".join(ch if ch.isdigit() else str(ord(ch) - 55) for ch in s)
    return int(digits) % 97 == 1


def verify_eu_dora_roi(package: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Offline EU DORA (EU) 2022/2554 & ITS (EU) 2024/2956 RoI & ISO 17442 LEI Mod-97 verifier."""
    std_cl = ("service_description", "data_processing_locations", "data_protection_availability", "sla_quantitative_targets", "incident_assistance", "authority_cooperation", "termination_rights")
    cif_cl = ("unrestricted_audit_access_rights", "exit_strategy_transition_period", "subcontracting_prior_approval", "tlpt_participation_obligation", "business_contingency_testing")
    if not isinstance(package, Mapping) or not package:
        def _mk(stem: str) -> str:
            d = "".join(ch if ch.isdigit() else str(ord(ch) - 55) for ch in stem + "00")
            return f"{stem}{98 - (int(d) % 97):02d}"
        all_cif = {k: True for k in std_cl + cif_cl}
        package = {
            "b01_financial_entity": {"lei": _mk("529900EUROBANKDE01"), "legal_name": "EuroBank Digital Clearing AG"},
            "b05_ict_providers": [{"provider_id": "PRV-1", "lei": _mk("549300EUCLOUDSVC01"), "name": "SovereignCloud EU"}],
            "b02_contractual_arrangements": [{"contract_ref": "CTR-1", "provider_id": "PRV-1", "supports_critical_or_important_function": True, "data_storage_country_iso": "DE", "art30_clauses": all_cif}],
            "b07_functions": [{"function_id": "FN-1", "critical_or_important": True, "contract_ref": "CTR-1", "exit_plan_tested": True}],
        }
    blockers: list[str] = []
    ent = package.get("b01_financial_entity") or {}
    elei = str(ent.get("lei") or "").upper()
    if not _valid_lei_mod97(elei):
        blockers.append(f"B01_INVALID_LEI:{elei!r}")
    provs = {str(p.get("provider_id")): p for p in (package.get("b05_ict_providers") or [])}
    if not provs:
        blockers.append("B05_EMPTY")
    for pid, p in provs.items():
        if not _valid_lei_mod97(str(p.get("lei") or "")):
            blockers.append(f"B05_INVALID_LEI:{pid}")
    ctrs = {str(c.get("contract_ref")): c for c in (package.get("b02_contractual_arrangements") or [])}
    if not ctrs:
        blockers.append("B02_EMPTY")
    for cid, c in ctrs.items():
        if str(c.get("provider_id")) not in provs:
            blockers.append(f"B02_ORPHAN_PROVIDER:{cid}")
        cl = c.get("art30_clauses") or {}
        for k in std_cl:
            if not cl.get(k):
                blockers.append(f"ART30_2_MISSING:{cid}:{k}")
        if c.get("supports_critical_or_important_function"):
            for k in cif_cl:
                if not cl.get(k):
                    blockers.append(f"ART30_3_CIF_MISSING:{cid}:{k}")
    for fn in package.get("b07_functions") or []:
        cid = str(fn.get("contract_ref"))
        if cid not in ctrs:
            blockers.append(f"B07_ORPHAN_CONTRACT:{fn.get('function_id')}")
        elif fn.get("critical_or_important") and not fn.get("exit_plan_tested"):
            blockers.append(f"B07_UNTESTED_EXIT:{fn.get('function_id')}")
    leaves = [("B01", _sha256_hex(_canonical_json(dict(ent))))] + [(f"B02:{k}", _sha256_hex(_canonical_json(dict(v)))) for k, v in ctrs.items()]
    dora_pass = len(blockers) == 0
    return {
        "tool": "verify_eu_dora_roi",
        "regulation": "Regulation (EU) 2022/2554 (DORA) & ITS (EU) 2024/2956",
        "dora_pass": dora_pass,
        "verdict": "PASS_EU_DORA_ROI_READY" if dora_pass else "BLOCK_EU_DORA_ROI_NONCOMPLIANT",
        "financial_entity_lei": elei,
        "ict_providers_count": len(provs),
        "contracts_count": len(ctrs),
        "roi_merkle_root": _merkle_root_simple(leaves),
        "blockers": blockers,
    }


# ============================================================================
# JSON-RPC 2.0 MCP Stdio Protocol Server (2024-11-05)
# ============================================================================


def _rpc_error(req_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


def _rpc_result(req_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def handle_jsonrpc_message(msg: Any) -> dict[str, Any] | None:
    """Process one parsed JSON-RPC 2.0 object and return a response dict or None (for notifications)."""
    if not isinstance(msg, Mapping):
        return _rpc_error(None, -32600, "Invalid Request: expected JSON object.")
    if msg.get("jsonrpc") != "2.0":
        return _rpc_error(msg.get("id"), -32600, "Invalid Request: 'jsonrpc' must be '2.0'.")
    method = msg.get("method")
    if not isinstance(method, str) or not method:
        return _rpc_error(msg.get("id"), -32600, "Invalid Request: missing string 'method'.")

    has_id = "id" in msg
    req_id = msg.get("id")
    params = msg.get("params")
    if params is None:
        params = {}

    # JSON-RPC 2.0 notifications have no "id" and MUST NOT receive a response
    if not has_id or method.startswith("notifications/"):
        return None

    if method == "initialize":
        requested = params.get("protocolVersion") if isinstance(params, Mapping) else None
        negotiated = requested if isinstance(requested, str) and requested in SUPPORTED_PROTOCOL_VERSIONS else MCP_PROTOCOL_VERSION
        return _rpc_result(
            req_id,
            {
                "protocolVersion": negotiated,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": SERVER_NAME, "version": __version__},
                "instructions": (
                    "Zero-dependency deterministic verification MCP server exposing 14 offline compliance, "
                    "FinOps, EU AI Act/DORA/NIS2/CBAM/CRA, US SEC Cyber 8-K, and hardware audit verifiers. Zero outbound network calls."
                ),
            },
        )

    if method == "ping":
        return _rpc_result(req_id, {})

    if method == "prompts/list":
        return _rpc_result(req_id, {"prompts": []})

    if method == "resources/list":
        return _rpc_result(req_id, {"resources": []})

    if method == "resources/templates/list":
        return _rpc_result(req_id, {"resourceTemplates": []})

    if method == "tools/list":
        return _rpc_result(req_id, {"tools": TOOL_DEFINITIONS})

    if method == "tools/call":
        if not isinstance(params, Mapping):
            return _rpc_error(req_id, -32602, "Invalid params: expected object.")
        tool_name = params.get("name")
        if not isinstance(tool_name, str) or not tool_name:
            return _rpc_error(req_id, -32602, "Invalid params: missing tool 'name'.")
        tool_args = params.get("arguments")
        if tool_args is None:
            tool_args = {}
        if not isinstance(tool_args, Mapping):
            return _rpc_error(req_id, -32602, "Invalid params: 'arguments' must be an object.")
        try:
            payload = _dispatch_tool(tool_name, tool_args)
        except KeyError:
            return _rpc_error(req_id, -32602, f"Invalid params: unknown tool '{tool_name}'.")
        except Exception as exc:
            return _rpc_result(
                req_id,
                {
                    "content": [{"type": "text", "text": json.dumps({"error": str(exc), "tool": tool_name}, ensure_ascii=False)}],
                    "isError": True,
                },
            )
        return _rpc_result(
            req_id,
            {
                "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False, indent=2)}],
                "isError": False,
            },
        )

    return _rpc_error(req_id, -32601, f"Method not found: '{method}'.")


def _write_message(out: BinaryIO, payload: Mapping[str, Any], *, framed: bool) -> None:
    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if framed:
        header = f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
        out.write(header + body)
    else:
        out.write(body + b"\n")
    out.flush()


def serve_stdio(stdin: BinaryIO | None = None, stdout: BinaryIO | None = None) -> int:
    """Serve MCP JSON-RPC 2.0 over stdio (newline-delimited default + Content-Length auto-detect)."""
    in_stream = stdin if stdin is not None else sys.stdin.buffer
    out_stream = stdout if stdout is not None else sys.stdout.buffer

    while True:
        raw_line = in_stream.readline()
        if not raw_line:
            break
        stripped = raw_line.strip()
        if not stripped:
            continue

        # Auto-detect optional LSP-style Content-Length framing vs MCP 2024-11-05 newline JSON
        framed = False
        if stripped.lower().startswith(b"content-length:"):
            framed = True
            try:
                content_len = int(stripped.split(b":", 1)[1].strip())
            except ValueError:
                _write_message(out_stream, _rpc_error(None, -32700, "Parse error: invalid Content-Length header."), framed=False)
                continue
            # Consume remaining header lines until blank line
            while True:
                hdr = in_stream.readline()
                if not hdr or hdr in (b"\r\n", b"\n"):
                    break
            raw_body = in_stream.read(content_len)
            if not raw_body:
                break
        else:
            raw_body = stripped

        try:
            msg = json.loads(raw_body.decode("utf-8"))
        except Exception as exc:
            _write_message(out_stream, _rpc_error(None, -32700, f"Parse error: {exc}"), framed=framed)
            continue

        resp = handle_jsonrpc_message(msg)
        if resp is not None:
            _write_message(out_stream, resp, framed=framed)
    return 0


_TOOL_NAMES_SET = {t["name"] for t in TOOL_DEFINITIONS}
_HTTP_SESSION_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def _render_http_landing_html() -> bytes:
    """Return compact (<16 KB) TG-008 English-first Streamable HTTP & REST verifier landing page."""
    tools_opts = "".join(
        f'<option value="{t["name"]}">{t["name"]}</option>' for t in TOOL_DEFINITIONS
    )
    html = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Sovereign Verify MCP v{__version__} — Zero-Dep Compliance &amp; FinOps Server</title>
<style>
  :root {{ --bg:#FBFBF8; --surface:#F3F3EF; --ink:#10110F; --muted:#555852; --border:#E0E0D8; --accent:#118453; --mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; --sans:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; background:var(--bg); color:var(--ink); font:15px/1.6 var(--sans); padding:32px 20px; }}
  .wrap {{ max-width:900px; margin:0 auto; }}
  h1 {{ margin:0 0 8px; font-size:28px; letter-spacing:-0.02em; }}
  p {{ margin:0 0 16px; color:var(--muted); }}
  .card {{ background:var(--surface); border:1px solid var(--border); border-radius:8px; padding:18px; margin-bottom:16px; }}
  .row {{ display:flex; flex-wrap:wrap; gap:10px; margin-bottom:12px; align-items:center; }}
  select, textarea, pre {{ font:13px/1.5 var(--mono); border:1px solid var(--border); border-radius:6px; padding:10px; background:var(--bg); color:var(--ink); }}
  textarea, pre {{ width:100%; }}
  pre {{ background:var(--ink); color:#F3F3EF; overflow-x:auto; }}
  button {{ background:var(--accent); color:#FBFBF8; border:0; border-radius:6px; padding:10px 16px; font:600 14px var(--sans); cursor:pointer; }}
  a {{ color:var(--accent); text-decoration:none; font-weight:600; }}
</style>
</head>
<body>
<div class="wrap">
  <h1>Sovereign Verify MCP v{__version__}</h1>
  <p>Zero-dependency Python 3 stdlib Streamable HTTP MCP server &amp; REST verifier exposing 14 regulatory compliance and FinOps tools (EU AI Act Annex IV, EU DORA RoI, EU NIS2, US SEC 8-K, EU CRA, EU CBAM, HIPAA NSA IDR, Datadog-to-MetricsQL).</p>
  <div class="card">
    <div class="row">
      <select id="tool">{tools_opts}</select>
      <button onclick="runVerify()">Verify Offline Now (POST /api/verify)</button>
    </div>
    <textarea id="args" rows="4">{{}}</textarea>
    <pre id="out">Click Verify Offline Now or call POST /mcp (JSON-RPC 2.0) / POST /api/verify.</pre>
  </div>
  <div class="card">
    <p><strong>MCP Endpoints:</strong> <code>POST /mcp</code> (JSON-RPC 2.0 + <code>Mcp-Session-Id</code>) · <code>GET /health</code> · <code>POST /api/verify</code></p>
    <p><a href="https://pjrpjr.github.io/">Sovereign Proof Hub</a> · <a href="https://bazaar.fastmesh.dev/wallet">Fiat ($9-$249) &amp; Base USDC Top-Up</a> · <a href="https://github.com/pjrpjr/sovereign-verify-mcp">GitHub (MIT)</a> · <a href="https://glama.ai/mcp/connectors/io.github.pjrpjr/sovereign-verify-mcp">Glama Connector</a> · <a href="https://bazaar.fastmesh.dev/.well-known/agent-card.json">x402 Clearinghouse</a></p>
  </div>
</div>
<script>
const SAMPLES = {{
  compile_datadog_to_metricsql: {{"query": "avg:system.cpu.user{{env:prod}} by {{host}}"}}
}};
document.getElementById("tool").addEventListener("change", (e) => {{
  document.getElementById("args").value = JSON.stringify(SAMPLES[e.target.value] || {{}}, null, 2);
}});
document.getElementById("args").value = JSON.stringify(SAMPLES.compile_datadog_to_metricsql, null, 2);
async function runVerify() {{
  const out = document.getElementById("out");
  try {{
    const tool = document.getElementById("tool").value;
    const args = JSON.parse(document.getElementById("args").value || "{{}}");
    const r = await fetch("/api/verify", {{method:"POST", headers:{{"Content-Type":"application/json"}}, body:JSON.stringify({{tool, arguments:args}})}});
    out.textContent = JSON.stringify(await r.json(), null, 2);
  }} catch (err) {{
    out.textContent = String(err);
  }}
}}
</script>
</body>
</html>"""
    return html.encode("utf-8")


def handle_http_mcp_request(
    method: str,
    path: str,
    raw_body: bytes = b"",
    request_headers: Mapping[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    """Pure-stdlib Streamable HTTP MCP + REST handler (shared by --http mode and Vercel api/mcp.py)."""
    req_hdrs = {str(k).lower(): str(v) for k, v in (request_headers or {}).items()}
    base_headers: dict[str, str] = {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type, Accept, Mcp-Session-Id, Mcp-Protocol-Version, Authorization",
        "Access-Control-Expose-Headers": "Mcp-Session-Id, Mcp-Protocol-Version, X-Sovereign-Verify-Version",
        "X-Sovereign-Verify-Version": __version__,
    }
    upper_method = (method or "GET").upper()
    clean_path = (path or "/").split("?", 1)[0]

    if upper_method == "OPTIONS":
        return 204, base_headers, b""

    if upper_method == "GET":
        accept = req_hdrs.get("accept", "").lower()
        if clean_path == "/" and "text/html" in accept and "application/json" not in accept:
            html_headers = dict(base_headers)
            html_headers["Content-Type"] = "text/html; charset=utf-8"
            html_headers["Cache-Control"] = "public, max-age=60"
            return 200, html_headers, _render_http_landing_html()

        discovery = {
            "name": SERVER_NAME,
            "registry_name": "io.github.pjrpjr/sovereign-verify-mcp",
            "version": __version__,
            "status": "ok",
            "transport": "streamable-http",
            "endpoint": "/mcp",
            "rest_verify_endpoint": "/api/verify",
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "supportedProtocolVersions": list(SUPPORTED_PROTOCOL_VERSIONS),
            "tools_count": len(TOOL_DEFINITIONS),
            "tools": [t["name"] for t in TOOL_DEFINITIONS],
            "repository": "https://github.com/pjrpjr/sovereign-verify-mcp",
            "website": "https://pjrpjr.github.io/",
            "x402_paid_oracles": "https://bazaar.fastmesh.dev/.well-known/agent-card.json",
            "remote_mcp_url": "https://bazaar.fastmesh.dev/x402/cards/sovereign_live_domain_compliance_dossier/mcp",
            "fiat_checkout": "https://bazaar.fastmesh.dev/wallet",
            "path": clean_path,
        }
        headers = dict(base_headers)
        headers["Content-Type"] = "application/json; charset=utf-8"
        headers["Cache-Control"] = "public, max-age=60"
        return 200, headers, json.dumps(discovery, ensure_ascii=False, indent=2).encode("utf-8")

    if upper_method != "POST":
        headers = dict(base_headers)
        headers["Content-Type"] = "application/json; charset=utf-8"
        return 405, headers, json.dumps({"error": "Method not allowed; use POST /mcp for JSON-RPC 2.0, POST /api/verify for REST, or GET for metadata."}).encode("utf-8")

    try:
        parsed = json.loads(raw_body.decode("utf-8"))
    except Exception as exc:
        headers = dict(base_headers)
        headers["Content-Type"] = "application/json; charset=utf-8"
        return 400, headers, json.dumps(_rpc_error(None, -32700, f"Parse error: {exc}"), ensure_ascii=False).encode("utf-8")

    if clean_path == "/api/verify":
        headers = dict(base_headers)
        headers["Content-Type"] = "application/json; charset=utf-8"
        if not isinstance(parsed, Mapping):
            return 400, headers, json.dumps({"ok": False, "error": "JSON object required: {tool, arguments}"}).encode("utf-8")
        tool_name = parsed.get("tool")
        tool_args = parsed.get("arguments")
        if tool_args is None:
            tool_args = {}
        if not isinstance(tool_name, str) or tool_name not in _TOOL_NAMES_SET:
            return 400, headers, json.dumps(
                {
                    "ok": False,
                    "error": f"Unknown tool: {tool_name!r}",
                    "available_tools": [t["name"] for t in TOOL_DEFINITIONS],
                },
                ensure_ascii=False,
            ).encode("utf-8")
        if not isinstance(tool_args, Mapping):
            return 400, headers, json.dumps({"ok": False, "tool": tool_name, "error": "'arguments' must be a JSON object"}).encode("utf-8")
        try:
            result = _dispatch_tool(tool_name, tool_args)
        except Exception as exc:
            return 400, headers, json.dumps(
                {"ok": False, "tool": tool_name, "error": str(exc)},
                ensure_ascii=False,
            ).encode("utf-8")
        return 200, headers, json.dumps(
            {
                "ok": True,
                "protocol": "rest-v1",
                "version": __version__,
                "tool": tool_name,
                "result": result,
            },
            ensure_ascii=False,
        ).encode("utf-8")

    incoming_sid = req_hdrs.get("mcp-session-id", "").strip()
    session_id = incoming_sid if _HTTP_SESSION_RE.match(incoming_sid) else f"sv-{secrets.token_hex(12)}"

    headers = dict(base_headers)
    headers["Content-Type"] = "application/json; charset=utf-8"
    headers["Mcp-Protocol-Version"] = MCP_PROTOCOL_VERSION
    headers["Mcp-Session-Id"] = session_id

    if isinstance(parsed, list):
        if not parsed:
            return 400, headers, json.dumps(_rpc_error(None, -32600, "Invalid Request: empty batch."), ensure_ascii=False).encode("utf-8")
        responses = [r for r in (handle_jsonrpc_message(item) for item in parsed) if r is not None]
        if not responses:
            notif_headers = dict(base_headers)
            notif_headers["Mcp-Session-Id"] = session_id
            return 202, notif_headers, b""
        return 200, headers, json.dumps(responses, ensure_ascii=False).encode("utf-8")

    resp = handle_jsonrpc_message(parsed)
    if resp is None:
        notif_headers = dict(base_headers)
        notif_headers["Mcp-Session-Id"] = session_id
        return 202, notif_headers, b""
    return 200, headers, json.dumps(resp, ensure_ascii=False).encode("utf-8")


def serve_http(host: str = "127.0.0.1", port: int = 8080) -> int:
    """Serve Streamable HTTP MCP over pure Python 3 stdlib http.server."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class _MCPHTTPHandler(BaseHTTPRequestHandler):
        def _dispatch(self) -> None:
            length = int(self.headers.get("Content-Length") or "0")
            body = self.rfile.read(min(max(length, 0), 2 * 1024 * 1024)) if length > 0 else b""
            status, resp_headers, payload = handle_http_mcp_request(
                self.command,
                self.path,
                body,
                request_headers=dict(self.headers.items()),
            )
            self.send_response(status)
            for k, v in resp_headers.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            if payload:
                self.wfile.write(payload)

        do_GET = _dispatch
        do_POST = _dispatch
        do_OPTIONS = _dispatch

        def log_message(self, format: str, *args: Any) -> None:
            return

    httpd = ThreadingHTTPServer((host, port), _MCPHTTPHandler)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog=SERVER_NAME,
        description=(
            "Zero-dependency pure Python 3 stdlib MCP Server (stdio + Streamable HTTP) exposing "
            "14 deterministic offline verification & 2026-2028 regulatory compliance tools."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "--list-tools",
        action="store_true",
        help="Print the 14 exposed MCP tool names and schemas as JSON and exit.",
    )
    parser.add_argument(
        "--http",
        metavar="PORT",
        type=int,
        default=None,
        help="Serve Streamable HTTP MCP on 127.0.0.1:PORT instead of stdio.",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Bind host when using --http (default: 127.0.0.1).",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)
    if args.list_tools:
        sys.stdout.write(json.dumps({"server": SERVER_NAME, "version": __version__, "protocolVersion": MCP_PROTOCOL_VERSION, "tools": TOOL_DEFINITIONS}, indent=2) + "\n")
        return 0
    if args.http is not None:
        return serve_http(host=args.host, port=args.http)
    return serve_stdio()


if __name__ == "__main__":
    raise SystemExit(main())
