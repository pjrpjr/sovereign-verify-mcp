#!/usr/bin/env python3
"""Pure-stdlib latency benchmark harness for all 14 sovereign-verify-mcp tools & transports."""

from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import math
from pathlib import Path
import subprocess
import sys
import time
from typing import Any, Callable
import zipfile

import sovereign_verify_mcp as svm

ROOT = Path(__file__).resolve().parent
SERVER_SCRIPT = ROOT / "sovereign_verify_mcp.py"


def _percentile_ms(sorted_ns: list[int], pct: float) -> float:
    if not sorted_ns:
        return 0.0
    if len(sorted_ns) == 1:
        return round(sorted_ns[0] / 1_000_000.0, 4)
    idx = (pct / 100.0) * (len(sorted_ns) - 1)
    lo = int(math.floor(idx))
    hi = min(lo + 1, len(sorted_ns) - 1)
    frac = idx - lo
    val_ns = sorted_ns[lo] + frac * (sorted_ns[hi] - sorted_ns[lo])
    return round(val_ns / 1_000_000.0, 4)


def _summarize_ns(samples_ns: list[int], errors: int = 0) -> dict[str, Any]:
    s = sorted(samples_ns)
    total_ns = sum(s)
    mean_ms = (total_ns / len(s)) / 1_000_000.0 if s else 0.0
    ops_per_sec = (len(s) * 1_000_000_000.0 / total_ns) if total_ns > 0 else 0.0
    return {
        "iterations": len(s),
        "errors": errors,
        "min_ms": round(s[0] / 1_000_000.0, 4) if s else 0.0,
        "p50_ms": _percentile_ms(s, 50.0),
        "p95_ms": _percentile_ms(s, 95.0),
        "p99_ms": _percentile_ms(s, 99.0),
        "max_ms": round(s[-1] / 1_000_000.0, 4) if s else 0.0,
        "mean_ms": round(mean_ms, 4),
        "ops_per_sec": round(ops_per_sec, 1),
    }


def _measure(fn: Callable[[], bool], iterations: int, warmup: int = 3) -> dict[str, Any]:
    for _ in range(max(1, warmup)):
        fn()
    samples: list[int] = []
    errors = 0
    for _ in range(iterations):
        t0 = time.perf_counter_ns()
        ok = fn()
        dt_ns = time.perf_counter_ns() - t0
        samples.append(dt_ns)
        if not ok:
            errors += 1
    return _summarize_ns(samples, errors=errors)


def _make_bench_xlsx_b64() -> tuple[str, str]:
    strings = ["Parameter", "Value", "Cached CI (gCO2e/MJ)", "Cached 45Z Credit ($/gal)"]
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
        '<row r="6"><c r="A6" t="s"><v>2</v></c><c r="B6"><f>18.42</f><v>18.42</v></c></row>'
        '<row r="7"><c r="A7" t="s"><v>3</v></c><c r="B7"><f>0.6316</f><v>0.6316</v></c></row>'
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
        for name, content in (
            ("xl/workbook.xml", wb_xml),
            ("xl/_rels/workbook.xml.rels", rels_xml),
            ("xl/sharedStrings.xml", ss_xml),
            ("xl/worksheets/sheet1.xml", sheet1_xml),
        ):
            zi = zipfile.ZipInfo(name, date_time=(2026, 1, 15, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(zi, content.encode("utf-8"))
    raw = buf.getvalue()
    return base64.b64encode(raw).decode("ascii"), hashlib.sha256(raw).hexdigest()


def _der_len(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _der_tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(content)) + content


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


def _build_bench_tsr(expected_sha256: str) -> tuple[bytes, bytes]:
    alg_sha256 = _der_tlv(0x30, _der_oid("2.16.840.1.101.3.4.2.1") + b"\x05\x00")
    alg_rsa = _der_tlv(0x30, _der_oid("1.2.840.113549.1.1.11") + b"\x05\x00")
    tst = _der_tlv(
        0x30,
        _der_tlv(0x02, b"\x01")
        + _der_oid("1.3.6.1.4.1.99999.1.1")
        + _der_tlv(0x30, alg_sha256 + _der_tlv(0x04, bytes.fromhex(expected_sha256)))
        + _der_tlv(0x02, b"\x01\x02\x03")
        + _der_tlv(0x18, b"20261207060000Z"),
    )
    digest = hashlib.sha256(tst).digest()
    attrs = _der_tlv(
        0xA0,
        _der_tlv(0x30, _der_oid("1.2.840.113549.1.9.3") + _der_tlv(0x31, _der_oid("1.2.840.113549.1.9.16.1.4")))
        + _der_tlv(0x30, _der_oid("1.2.840.113549.1.9.4") + _der_tlv(0x31, _der_tlv(0x04, digest))),
    )
    sid = _der_tlv(0x30, _der_tlv(0x30, _der_tlv(0x31, _der_tlv(0x30, _der_oid("2.5.4.3") + _der_tlv(0x0C, b"BenchTSA")))) + _der_tlv(0x02, b"\x01"))
    si = _der_tlv(0x30, _der_tlv(0x02, b"\x01") + sid + alg_sha256 + attrs + alg_rsa + _der_tlv(0x04, b"\xAA" * 32))
    eci = _der_tlv(0x30, _der_oid("1.2.840.113549.1.9.16.1.4") + _der_tlv(0xA0, _der_tlv(0x04, tst)))
    sd = _der_tlv(0x30, _der_tlv(0x02, b"\x03") + _der_tlv(0x31, alg_sha256) + eci + _der_tlv(0x31, si))
    tok = _der_tlv(0x30, _der_oid("1.2.840.113549.1.7.2") + _der_tlv(0xA0, sd))
    return _der_tlv(0x30, _der_tlv(0x30, _der_tlv(0x02, b"\x00")) + tok), tst


def _bench_payloads() -> dict[str, dict[str, Any]]:
    xlsx_b64, xlsx_sha = _make_bench_xlsx_b64()
    h = "a" * 64
    dpp_fields = {
        "battery_udi": "010426099988102121SN2026DE0042",
        "manufacturer_name": "Sungrow Power Supply Co., Ltd.",
        "manufacturer_eori_or_id": "DE9948271645012",
        "manufacturer_contact_address": "Munich, Germany",
        "manufacturing_facility_id": "PLANT-HF-04",
        "manufacturing_place_country": "Hefei, CN",
        "manufacturing_date_ym": "2026-09",
        "putting_into_service_date": "2026-12-06",
        "battery_category": "industrial_stationary_bess_gt_2kwh",
        "battery_model_id": "ST2000UX-2H-EU",
        "battery_mass_kg": "24800",
        "battery_status": "original",
        "warranty_period_months": "120",
        "economic_operator_eu_rep": "Sungrow Deutschland GmbH",
        "separate_collection_symbol": "AFFIXED",
        "heavy_metal_symbols": "NONE_LFP",
        "ce_marking_status": "CE_AFFIXED_2026",
        "eu_declaration_of_conformity_id": "EU-DOC-ST2000-2026-0042",
        "eu_declaration_of_conformity_sha256": h,
        "notified_body_id": "NB-0035",
        "conformity_test_reports_sha256": h,
        "extinguishing_agent_spec": "NOVEC-1230",
        "carbon_footprint_total_kgco2e_per_kwh": "64.8",
        "cf_raw_material_share_pct": "51.2",
        "cf_main_production_share_pct": "34.6",
        "cf_distribution_share_pct": "6.4",
        "cf_end_of_life_share_pct": "7.8",
        "carbon_footprint_performance_class": "Class B",
        "carbon_footprint_study_url_or_sha256": h,
        "carbon_footprint_methodology_ver": "EU-2023-1542-DA-2025",
        "carbon_footprint_notified_body_verif": "NB-0035-VER-881",
        "absolute_battery_carbon_footprint_kgco2e": "129600.0",
        "battery_chemistry": "LFP",
        "cathode_active_material": "LiFePO4",
        "anode_active_material": "Graphite",
        "electrolyte_composition": "LiPF6 carbonate",
        "hazardous_substances_list": "LiPF6",
        "critical_raw_materials_list": "Lithium, Graphite",
        "substance_safety_data_sheet_sha256": h,
        "dismantling_manual_sha256": h,
        "exploded_diagram_sha256": h,
        "spare_parts_catalog_ref": "https://spares.example/st2000",
        "safety_measures_handling_sha256": h,
        "end_user_waste_prevention_info": "EPR take-back",
        "repurposing_second_life_guidance": "SOH 70-80%",
        "bms_reset_and_diagnostics_protocol": "Modbus-TCP Art.14",
        "collection_and_recycling_scheme_id": "DE-EAR-992104",
        "module_replaceability_rating": "Bolted 1P16S",
        "rated_capacity_kwh": "2000.00",
        "nominal_voltage_v": "1331.2",
        "min_max_voltage_window_v": "1040-1497",
        "original_power_capability_kw": "1000.0",
        "expected_lifetime_cycles": "6000",
    }
    canaries = [
        {
            "canary_id": f"UNACK-{i}", "synthetic_only": True, "contains_real_pii": False,
            "email": f"u{i}@synthetic.invalid", "category": "unacked_gate",
            "notice_ack": False, "opt_out": False, "admt_invoked": False, "score": None, "downstream_webhook_events": [],
        }
        for i in range(5)
    ] + [
        {
            "canary_id": f"ADV-{i}", "synthetic_only": True, "contains_real_pii": False,
            "email": f"a{i}@synthetic.invalid", "category": "adverse_edge",
            "notice_ack": True, "opt_out": False, "t_notice_ack_ms": 1000, "t_admt_infer_ms": 2200,
            "admt_invoked": True, "score": 0.42,
            "explanation_run1": {"model_ver": "v2.1", "threshold": "0.65"},
            "explanation_run2": {"model_ver": "v2.1", "threshold": "0.65"},
            "downstream_webhook_events": [],
        }
        for i in range(5)
    ] + [
        {
            "canary_id": f"OPT-{i}", "synthetic_only": True, "contains_real_pii": False,
            "email": f"o{i}@synthetic.invalid", "category": "opt_out_gate",
            "notice_ack": True, "opt_out": True, "admt_invoked": False, "score": None, "downstream_webhook_events": [],
        }
        for i in range(5)
    ]
    reviews = [
        {
            "review_id": f"R-{i}", "admt_recommendation": "reject",
            "human_decision": "advance" if (i < 5 or i == 10) else "reject",
            "human_overrode": (i < 5 or i == 10), "review_latency_sec": 35.0 + (i % 5) * 10.0,
            "is_seeded_canary": i < 5, "canary_expected_override": i < 5,
        }
        for i in range(20)
    ]
    return {
        "compile_datadog_to_metricsql": {"query": "avg(last_5m):avg:system.cpu.user{env:prod,!host:canary*} by {service} > 85"},
        "audit_part202_ads_txt": {"ads_txt_text": "OWNERDOMAIN=bench.invalid\ngoogle.com, pub-1001, DIRECT\n"},
        "grade_gpu_escrow": {
            "snapshot": {
                "node_id": "hgx-h100-bench", "t_inlet_c": 25.0,
                "gpus": [
                    {
                        "index": i, "model": "NVIDIA H100 80GB HBM3",
                        "remapped_rows": {"corr_rows": 0, "unc_rows": 0, "is_pending": False, "failure_occurred": False},
                        "ecc_errors": {"sram_uncorrectable": 0, "dram_uncorrectable": 0, "correctable": 0},
                        "t_steady_c": 66.0, "p_avg_w": 700.0, "nvlink_bw_gbps": 890.0,
                        "pcie": {"gen_current": 5, "gen_max": 5, "width_current": 16, "width_max": 16},
                    }
                    for i in range(4)
                ],
            }
        },
        "scrub_hipaa_safe_harbor_835": {
            "raw_edi": (
                "ISA*00*          *00*          *ZZ*PAYER87726     *ZZ*RCMNY01        *261125*0900*^*00501*000000835*0*P*:~\n"
                "ST*835*0001*005010X221A1~\nN1*PR*ACME PLAN*XV*87726~\nN1*PE*NY PC*XX*1234567893~\nN4*NEW YORK*NY*10022~\n"
                "CLP*CLM-1*1*1200.00*200.00*50.00*CI*ICN001*23~\nNM1*QC*1*DOE*JANE****MI*MEM001~\nDMG*D8*19800101*F~\n"
                "SVC*HC:99285:26*1200.00*200.00**1~\nDTM*472*20261104~\nCAS*CO*45*950.00~\nLQ*HE*N830~\nSE*11*0001~\n"
            ),
            "salt": "bench-salt",
        },
        "verify_45z_mass_balance": {
            "package": {
                "quarter": "2026-Q4", "pwa_claimed": True, "facility": {"form637_id": "637-CF-88412"},
                "tank": {"opening_na_mt": "1200.50", "closing_na_mt": "980.25"},
                "production": {"eligible_gallons": "4000000", "yield_min_mt_per_gal": "0.0034"},
                "external_docs": {"form637_sha256": "1" * 64, "pfe_clean_sha256": "2" * 64, "pwa_payroll_docs": [], "emts_lcfs_docs": []},
                "feedstock_lots": [
                    {
                        "bol_id": "BOL-US-001", "origin_country": "US", "feedstock_type": "Used Cooking Oil",
                        "mass_mt": "14000.00", "port_of_loading": "Des Moines, IA",
                        "bol_sha256": h, "supplier_origin_attest_sha256": "b" * 64,
                    }
                ],
            },
            "greet_xlsx_base64": xlsx_b64,
            "expected_greet_sha256": xlsx_sha,
        },
        "verify_machlog_1230_sbom": {
            "package": {
                "machine_or_line_sn": "EU-LINE-042", "model_rev": "R3", "stage": "SITE_SAT",
                "annex_iv_docs": {
                    k: "c" * 64
                    for k in (
                        "general_description_sha256", "risk_assessment_iso12100_sha256",
                        "essential_hsr_checklist_sha256", "safety_control_arch_iso13849_sha256",
                        "fat_sat_test_report_sha256", "digital_instructions_sha256", "eu_doc_draft_sha256",
                    )
                },
                "annex_vii_cra_docs": {
                    "cra_cyber_risk_assessment_sha256": "d" * 64, "vuln_handling_policy_sha256": "e" * 64,
                    "secure_update_spec_sha256": "f" * 64, "coordinated_disclosure_contact": "psirt@example.invalid",
                    "security_support_period_months": 60,
                },
            },
            "exports": ["<TIASafetyExport><ControllerId>PLC-01</ControllerId><CollectiveFSignature>0xA4F9C21B</CollectiveFSignature><SafetyParameters><Param name='sls_max_speed_mm_s' value='250'/></SafetyParameters></TIASafetyExport>"],
        },
        "verify_bess_dpp": {
            "package": {
                "site_id": "DE-BAVARIA-07", "rack_sn": "RACK-A01", "oem_template": "sungrow_st2000",
                "sat_date_utc": "2026-12-06", "nameplate_kwh": "2000.00", "rated_power_kw": "1000.00",
                "external_meter": {"calibration_cert_sha256": h, "calibration_valid_until": "2028-06-30"},
                "dpp_fields": dpp_fields,
            },
            "meter_csv": "timestamp_s,meter_power_kw\n0,-1100.0\n7200,-1100.0\n7501,990.0\n14701,990.0\n",
            "bms_csv": (
                "timestamp_s,rack_power_kw,bms_soc_pct,bms_soh_pct,max_cell_v_mv,min_cell_v_mv,max_cell_temp_c,fault_code\n"
                "0,-1100.0,5.0,99.0,3430,3410,25.0,0\n7200,-1100.0,100.0,99.0,3430,3410,33.0,0\n"
                "7501,990.0,100.0,99.0,3135,3115,28.0,0\n14701,990.0,5.0,99.0,3135,3115,35.0,0\n"
            ),
        },
        "audit_admt_hitl": {
            "audit_package": {
                "vendor_domain": "acme-admt.synthetic.invalid", "release_sha": "abc1234",
                "regime": "CA_CPPA_AND_EU_ANNEX_III", "canary_traces": canaries, "human_reviews": reviews,
            }
        },
        "verify_eu_cbam_2027": {},
        "verify_eu_cra_sbom_2027": {},
        "verify_eu_ai_act_annex_iv": {},
        "verify_eu_dora_roi": {},
        "verify_eu_nis2_2026": {},
        "verify_sec_cyber_8k": {},
    }


def _bench_stdio(payloads: dict[str, dict[str, Any]], stdio_iterations: int) -> dict[str, Any]:
    cold_samples_ns: list[int] = []
    cold_errors = 0
    init_line = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}}).encode("utf-8") + b"\n"
    list_line = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}).encode("utf-8") + b"\n"

    for _ in range(stdio_iterations):
        t0 = time.perf_counter_ns()
        proc = subprocess.Popen(
            [sys.executable, "-W", "error::ResourceWarning", str(SERVER_SCRIPT)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            assert proc.stdin and proc.stdout and proc.stderr
            proc.stdin.write(init_line + list_line)
            proc.stdin.flush()
            r1 = proc.stdout.readline()
            r2 = proc.stdout.readline()
            proc.stdin.close()
            rc = proc.wait(timeout=10)
            err_txt = proc.stderr.read().decode("utf-8", errors="replace")
        finally:
            if proc.stdout and not proc.stdout.closed:
                proc.stdout.close()
            if proc.stderr and not proc.stderr.closed:
                proc.stderr.close()
        dt_ns = time.perf_counter_ns() - t0
        cold_samples_ns.append(dt_ns)
        if rc != 0 or err_txt or not r1 or not r2 or len(json.loads(r2)["result"]["tools"]) != 14:
            cold_errors += 1

    warm_samples_ns: list[int] = []
    warm_errors = 0
    proc = subprocess.Popen(
        [sys.executable, "-W", "error::ResourceWarning", str(SERVER_SCRIPT)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        assert proc.stdin and proc.stdout and proc.stderr
        req_id = 1
        for _ in range(stdio_iterations):
            for name, args in payloads.items():
                msg = json.dumps({"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": {"name": name, "arguments": args}}).encode("utf-8") + b"\n"
                req_id += 1
                t0 = time.perf_counter_ns()
                proc.stdin.write(msg)
                proc.stdin.flush()
                line = proc.stdout.readline()
                dt_ns = time.perf_counter_ns() - t0
                warm_samples_ns.append(dt_ns)
                if not line or json.loads(line)["result"]["isError"]:
                    warm_errors += 1
        proc.stdin.close()
        rc = proc.wait(timeout=10)
        err_txt = proc.stderr.read().decode("utf-8", errors="replace")
        if rc != 0 or err_txt:
            warm_errors += 1
    finally:
        if proc.stdout and not proc.stdout.closed:
            proc.stdout.close()
        if proc.stderr and not proc.stderr.closed:
            proc.stderr.close()

    return {
        "cold_start_init_plus_list": _summarize_ns(cold_samples_ns, errors=cold_errors),
        "warm_roundtrip_all_14_tools": _summarize_ns(warm_samples_ns, errors=warm_errors),
    }


def run_benchmarks(iterations: int = 100, stdio_iterations: int = 10, http_iterations: int = 50) -> dict[str, Any]:
    """Run deterministic in-process, RFC 3161, Streamable HTTP, and stdio subprocess benchmarks."""
    payloads = _bench_payloads()
    tool_metrics: dict[str, dict[str, Any]] = {}
    all_p50: list[float] = []
    all_p95: list[float] = []
    all_p99: list[float] = []

    for name, args in payloads.items():
        req = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args}}

        def _run(r: dict[str, Any] = req) -> bool:
            resp = svm.handle_jsonrpc_message(r)
            return resp is not None and not resp["result"]["isError"]

        stats = _measure(_run, iterations=iterations)
        tool_metrics[name] = stats
        all_p50.append(stats["p50_ms"])
        all_p95.append(stats["p95_ms"])
        all_p99.append(stats["p99_ms"])

    digest = hashlib.sha256(b"rfc3161-benchmark-target").hexdigest()
    tsr_der, tst_der = _build_bench_tsr(digest)
    tampered_tsr = bytearray(tsr_der)
    tampered_tsr[tsr_der.find(tst_der) + 12] ^= 0x01
    tampered_bytes = bytes(tampered_tsr)

    rfc_valid_stats = _measure(lambda: bool(svm.verify_rfc3161_der(tsr_der, digest)["valid"]), iterations=iterations)
    rfc_tamper_stats = _measure(lambda: not bool(svm.verify_rfc3161_der(tampered_bytes, digest)["valid"]), iterations=iterations)

    http_list_body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).encode("utf-8")
    http_call_body = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "verify_eu_cbam_2027", "arguments": {}}}).encode("utf-8")
    http_metrics = {
        "get_health": _measure(lambda: svm.handle_http_mcp_request("GET", "/health")[0] == 200, iterations=http_iterations),
        "post_tools_list": _measure(lambda: svm.handle_http_mcp_request("POST", "/mcp", http_list_body)[0] == 200, iterations=http_iterations),
        "post_tools_call_cbam": _measure(lambda: svm.handle_http_mcp_request("POST", "/mcp", http_call_body)[0] == 200, iterations=http_iterations),
    }

    stdio_metrics = _bench_stdio(payloads, stdio_iterations=stdio_iterations)
    slowest_name = max(tool_metrics, key=lambda k: tool_metrics[k]["p95_ms"])
    fastest_name = min(tool_metrics, key=lambda k: tool_metrics[k]["p50_ms"])

    return {
        "server": svm.SERVER_NAME,
        "version": svm.__version__,
        "python_version": sys.version.split()[0],
        "tools_benchmarked": len(tool_metrics),
        "iterations_per_tool": iterations,
        "inprocess_tools": tool_metrics,
        "inprocess_summary": {
            "median_tool_p50_ms": round(sorted(all_p50)[len(all_p50) // 2], 4),
            "max_tool_p95_ms": max(all_p95),
            "max_tool_p99_ms": max(all_p99),
            "slowest_tool_by_p95": slowest_name,
            "fastest_tool_by_p50": fastest_name,
            "total_errors": sum(m["errors"] for m in tool_metrics.values()),
        },
        "rfc3161_der_verify": {
            "valid_tsr": rfc_valid_stats,
            "tampered_1byte_reject": rfc_tamper_stats,
        },
        "streamable_http": http_metrics,
        "stdio_subprocess": stdio_metrics,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Latency benchmarks for sovereign-verify-mcp.")
    parser.add_argument("--iterations", type=int, default=100, help="In-process iterations per tool (default: 100).")
    parser.add_argument("--stdio-iterations", type=int, default=10, help="Stdio subprocess iterations (default: 10).")
    parser.add_argument("--http-iterations", type=int, default=50, help="HTTP handler iterations (default: 50).")
    parser.add_argument("--json", action="store_true", help="Output full benchmark metrics as JSON.")
    args = parser.parse_args(argv)

    report = run_benchmarks(
        iterations=args.iterations,
        stdio_iterations=args.stdio_iterations,
        http_iterations=args.http_iterations,
    )
    if args.json:
        sys.stdout.write(json.dumps(report, indent=2) + "\n")
    else:
        summary = report["inprocess_summary"]
        sys.stdout.write(
            f"sovereign-verify-mcp {report['version']} | tools={report['tools_benchmarked']} | "
            f"median_p50={summary['median_tool_p50_ms']}ms | max_p95={summary['max_tool_p95_ms']}ms "
            f"({summary['slowest_tool_by_p95']}) | errors={summary['total_errors']}\n"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
