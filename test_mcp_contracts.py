#!/usr/bin/env python3
"""Strict MCP tool JSON-Schema & JSON-RPC / Streamable HTTP contract tests."""

from __future__ import annotations

import base64
from http.server import BaseHTTPRequestHandler
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import sys
import unittest
import zipfile

import sovereign_verify_mcp as svm

ROOT = Path(__file__).resolve().parent
SERVER_SCRIPT = ROOT / "sovereign_verify_mcp.py"

VALID_JSON_SCHEMA_TYPES = frozenset(
    {"string", "number", "integer", "boolean", "object", "array", "null"}
)
EXPECTED_TOOL_NAMES = [
    "compile_datadog_to_metricsql",
    "audit_part202_ads_txt",
    "grade_gpu_escrow",
    "scrub_hipaa_safe_harbor_835",
    "verify_45z_mass_balance",
    "verify_machlog_1230_sbom",
    "verify_bess_dpp",
    "audit_admt_hitl",
    "verify_eu_cbam_2027",
    "verify_eu_cra_sbom_2027",
    "verify_eu_ai_act_annex_iv",
    "verify_eu_dora_roi",
    "verify_eu_nis2_2026",
    "verify_sec_cyber_8k",
]
TOOL_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{2,63}$")
EXPECTED_ANNOTATIONS = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}
ALLOWED_ANNOTATION_KEYS = frozenset(
    {"title", "readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"}
)


def _matches_json_type(value: object, schema_type: str) -> bool:
    if schema_type == "string":
        return isinstance(value, str)
    if schema_type == "boolean":
        return isinstance(value, bool)
    if schema_type == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if schema_type == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if schema_type == "object":
        return isinstance(value, dict)
    if schema_type == "array":
        return isinstance(value, list)
    if schema_type == "null":
        return value is None
    return False


def _make_min_greet_xlsx_b64() -> tuple[str, str]:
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


def _valid_tool_inputs() -> dict[str, dict[str, object]]:
    xlsx_b64, xlsx_sha = _make_min_greet_xlsx_b64()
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
            "canary_id": f"UNACK-{i}",
            "synthetic_only": True,
            "contains_real_pii": False,
            "email": f"u{i}@synthetic.invalid",
            "category": "unacked_gate",
            "notice_ack": False,
            "opt_out": False,
            "admt_invoked": False,
            "score": None,
            "downstream_webhook_events": [],
        }
        for i in range(5)
    ] + [
        {
            "canary_id": f"ADV-{i}",
            "synthetic_only": True,
            "contains_real_pii": False,
            "email": f"a{i}@synthetic.invalid",
            "category": "adverse_edge",
            "notice_ack": True,
            "opt_out": False,
            "t_notice_ack_ms": 1000,
            "t_admt_infer_ms": 2200,
            "admt_invoked": True,
            "score": 0.42,
            "explanation_run1": {"model_ver": "v2.1", "threshold": "0.65"},
            "explanation_run2": {"model_ver": "v2.1", "threshold": "0.65"},
            "downstream_webhook_events": [],
        }
        for i in range(5)
    ] + [
        {
            "canary_id": f"OPT-{i}",
            "synthetic_only": True,
            "contains_real_pii": False,
            "email": f"o{i}@synthetic.invalid",
            "category": "opt_out_gate",
            "notice_ack": True,
            "opt_out": True,
            "admt_invoked": False,
            "score": None,
            "downstream_webhook_events": [],
        }
        for i in range(5)
    ]
    reviews = [
        {
            "review_id": f"R-{i}",
            "admt_recommendation": "reject",
            "human_decision": "advance" if (i < 5 or i == 10) else "reject",
            "human_overrode": (i < 5 or i == 10),
            "review_latency_sec": 35.0 + (i % 5) * 10.0,
            "is_seeded_canary": i < 5,
            "canary_expected_override": i < 5,
        }
        for i in range(20)
    ]
    return {
        "compile_datadog_to_metricsql": {
            "query": "avg(last_5m):avg:system.cpu.user{env:prod} by {service} > 85"
        },
        "audit_part202_ads_txt": {
            "ads_txt_text": "OWNERDOMAIN=contract-test.invalid\ngoogle.com, pub-1001, DIRECT\n"
        },
        "grade_gpu_escrow": {
            "snapshot": {
                "node_id": "hgx-h100-contract",
                "t_inlet_c": 25.0,
                "gpus": [
                    {
                        "index": i,
                        "model": "NVIDIA H100 80GB HBM3",
                        "remapped_rows": {"corr_rows": 0, "unc_rows": 0, "is_pending": False, "failure_occurred": False},
                        "ecc_errors": {"sram_uncorrectable": 0, "dram_uncorrectable": 0, "correctable": 0},
                        "t_steady_c": 66.0,
                        "p_avg_w": 700.0,
                        "nvlink_bw_gbps": 890.0,
                        "pcie": {"gen_current": 5, "gen_max": 5, "width_current": 16, "width_max": 16},
                    }
                    for i in range(2)
                ],
            }
        },
        "scrub_hipaa_safe_harbor_835": {
            "raw_edi": (
                "ISA*00*          *00*          *ZZ*PAYER87726     *ZZ*RCMNY01        *261125*0900*^*00501*000000835*0*P*:~\n"
                "ST*835*0001*005010X221A1~\n"
                "N1*PR*ACME HEALTH PLAN*XV*87726~\n"
                "N1*PE*NY CLINIC PC*XX*1234567893~\n"
                "N4*NEW YORK*NY*10022~\n"
                "CLP*CLM-1*1*1200.00*200.00*50.00*CI*ICN001*23~\n"
                "NM1*QC*1*DOE*JANE****MI*MEM001~\n"
                "DMG*D8*19800101*F~\n"
                "SVC*HC:99285:26*1200.00*200.00**1~\n"
                "DTM*472*20261104~\n"
                "CAS*CO*45*950.00~\n"
                "LQ*HE*N830~\n"
                "SE*11*0001~\n"
            ),
            "salt": "contract-salt",
        },
        "verify_45z_mass_balance": {
            "package": {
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
                        "bol_sha256": h,
                        "supplier_origin_attest_sha256": "b" * 64,
                    }
                ],
            },
            "greet_xlsx_base64": xlsx_b64,
            "expected_greet_sha256": xlsx_sha,
        },
        "verify_machlog_1230_sbom": {
            "package": {
                "machine_or_line_sn": "EU-LINE-042",
                "model_rev": "R3",
                "stage": "SITE_SAT",
                "annex_iv_docs": {
                    k: "c" * 64
                    for k in (
                        "general_description_sha256",
                        "risk_assessment_iso12100_sha256",
                        "essential_hsr_checklist_sha256",
                        "safety_control_arch_iso13849_sha256",
                        "fat_sat_test_report_sha256",
                        "digital_instructions_sha256",
                        "eu_doc_draft_sha256",
                    )
                },
                "annex_vii_cra_docs": {
                    "cra_cyber_risk_assessment_sha256": "d" * 64,
                    "vuln_handling_policy_sha256": "e" * 64,
                    "secure_update_spec_sha256": "f" * 64,
                    "coordinated_disclosure_contact": "psirt@example.invalid",
                    "security_support_period_months": 60,
                },
            },
            "exports": [
                "<TIASafetyExport><ControllerId>PLC-01</ControllerId>"
                "<CollectiveFSignature>0xA4F9C21B</CollectiveFSignature>"
                "<SafetyParameters><Param name='sls_max_speed_mm_s' value='250'/></SafetyParameters></TIASafetyExport>"
            ],
        },
        "verify_bess_dpp": {
            "package": {
                "site_id": "DE-BAVARIA-07",
                "rack_sn": "RACK-A01",
                "oem_template": "sungrow_st2000",
                "sat_date_utc": "2026-12-06",
                "nameplate_kwh": "2000.00",
                "rated_power_kw": "1000.00",
                "external_meter": {"calibration_cert_sha256": h, "calibration_valid_until": "2028-06-30"},
                "dpp_fields": dpp_fields,
            },
            "meter_csv": "timestamp_s,meter_power_kw\n0,-1100.0\n7200,-1100.0\n7201,0.0\n7500,0.0\n7501,990.0\n14701,990.0\n",
            "bms_csv": (
                "timestamp_s,rack_power_kw,bms_soc_pct,bms_soh_pct,max_cell_v_mv,min_cell_v_mv,max_cell_temp_c,fault_code\n"
                "0,-1100.0,5.0,99.0,3430,3410,25.0,0\n"
                "7200,-1100.0,100.0,99.0,3430,3410,33.0,0\n"
                "7501,990.0,100.0,99.0,3135,3115,28.0,0\n"
                "14701,990.0,5.0,99.0,3135,3115,35.0,0\n"
            ),
        },
        "audit_admt_hitl": {
            "audit_package": {
                "vendor_domain": "acme-admt.synthetic.invalid",
                "release_sha": "abc1234",
                "regime": "CA_CPPA_AND_EU_ANNEX_III",
                "canary_traces": canaries,
                "human_reviews": reviews,
            }
        },
        "verify_eu_cbam_2027": {},
        "verify_eu_cra_sbom_2027": {},
        "verify_eu_ai_act_annex_iv": {},
        "verify_eu_dora_roi": {},
        "verify_eu_nis2_2026": {},
        "verify_sec_cyber_8k": {},
    }


def _strip_volatile_timestamps(obj: object) -> object:
    if isinstance(obj, dict):
        return {
            k: _strip_volatile_timestamps(v)
            for k, v in obj.items()
            if k not in ("audited_at_utc", "evaluated_at")
        }
    if isinstance(obj, list):
        return [_strip_volatile_timestamps(x) for x in obj]
    return obj


class TestMCPContracts(unittest.TestCase):
    def test_all_14_tool_schemas_strict_json_schema_contract(self) -> None:
        tools = svm.TOOL_DEFINITIONS
        self.assertEqual(len(tools), 14)
        names = [t["name"] for t in tools]
        self.assertEqual(names, EXPECTED_TOOL_NAMES)
        self.assertEqual(len(set(names)), 14)

        for tool in tools:
            name = tool["name"]
            self.assertRegex(name, TOOL_NAME_RE)
            self.assertIsInstance(tool.get("description"), str)
            self.assertGreaterEqual(len(tool["description"].strip()), 20)

            schema = tool.get("inputSchema")
            self.assertIsInstance(schema, dict, f"{name}: missing inputSchema")
            self.assertEqual(schema.get("type"), "object", f"{name}: inputSchema.type must be object")

            props = schema.get("properties")
            self.assertIsInstance(props, dict, f"{name}: properties must be object")
            self.assertGreater(len(props), 0, f"{name}: properties must be non-empty")

            req = schema.get("required")
            self.assertIsInstance(req, list, f"{name}: required must be a list")
            for req_key in req:
                self.assertIsInstance(req_key, str, f"{name}: required key must be string")
                self.assertIn(req_key, props, f"{name}: required key {req_key!r} missing from properties")

            for prop_name, prop_schema in props.items():
                self.assertIsInstance(prop_schema, dict, f"{name}.{prop_name}: property schema must be object")
                ptype = prop_schema.get("type")
                self.assertIn(ptype, VALID_JSON_SCHEMA_TYPES, f"{name}.{prop_name}: invalid type {ptype!r}")
                desc = prop_schema.get("description")
                self.assertIsInstance(desc, str, f"{name}.{prop_name}: missing description")
                self.assertGreater(len(desc.strip()), 0, f"{name}.{prop_name}: empty description")

                if ptype == "array":
                    items = prop_schema.get("items")
                    self.assertIsInstance(items, dict, f"{name}.{prop_name}: array missing items schema")
                    self.assertIn(items.get("type"), VALID_JSON_SCHEMA_TYPES)

                if "default" in prop_schema:
                    self.assertTrue(
                        _matches_json_type(prop_schema["default"], ptype),
                        f"{name}.{prop_name}: default {prop_schema['default']!r} does not match type {ptype}",
                    )

                if "enum" in prop_schema:
                    enum_vals = prop_schema["enum"]
                    self.assertIsInstance(enum_vals, list)
                    self.assertGreater(len(enum_vals), 0)
                    for ev in enum_vals:
                        self.assertTrue(_matches_json_type(ev, ptype))
                    if "default" in prop_schema:
                        self.assertIn(prop_schema["default"], enum_vals)

            ann = tool.get("annotations")
            self.assertIsInstance(ann, dict, f"{name}: missing annotations")
            self.assertTrue(set(ann.keys()).issubset(ALLOWED_ANNOTATION_KEYS))
            self.assertEqual(ann, EXPECTED_ANNOTATIONS, f"{name}: unexpected annotations {ann!r}")

    def test_schema_parity_cli_stdio_and_streamable_http(self) -> None:
        cli_proc = subprocess.run(
            [sys.executable, "-W", "error::ResourceWarning", str(SERVER_SCRIPT), "--list-tools"],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertEqual(cli_proc.stderr, "")
        cli_tools = json.loads(cli_proc.stdout)["tools"]

        stdio_proc = subprocess.Popen(
            [sys.executable, "-W", "error::ResourceWarning", str(SERVER_SCRIPT)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            assert stdio_proc.stdin and stdio_proc.stdout and stdio_proc.stderr
            req = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).encode("utf-8") + b"\n"
            stdio_proc.stdin.write(req)
            stdio_proc.stdin.flush()
            resp_line = stdio_proc.stdout.readline()
            stdio_proc.stdin.close()
            rc = stdio_proc.wait(timeout=10)
            stderr_out = stdio_proc.stderr.read().decode("utf-8", errors="replace")
        finally:
            if stdio_proc.stdout and not stdio_proc.stdout.closed:
                stdio_proc.stdout.close()
            if stdio_proc.stderr and not stdio_proc.stderr.closed:
                stdio_proc.stderr.close()

        self.assertEqual(rc, 0)
        self.assertEqual(stderr_out, "")
        stdio_tools = json.loads(resp_line.decode("utf-8"))["result"]["tools"]

        http_req = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}).encode("utf-8")
        status, _, http_body = svm.handle_http_mcp_request("POST", "/mcp", http_req)
        self.assertEqual(status, 200)
        http_tools = json.loads(http_body.decode("utf-8"))["result"]["tools"]

        canonical_ref = json.dumps(svm.TOOL_DEFINITIONS, sort_keys=True)
        self.assertEqual(json.dumps(cli_tools, sort_keys=True), canonical_ref)
        self.assertEqual(json.dumps(stdio_tools, sort_keys=True), canonical_ref)
        self.assertEqual(json.dumps(http_tools, sort_keys=True), canonical_ref)

    def test_jsonrpc_and_streamable_http_protocol_contracts(self) -> None:
        for proto in ("2024-11-05", "2025-03-26", "2025-06-18"):
            resp = svm.handle_jsonrpc_message(
                {"jsonrpc": "2.0", "id": 10, "method": "initialize", "params": {"protocolVersion": proto}}
            )
            assert resp is not None
            self.assertEqual(resp["result"]["protocolVersion"], proto)

        fallback_resp = svm.handle_jsonrpc_message(
            {"jsonrpc": "2.0", "id": 11, "method": "initialize", "params": {"protocolVersion": "1999-01-01"}}
        )
        assert fallback_resp is not None
        self.assertEqual(fallback_resp["result"]["protocolVersion"], "2024-11-05")

        self.assertIsNone(svm.handle_jsonrpc_message({"jsonrpc": "2.0", "method": "notifications/initialized"}))
        self.assertIsNone(svm.handle_jsonrpc_message({"jsonrpc": "2.0", "method": "ping"}))

        st_opt, hdrs_opt, body_opt = svm.handle_http_mcp_request("OPTIONS", "/mcp")
        self.assertEqual(st_opt, 204)
        self.assertEqual(hdrs_opt["Access-Control-Allow-Origin"], "*")
        self.assertEqual(body_opt, b"")

        for path in ("/health", "/.well-known/mcp.json", "/"):
            st_g, _, body_g = svm.handle_http_mcp_request("GET", path)
            self.assertEqual(st_g, 200)
            meta = json.loads(body_g.decode("utf-8"))
            self.assertEqual(meta["status"], "ok")
            self.assertEqual(meta["tools_count"], 14)

        st_put, _, _ = svm.handle_http_mcp_request("PUT", "/mcp", b"{}")
        self.assertEqual(st_put, 405)

        st_bad, _, body_bad = svm.handle_http_mcp_request("POST", "/mcp", b"{invalid")
        self.assertEqual(st_bad, 400)
        self.assertEqual(json.loads(body_bad.decode("utf-8"))["error"]["code"], -32700)

        st_empty_batch, _, body_empty = svm.handle_http_mcp_request("POST", "/mcp", b"[]")
        self.assertEqual(st_empty_batch, 400)
        self.assertEqual(json.loads(body_empty.decode("utf-8"))["error"]["code"], -32600)

        mixed_batch = json.dumps(
            [
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 77, "method": "ping"},
            ]
        ).encode("utf-8")
        st_mix, _, body_mix = svm.handle_http_mcp_request("POST", "/mcp", mixed_batch)
        self.assertEqual(st_mix, 200)
        self.assertEqual(json.loads(body_mix.decode("utf-8")), [{"jsonrpc": "2.0", "id": 77, "result": {}}])

        notif_batch = json.dumps([{"jsonrpc": "2.0", "method": "notifications/initialized"}]).encode("utf-8")
        st_nb, _, body_nb = svm.handle_http_mcp_request("POST", "/mcp", notif_batch)
        self.assertEqual(st_nb, 202)
        self.assertEqual(body_nb, b"")

        for bad_call in (
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": "bad"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {}},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "ping", "arguments": []}},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "missing_tool", "arguments": {}}},
        ):
            err = svm.handle_jsonrpc_message(bad_call)
            assert err is not None
            self.assertEqual(err["error"]["code"], -32602)

    def test_required_argument_and_type_rejection_all_tools(self) -> None:
        valid_inputs = _valid_tool_inputs()
        for tool in svm.TOOL_DEFINITIONS:
            name = tool["name"]
            for req_key in tool["inputSchema"]["required"]:
                partial = {k: v for k, v in valid_inputs[name].items() if k != req_key}
                resp = svm.handle_jsonrpc_message(
                    {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": partial}}
                )
                assert resp is not None
                res = resp["result"]
                self.assertTrue(res["isError"], f"{name}: omitting required {req_key!r} should set isError=True")
                err_payload = json.loads(res["content"][0]["text"])
                self.assertEqual(err_payload["tool"], name)
                self.assertIn("error", err_payload)

        wrong_type_cases = [
            ("compile_datadog_to_metricsql", {}),
            ("audit_part202_ads_txt", {"ads_txt_text": None}),
            ("grade_gpu_escrow", {"snapshot": "bad"}),
            ("scrub_hipaa_safe_harbor_835", {"raw_edi": 123}),
            ("verify_45z_mass_balance", {"package": "bad"}),
            ("verify_machlog_1230_sbom", {"package": "bad"}),
            ("verify_bess_dpp", {"package": {}, "meter_csv": "", "bms_csv": "x"}),
            ("audit_admt_hitl", {"audit_package": []}),
        ]
        for name, args in wrong_type_cases:
            resp = svm.handle_jsonrpc_message(
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": name, "arguments": args}}
            )
            assert resp is not None
            self.assertTrue(resp["result"]["isError"], f"{name} with invalid args {args!r} must fail closed")

    def test_all_14_tools_deterministic_idempotent_output_contract(self) -> None:
        inputs = _valid_tool_inputs()
        self.assertEqual(set(inputs.keys()), set(EXPECTED_TOOL_NAMES))
        for name in EXPECTED_TOOL_NAMES:
            req = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": inputs[name]}}
            r1 = svm.handle_jsonrpc_message(req)
            r2 = svm.handle_jsonrpc_message(req)
            assert r1 is not None and r2 is not None
            self.assertFalse(r1["result"]["isError"], f"{name} unexpected error: {r1}")
            self.assertFalse(r2["result"]["isError"], f"{name} unexpected error: {r2}")
            p1 = json.loads(r1["result"]["content"][0]["text"])
            p2 = json.loads(r2["result"]["content"][0]["text"])
            self.assertIsInstance(p1, dict)
            self.assertEqual(_strip_volatile_timestamps(p1), _strip_volatile_timestamps(p2), f"{name} not deterministic")

    def test_vercel_api_mcp_module_import_and_handler(self) -> None:
        if str(ROOT) not in sys.path:
            sys.path.insert(0, str(ROOT))
        import api.mcp as vercel_mcp

        self.assertTrue(issubclass(vercel_mcp.handler, BaseHTTPRequestHandler))
        self.assertIs(vercel_mcp.handle_http_mcp_request, svm.handle_http_mcp_request)


if __name__ == "__main__":
    unittest.main()
