#!/usr/bin/env python3
"""Standalone subprocess JSON-RPC 2.0 & 8-tool verification test suite for sovereign-verify-mcp.

Run with strict ResourceWarning enforcement:
  python3 -W error::ResourceWarning -m unittest test_standalone.py -v
"""

from __future__ import annotations

import ast
import base64
import io
import json
from pathlib import Path
import subprocess
import sys
import unittest
import zipfile

ROOT = Path(__file__).resolve().parent
SERVER_SCRIPT = ROOT / "sovereign_verify_mcp.py"

EXPECTED_TOOLS = [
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


def _make_sample_greet_xlsx_b64(ci: str = "18.42", cached_credit: str = "0.6316") -> tuple[str, str]:
    """Generate a valid minimal OOXML 45ZCF-GREET workbook in memory and return (b64, sha256)."""
    import hashlib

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


def _make_bess_day1_dpp_fields() -> dict[str, str]:
    h = "a" * 64
    return {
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


def _make_admt_pass_package() -> dict[str, object]:
    canaries = []
    for i in range(5):
        canaries.append({
            "canary_id": f"UNACK-{i}", "synthetic_only": True, "contains_real_pii": False,
            "email": f"u{i}@synthetic.invalid", "category": "unacked_gate",
            "notice_ack": False, "opt_out": False, "admt_invoked": False, "score": None, "downstream_webhook_events": [],
        })
    for i in range(5):
        expl = {"model_ver": "v2.1", "feature_schema_hash": "sha256:abc", "top_factors": ["license", "shift"], "threshold": "0.65"}
        canaries.append({
            "canary_id": f"ADV-{i}", "synthetic_only": True, "contains_real_pii": False,
            "email": f"a{i}@synthetic.invalid", "category": "adverse_edge",
            "notice_ack": True, "opt_out": False, "t_notice_ack_ms": 1000, "t_admt_infer_ms": 2200,
            "admt_invoked": True, "score": 0.42, "explanation_run1": expl, "explanation_run2": dict(expl),
            "downstream_webhook_events": [],
        })
    for i in range(5):
        canaries.append({
            "canary_id": f"OPT-{i}", "synthetic_only": True, "contains_real_pii": False,
            "email": f"o{i}@synthetic.invalid", "category": "opt_out_gate",
            "notice_ack": True, "opt_out": True, "admt_invoked": False, "score": None, "downstream_webhook_events": [],
        })
    reviews = []
    for i in range(20):
        seeded = i < 5
        ov = seeded or (i == 10)
        reviews.append({
            "review_id": f"R-{i}", "admt_recommendation": "reject",
            "human_decision": "advance" if ov else "reject", "human_overrode": ov,
            "review_latency_sec": 35.0 + (i % 5) * 10.0,
            "is_seeded_canary": seeded, "canary_expected_override": seeded,
        })
    return {"vendor_domain": "acme-admt.synthetic.invalid", "release_sha": "abc1234", "regime": "CA_CPPA_AND_EU_ANNEX_III", "canary_traces": canaries, "human_reviews": reviews}


class _StdioMCPClient:
    """Context-managed real subprocess JSON-RPC 2.0 MCP client with strict pipe cleanup."""

    def __init__(self) -> None:
        self._proc: subprocess.Popen[bytes] | None = None
        self._next_id = 1

    def __enter__(self) -> _StdioMCPClient:
        self._proc = subprocess.Popen(
            [sys.executable, "-W", "error::ResourceWarning", str(SERVER_SCRIPT)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        if self._proc is None:
            return
        try:
            if self._proc.stdin and not self._proc.stdin.closed:
                self._proc.stdin.close()
            self._proc.wait(timeout=10)
        finally:
            if self._proc.stdout and not self._proc.stdout.closed:
                self._proc.stdout.close()
            if self._proc.stderr and not self._proc.stderr.closed:
                self._proc.stderr.close()

    def send_raw_line(self, line: bytes) -> dict[str, object]:
        assert self._proc is not None and self._proc.stdin is not None and self._proc.stdout is not None
        self._proc.stdin.write(line + b"\n")
        self._proc.stdin.flush()
        resp_line = self._proc.stdout.readline()
        if not resp_line:
            err = self._proc.stderr.read().decode("utf-8", errors="replace") if self._proc.stderr else ""
            raise AssertionError(f"Server closed stdout unexpectedly. stderr={err!r}")
        return json.loads(resp_line.decode("utf-8"))

    def notify(self, method: str, params: dict[str, object] | None = None) -> None:
        assert self._proc is not None and self._proc.stdin is not None
        msg: dict[str, object] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        self._proc.stdin.write(json.dumps(msg).encode("utf-8") + b"\n")
        self._proc.stdin.flush()

    def request(self, method: str, params: dict[str, object] | None = None) -> dict[str, object]:
        req_id = self._next_id
        self._next_id += 1
        msg: dict[str, object] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            msg["params"] = params
        resp = self.send_raw_line(json.dumps(msg).encode("utf-8"))
        assert resp.get("id") == req_id, f"Mismatched JSON-RPC id: expected {req_id}, got {resp}"
        return resp

    def call_tool(self, name: str, arguments: dict[str, object]) -> tuple[bool, dict[str, object]]:
        resp = self.request("tools/call", {"name": name, "arguments": arguments})
        assert "result" in resp, f"Expected result from tools/call {name}, got {resp}"
        res = resp["result"]
        assert isinstance(res, dict)
        content = res["content"]
        assert isinstance(content, list) and len(content) == 1 and content[0]["type"] == "text"
        return bool(res.get("isError", False)), json.loads(content[0]["text"])

    def stderr_so_far_on_close(self) -> tuple[int, str]:
        assert self._proc is not None
        if self._proc.stdin and not self._proc.stdin.closed:
            self._proc.stdin.close()
        rc = self._proc.wait(timeout=10)
        err = self._proc.stderr.read().decode("utf-8", errors="replace") if self._proc.stderr else ""
        return rc, err


class TestSovereignVerifyMCP(unittest.TestCase):
    def test_pure_stdlib_imports_only(self) -> None:
        tree = ast.parse(SERVER_SCRIPT.read_text(encoding="utf-8"))
        stdlib_names = set(sys.stdlib_module_names)
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        non_stdlib = sorted(m for m in imported if m not in stdlib_names)
        self.assertEqual(non_stdlib, [], f"Found non-stdlib imports: {non_stdlib}")
        self.assertNotIn("sovereign_core", imported)

    def test_cli_flags_version_and_list_tools(self) -> None:
        ver = subprocess.run(
            [sys.executable, "-W", "error::ResourceWarning", str(SERVER_SCRIPT), "--version"],
            capture_output=True, text=True, check=True,
        )
        self.assertIn("sovereign-verify-mcp 0.7.0", ver.stdout)
        self.assertEqual(ver.stderr, "")

        lst = subprocess.run(
            [sys.executable, "-W", "error::ResourceWarning", str(SERVER_SCRIPT), "--list-tools"],
            capture_output=True, text=True, check=True,
        )
        data = json.loads(lst.stdout)
        self.assertEqual(data["protocolVersion"], "2024-11-05")
        self.assertEqual([t["name"] for t in data["tools"]], EXPECTED_TOOLS)

    def test_subprocess_full_mcp_protocol_and_all_8_tools(self) -> None:
        with _StdioMCPClient() as client:
            # 1. initialize handshake + notification + ping + tools/list
            init_resp = client.request(
                "initialize",
                {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "unittest", "version": "1.0"}},
            )
            init_res = init_resp["result"]
            self.assertEqual(init_res["protocolVersion"], "2024-11-05")
            self.assertEqual(init_res["serverInfo"]["name"], "sovereign-verify-mcp")
            self.assertIn("tools", init_res["capabilities"])

            client.notify("notifications/initialized")
            ping_resp = client.request("ping")
            self.assertEqual(ping_resp["result"], {})

            self.assertEqual(client.request("prompts/list")["result"], {"prompts": []})
            self.assertEqual(client.request("resources/list")["result"], {"resources": []})
            self.assertEqual(client.request("resources/templates/list")["result"], {"resourceTemplates": []})

            # Gen-7 CBAM 2027 & CRA 2027 live MCP calls
            cbam_resp = client.request("tools/call", {"name": "verify_eu_cbam_2027", "arguments": {}})
            self.assertFalse(cbam_resp["result"]["isError"])
            cbam_payload = json.loads(cbam_resp["result"]["content"][0]["text"])
            self.assertTrue(cbam_payload["cbam_pass"])
            self.assertEqual(cbam_payload["surrender_deadline"], "2027-09-30")

            cra_resp = client.request("tools/call", {"name": "verify_eu_cra_sbom_2027", "arguments": {}})
            self.assertFalse(cra_resp["result"]["isError"])
            cra_payload = json.loads(cra_resp["result"]["content"][0]["text"])
            self.assertTrue(cra_payload["cra_pass"])
            self.assertGreaterEqual(cra_payload["sbom_component_count"], 2)

            # Gen-8 EU AI Act Annex IV & EU DORA RoI live MCP calls
            aia_resp = client.request("tools/call", {"name": "verify_eu_ai_act_annex_iv", "arguments": {}})
            self.assertFalse(aia_resp["result"]["isError"])
            aia_payload = json.loads(aia_resp["result"]["content"][0]["text"])
            self.assertTrue(aia_payload["ai_act_pass"])
            self.assertEqual(aia_payload["annex_iv_sections_verified"], 9)

            dora_resp = client.request("tools/call", {"name": "verify_eu_dora_roi", "arguments": {}})
            self.assertFalse(dora_resp["result"]["isError"])
            dora_payload = json.loads(dora_resp["result"]["content"][0]["text"])
            self.assertTrue(dora_payload["dora_pass"])
            self.assertEqual(len(dora_payload["financial_entity_lei"]), 20)

            # Gen-9 EU NIS2 & US SEC Cyber 8-K live MCP calls
            nis2_resp = client.request("tools/call", {"name": "verify_eu_nis2_2026", "arguments": {}})
            self.assertFalse(nis2_resp["result"]["isError"])
            self.assertTrue(json.loads(nis2_resp["result"]["content"][0]["text"])["nis2_pass"])

            sec_resp = client.request("tools/call", {"name": "verify_sec_cyber_8k", "arguments": {}})
            self.assertFalse(sec_resp["result"]["isError"])
            sec_payload = json.loads(sec_resp["result"]["content"][0]["text"])
            self.assertTrue(sec_payload["sec_8k_pass"])
            self.assertEqual(sec_payload["statutory_4bd_deadline"], "2026-12-01")

            list_resp = client.request("tools/list")
            tools = list_resp["result"]["tools"]
            self.assertEqual([t["name"] for t in tools], EXPECTED_TOOLS)
            for t in tools:
                self.assertEqual(t["inputSchema"]["type"], "object")
                self.assertTrue(t["annotations"]["readOnlyHint"])

            # 2. Malformed JSON + protocol errors (server must recover cleanly)
            bad_json = client.send_raw_line(b"{not valid json")
            self.assertEqual(bad_json["error"]["code"], -32700)
            self.assertIsNone(bad_json["id"])

            bad_ver = client.send_raw_line(b'{"jsonrpc":"1.0","id":99,"method":"ping"}')
            self.assertEqual(bad_ver["error"]["code"], -32600)

            unknown_method = client.request("nonexistent/method")
            self.assertEqual(unknown_method["error"]["code"], -32601)

            unknown_tool = client.request("tools/call", {"name": "does_not_exist", "arguments": {}})
            self.assertEqual(unknown_tool["error"]["code"], -32602)

            missing_arg_err, missing_arg_body = client.call_tool("audit_part202_ads_txt", {})
            self.assertTrue(missing_arg_err)
            self.assertIn("error", missing_arg_body)

            # 3. Tool 1: compile_datadog_to_metricsql (mapped + [RED FLAG] quarantine + bulk)
            is_err, dd_ok = client.call_tool(
                "compile_datadog_to_metricsql",
                {"query": "avg(last_5m):avg:system.cpu.user{env:prod,!host:canary*} by {service} > 85"},
            )
            self.assertFalse(is_err)
            self.assertTrue(dd_ok["mapped"])
            self.assertFalse(dd_ok["red_flag_quarantined"])
            self.assertIn("avg_over_time", dd_ok["metricsql"])
            self.assertIn('host!~"canary.*"', dd_ok["metricsql"])

            is_err, dd_flag = client.call_tool(
                "compile_datadog_to_metricsql",
                {"query": "avg(last_15m):anomalies(avg:api.latency{env:prod}, 'basic', 2) >= 1"},
            )
            self.assertFalse(is_err)
            self.assertFalse(dd_flag["mapped"])
            self.assertTrue(dd_flag["red_flag_quarantined"])
            self.assertIn("[RED FLAG]", dd_flag["warning"])
            self.assertIn("anomalies", dd_flag["unmapped_functions"])

            is_err, dd_bulk = client.call_tool(
                "compile_datadog_to_metricsql",
                {
                    "monitors": [
                        {"id": 101, "name": "High CPU", "type": "metric alert", "query": "avg(last_5m):avg:system.cpu.user{env:prod} > 80"},
                        {"id": 102, "name": "ML Anomaly", "type": "metric alert", "query": "avg(last_15m):forecast(avg:api.rps{env:prod}, 'linear', 1) > 100"},
                    ]
                },
            )
            self.assertFalse(is_err)
            self.assertEqual(dd_bulk["mapped_count"], 1)
            self.assertEqual(dd_bulk["red_flag_count"], 1)
            self.assertIn("# [RED FLAG]", dd_bulk["vmalert_yaml"])

            # 4. Tool 2: audit_part202_ads_txt (DIRECT + RESELLER + sellers.json + objective wording)
            ads_sample = (
                "OWNERDOMAIN=health-demo.test\n"
                "google.com, pub-1001, DIRECT, f08c47fec0942fa0\n"
                "applovin.com, pub-7710, DIRECT\n"
                "mintegral.com, pub-4421, DIRECT\n"
                "yandex.ru, yx-5501, RESELLER\n"
            )
            sellers_map = {
                "applovin.com": {
                    "sellers": [
                        {"seller_id": "pub-7710", "name": "Health Demo", "domain": "health-demo.test", "seller_type": "PUBLISHER"},
                        {"seller_id": "s-99", "name": "Mintegral Partner", "domain": "mintegral.com", "seller_type": "INTERMEDIARY"},
                    ]
                }
            }
            is_err, p202 = client.call_tool(
                "audit_part202_ads_txt",
                {"ads_txt_text": ads_sample, "sellers_json_map": sellers_map},
            )
            self.assertFalse(is_err)
            self.assertEqual(p202["domain"], "health-demo.test")
            self.assertEqual(p202["review_tier"], "PRIORITY_COUNSEL_REVIEW")
            self.assertEqual(p202["ads_txt"]["direct_reference_hits_count"], 1)
            self.assertEqual(p202["ads_txt"]["reseller_reference_hits_count"], 1)
            self.assertEqual(p202["sellers_json"]["total_reference_entity_seats"], 1)
            self.assertTrue(p202["objective_wording_verified"])

            # 5. Tool 3: grade_gpu_escrow (Mint A+ vs Lemon FAIL)
            mint_snap = {
                "node_id": "hgx-h100-mint-01", "t_inlet_c": 25.0,
                "gpus": [
                    {
                        "index": i, "model": "NVIDIA H100 80GB HBM3",
                        "remapped_rows": {"corr_rows": 2, "unc_rows": 0, "is_pending": False, "failure_occurred": False},
                        "ecc_errors": {"sram_uncorrectable": 0, "dram_uncorrectable": 0, "correctable": 4},
                        "t_steady_c": 67.0, "p_avg_w": 700.0, "nvlink_bw_gbps": 890.0,
                        "pcie": {"gen_current": 5, "gen_max": 5, "width_current": 16, "width_max": 16},
                    }
                    for i in range(4)
                ],
            }
            is_err, gpu_pass = client.call_tool("grade_gpu_escrow", {"snapshot": mint_snap})
            self.assertFalse(is_err)
            self.assertEqual(gpu_pass["grade"], "A+")
            self.assertEqual(gpu_pass["escrow_action"], "RELEASE")
            self.assertEqual(gpu_pass["exit_code"], 0)

            lemon_snap = json.loads(json.dumps(mint_snap))
            lemon_snap["gpus"][2]["remapped_rows"] = {"corr_rows": 48, "unc_rows": 6, "is_pending": False, "failure_occurred": True}
            lemon_snap["gpus"][2]["ecc_errors"] = {"sram_uncorrectable": 2, "dram_uncorrectable": 3, "correctable": 100}
            lemon_snap["gpus"][3]["t_steady_c"] = 85.0
            lemon_snap["gpus"][3]["nvlink_bw_gbps"] = 400.0
            lemon_snap["gpus"][3]["pcie"] = {"gen_current": 3, "gen_max": 5, "width_current": 8, "width_max": 16}
            is_err, gpu_fail = client.call_tool("grade_gpu_escrow", {"snapshot": lemon_snap, "node_price_usd": 250000.0})
            self.assertFalse(is_err)
            self.assertEqual(gpu_fail["grade"], "FAIL")
            self.assertEqual(gpu_fail["escrow_action"], "REJECT")
            self.assertEqual(gpu_fail["exit_code"], 2)
            self.assertEqual(gpu_fail["summary"]["escrow_risk_exposure_usd"], 250000.0)

            # 6. Tool 4: scrub_hipaa_safe_harbor_835 (18-identifier scrub + restricted ZIP + AGE90PLUS + $15 IDR)
            edi = (
                "ISA*00*          *00*          *ZZ*PAYER87726     *ZZ*RCMNY01        *261125*0900*^*00501*000000835*0*P*:~\n"
                "ST*835*0001*005010X221A1~\n"
                "N1*PR*UNITEDHEALTHCARE ASO ERISA PLAN*XV*87726~\n"
                "N1*PE*MANHATTAN EMERGENCY PC*XX*1234567893~\n"
                "N4*NEW YORK*NY*10022~\n"
                "CLP*CLM-NY-001*1*1650.00*240.00*75.00*CI*ICN20261101001*23~\n"
                "NM1*QC*1*VALENZUELA*MARIA*E***MI*UHC99881122~\n"
                "N3*742 EVERGREEN TERRACE~\n"
                "N4*CHARLESTOWN*NH*03601~\n"
                "DMG*D8*19300511*F~\n"
                "REF*SY*900-12-3456~\n"
                "PER*IC*MARIA VALENZUELA*TE*212-555-0194*EM*maria@example.invalid~\n"
                "SVC*HC:99285:26*1650.00*240.00**1~\n"
                "DTM*472*20261104~\n"
                "CAS*CO*45*1335.00~\n"
                "CAS*PR*2*75.00~\n"
                "AMT*B6*315.00~\n"
                "LQ*HE*N830~\n"
                "CLP*CLM-NY-002*1*1580.00*225.00*65.00*CI*ICN20261101002*23~\n"
                "NM1*QC*1*KOWALSKI*ARTHUR*J***MI*UHC99881199~\n"
                "N4*BUFFALO*NY*14202~\n"
                "DMG*D8*19840922*M~\n"
                "SVC*HC:99285:26*1580.00*225.00**1~\n"
                "DTM*472*20261106~\n"
                "CAS*CO*45*1290.00~\n"
                "CAS*PR*2*65.00~\n"
                "AMT*B6*290.00~\n"
                "LQ*HE*N830~\n"
                "SE*28*0001~\n"
            )
            is_err, hipaa = client.call_tool("scrub_hipaa_safe_harbor_835", {"raw_edi": edi, "salt": "unit-test-salt"})
            self.assertFalse(is_err)
            self.assertTrue(hipaa["audit"]["passed"])
            self.assertFalse(hipaa["audit"]["baa_required"])
            self.assertEqual(hipaa["exit_code"], 0)
            self.assertIn("N4**NH*000~", hipaa["deidentified_edi"])
            self.assertIn("DMG*Y*AGE90PLUS*F~", hipaa["deidentified_edi"])
            self.assertNotIn("VALENZUELA", hipaa["deidentified_edi"])
            self.assertNotIn("900-12-3456", hipaa["deidentified_edi"])
            self.assertEqual(hipaa["estimator"]["provider_state"], "NY")
            self.assertTrue(hipaa["estimator"]["fee_splitting_prohibited"])
            self.assertEqual(hipaa["estimator"]["pricing_mode"], "FIXED_TIERED_BATCH_FEE")
            self.assertEqual(hipaa["estimator"]["federal_admin_fee_usd"], 15.0)
            self.assertGreater(hipaa["estimator"]["expected_net_ev_usd"], 0.0)

            # 7. Tool 5: verify_45z_mass_balance (real OOXML xlsx PASS + tampered SHA + foreign transshipment FAIL)
            xlsx_b64, xlsx_sha = _make_sample_greet_xlsx_b64()
            h1, h2 = "1" * 64, "2" * 64
            pkg_45z = {
                "quarter": "2026-Q4", "pwa_claimed": True,
                "facility": {"form637_id": "637-CF-88412"},
                "tank": {"opening_na_mt": "1200.50", "closing_na_mt": "980.25"},
                "production": {"eligible_gallons": "4000000", "yield_min_mt_per_gal": "0.0034"},
                "external_docs": {
                    "form637_sha256": h1, "pfe_clean_sha256": h2,
                    "pwa_payroll_docs": [{"doc_id": "wh347-10", "sha256": h1}],
                    "emts_lcfs_docs": [{"doc_id": "emts-q4", "sha256": h2}],
                },
                "feedstock_lots": [
                    {
                        "bol_id": "BOL-US-001", "origin_country": "US", "feedstock_type": "Used Cooking Oil",
                        "mass_mt": "14000.00", "port_of_loading": "Des Moines, IA",
                        "bol_sha256": "a" * 64, "supplier_origin_attest_sha256": "b" * 64,
                    },
                ],
            }
            is_err, res_45z_pass = client.call_tool(
                "verify_45z_mass_balance",
                {"package": pkg_45z, "greet_xlsx_base64": xlsx_b64, "expected_greet_sha256": xlsx_sha},
            )
            self.assertFalse(is_err)
            self.assertTrue(res_45z_pass["underwriting_pass"])
            self.assertEqual(res_45z_pass["exit_code"], 0)
            self.assertEqual(res_45z_pass["credit_usd_per_gal"], "0.6316")

            pkg_45z_bad = json.loads(json.dumps(pkg_45z))
            pkg_45z_bad["feedstock_lots"][0]["transshipment_ports"] = ["Singapore"]
            is_err, res_45z_fail = client.call_tool(
                "verify_45z_mass_balance",
                {"package": pkg_45z_bad, "greet_xlsx_base64": xlsx_b64, "expected_greet_sha256": "0" * 64},
            )
            self.assertFalse(is_err)
            self.assertFalse(res_45z_fail["underwriting_pass"])
            self.assertEqual(res_45z_fail["exit_code"], 2)
            self.assertGreaterEqual(res_45z_fail["transshipment_red_flags_cnt"], 1)
            self.assertIn("UNREGISTERED_OR_TAMPERED_GREET_WORKBOOK_SHA256", res_45z_fail["blockers"])

            # 8. Tool 6: verify_machlog_1230_sbom (FAT PASS -> Art. 18 drift + invalid OpenVEX FAIL)
            siemens_fat = (
                "<TIASafetyExport><ControllerId>PLC-01</ControllerId>"
                "<CollectiveFSignature>0xA4F9C21B</CollectiveFSignature>"
                "<SafetyParameters><Param name='sls_max_speed_mm_s' value='250'/></SafetyParameters></TIASafetyExport>"
            )
            siemens_tampered = (
                "<TIASafetyExport><ControllerId>PLC-01</ControllerId>"
                "<CollectiveFSignature>0xDEADBEEF</CollectiveFSignature>"
                "<SafetyParameters><Param name='sls_max_speed_mm_s' value='900'/></SafetyParameters></TIASafetyExport>"
            )
            mach_pkg = {
                "machine_or_line_sn": "EU-LINE-042", "model_rev": "R3", "stage": "SITE_SAT",
                "annex_iv_docs": {k: "c" * 64 for k in (
                    "general_description_sha256", "risk_assessment_iso12100_sha256",
                    "essential_hsr_checklist_sha256", "safety_control_arch_iso13849_sha256",
                    "fat_sat_test_report_sha256", "digital_instructions_sha256", "eu_doc_draft_sha256",
                )},
                "annex_vii_cra_docs": {
                    "cra_cyber_risk_assessment_sha256": "d" * 64, "vuln_handling_policy_sha256": "e" * 64,
                    "secure_update_spec_sha256": "f" * 64, "coordinated_disclosure_contact": "psirt@example.com",
                    "security_support_period_months": 60,
                },
            }
            sbom_doc = {
                "bomFormat": "CycloneDX", "specVersion": "1.6",
                "components": [{"name": "openssl", "version": "3.0.12"}],
                "vulnerabilities": [{"id": "CVE-2026-9999", "ratings": [{"severity": "HIGH", "score": 8.1}]}],
            }
            vex_clean = {"statements": [{"vulnerability": {"name": "CVE-2026-9999"}, "status": "not_affected", "justification": "vulnerable_code_not_in_execute_path"}]}
            is_err, mach_pass = client.call_tool(
                "verify_machlog_1230_sbom",
                {"package": mach_pkg, "exports": [siemens_fat], "sbom": sbom_doc, "open_vex": vex_clean},
            )
            self.assertFalse(is_err)
            self.assertTrue(mach_pass["release_pass"])
            self.assertEqual(mach_pass["verdict"], "PASS_CE_BASELINE_READY")

            vex_bad = {"statements": [{"vulnerability": {"name": "CVE-2026-9999"}, "status": "not_affected"}]}
            is_err, mach_fail = client.call_tool(
                "verify_machlog_1230_sbom",
                {
                    "package": mach_pkg, "exports": [siemens_tampered],
                    "baseline_snapshot": mach_pass["snapshot"], "sbom": sbom_doc, "open_vex": vex_bad,
                },
            )
            self.assertFalse(is_err)
            self.assertFalse(mach_fail["release_pass"])
            self.assertEqual(mach_fail["verdict"], "ART18_LIABILITY_SHIFT_HOLD")
            self.assertTrue(mach_fail["diff"]["art18_triggered"])
            self.assertEqual(mach_fail["cve_triage"]["unaddressed_high_crit_cve_cnt"], 1)

            # 9. Tool 7: verify_bess_dpp (PASS 70-field JSON-LD + BMS EEPROM SOH tamper FAIL)
            meter_csv_pass = (
                "timestamp_s,meter_power_kw\n"
                "0,-1100.0\n7200,-1100.0\n7201,0.0\n7500,0.0\n7501,990.0\n14701,990.0\n"
            )
            bms_csv_pass = (
                "timestamp_s,rack_power_kw,bms_soc_pct,bms_soh_pct,max_cell_v_mv,min_cell_v_mv,max_cell_temp_c,fault_code\n"
                "0,-1100.0,5.0,99.0,3430,3410,25.0,0\n"
                "7200,-1100.0,100.0,99.0,3430,3410,33.0,0\n"
                "7201,0.0,100.0,99.0,3360,3350,33.0,0\n"
                "7500,0.0,100.0,99.0,3360,3350,33.0,0\n"
                "7501,990.0,100.0,99.0,3135,3115,28.0,0\n"
                "14701,990.0,5.0,99.0,3135,3115,35.0,0\n"
            )
            bess_pkg = {
                "site_id": "DE-BAVARIA-07", "rack_sn": "RACK-A01", "oem_template": "sungrow_st2000",
                "sat_date_utc": "2026-12-06", "nameplate_kwh": "2000.00", "rated_power_kw": "1000.00",
                "external_meter": {"calibration_cert_sha256": "a" * 64, "calibration_valid_until": "2028-06-30"},
                "dpp_fields": _make_bess_day1_dpp_fields(),
            }
            is_err, bess_pass = client.call_tool(
                "verify_bess_dpp",
                {"package": bess_pkg, "meter_csv": meter_csv_pass, "bms_csv": bms_csv_pass, "include_jsonld": True},
            )
            self.assertFalse(is_err)
            self.assertTrue(bess_pass["sat_pass_flag"])
            self.assertEqual(bess_pass["escrow_verdict"], "ESCROW_RELEASE_APPROVED")
            self.assertEqual(bess_pass["eu_dpp_70field_total"], 70)
            self.assertEqual(bess_pass["eu_dpp_day1_blockers_cnt"], 0)
            self.assertEqual(len(bess_pass["dpp_jsonld"]["fields"]), 70)

            meter_csv_fraud = (
                "timestamp_s,meter_power_kw\n"
                "0,-1100.0\n7200,-1100.0\n7201,0.0\n7500,0.0\n7501,850.0\n14701,850.0\n"
            )
            is_err, bess_fail = client.call_tool(
                "verify_bess_dpp",
                {"package": bess_pkg, "meter_csv": meter_csv_fraud, "bms_csv": bms_csv_pass},
            )
            self.assertFalse(is_err)
            self.assertFalse(bess_fail["sat_pass_flag"])
            self.assertTrue(bess_fail["bms_tamper_suspected"])
            self.assertEqual(bess_fail["escrow_verdict"], "ESCROW_HOLD_FAIL_CLOSED")

            # 10. Tool 8: audit_admt_hitl (PASS meaningful review vs passive click-through + PII FAIL)
            admt_pass_pkg = _make_admt_pass_package()
            is_err, admt_pass = client.call_tool("audit_admt_hitl", {"audit_package": admt_pass_pkg})
            self.assertFalse(is_err)
            self.assertTrue(admt_pass["attestation_pass"])
            self.assertTrue(admt_pass["ca_cppa_admt_2027_ready"])
            self.assertTrue(admt_pass["eu_ai_act_annex_iii_ready"])
            self.assertTrue(admt_pass["ledger_write_permitted"])

            admt_fail_pkg = json.loads(json.dumps(admt_pass_pkg))
            admt_fail_pkg["canary_traces"][0]["email"] = "real.person@gmail.com"
            admt_fail_pkg["canary_traces"][-1]["downstream_webhook_events"] = ["evt_leaked"]
            for r in admt_fail_pkg["human_reviews"]:
                r["human_decision"] = "reject"
                r["human_overrode"] = False
                r["review_latency_sec"] = 2.0
            is_err, admt_fail = client.call_tool("audit_admt_hitl", {"audit_package": admt_fail_pkg})
            self.assertFalse(is_err)
            self.assertFalse(admt_fail["attestation_pass"])
            self.assertFalse(admt_fail["zero_real_pii_verified"])
            self.assertTrue(admt_fail["passive_approval_pattern_detected"])
            self.assertFalse(admt_fail["ledger_write_permitted"])
            self.assertEqual(admt_fail["exit_code"], 2)

            # Confirm clean exit with zero ResourceWarnings on stderr
            rc, stderr_out = client.stderr_so_far_on_close()
            self.assertEqual(rc, 0)
            self.assertEqual(stderr_out, "", f"Unexpected stderr output: {stderr_out!r}")

    def test_content_length_framing_subprocess(self) -> None:
        req = json.dumps({"jsonrpc": "2.0", "id": 7, "method": "ping"}).encode("utf-8")
        wire = f"Content-Length: {len(req)}\r\n\r\n".encode("ascii") + req
        res = subprocess.run(
            [sys.executable, "-W", "error::ResourceWarning", str(SERVER_SCRIPT)],
            input=wire,
            capture_output=True,
            check=True,
        )
        self.assertEqual(res.stderr, b"")
        header, body = res.stdout.split(b"\r\n\r\n", 1)
        self.assertIn(b"Content-Length:", header)
        parsed = json.loads(body.decode("utf-8"))
        self.assertEqual(parsed, {"jsonrpc": "2.0", "id": 7, "result": {}})

    def test_streamable_http_handler(self) -> None:
        import sovereign_verify_mcp as svm

        st, hdrs, body = svm.handle_http_mcp_request("GET", "/health")
        self.assertEqual(st, 200)
        self.assertEqual(hdrs["Access-Control-Allow-Origin"], "*")
        meta = json.loads(body.decode("utf-8"))
        self.assertEqual(meta["version"], "0.7.0")
        self.assertEqual(meta["tools_count"], 14)

        st_opt, _, _ = svm.handle_http_mcp_request("OPTIONS", "/mcp")
        self.assertEqual(st_opt, 204)

        init_req = json.dumps({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "http-test", "version": "1.0"}},
        }).encode("utf-8")
        st_init, _, b_init = svm.handle_http_mcp_request("POST", "/mcp", init_req)
        self.assertEqual(st_init, 200)
        self.assertEqual(json.loads(b_init)["result"]["protocolVersion"], "2025-03-26")

        notif = json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}).encode("utf-8")
        st_notif, _, _ = svm.handle_http_mcp_request("POST", "/mcp", notif)
        self.assertEqual(st_notif, 202)

        call_req = json.dumps({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "verify_eu_ai_act_annex_iv", "arguments": {}},
        }).encode("utf-8")
        st_call, hdrs_call, b_call = svm.handle_http_mcp_request(
            "POST",
            "/mcp",
            call_req,
            request_headers={"Mcp-Session-Id": "client-sess-42"},
        )
        self.assertEqual(st_call, 200)
        self.assertEqual(hdrs_call.get("Mcp-Session-Id"), "client-sess-42")
        res = json.loads(b_call)["result"]
        self.assertFalse(res["isError"])
        payload = json.loads(res["content"][0]["text"])
        self.assertEqual(payload["verdict"], "PASS_EU_AI_ACT_ANNEX_IV_READY")

        # v0.6.0: browser GET / renders TG-008 HTML while default GET / returns JSON
        st_html, hdrs_html, b_html = svm.handle_http_mcp_request(
            "GET",
            "/",
            request_headers={"Accept": "text/html,application/xhtml+xml"},
        )
        self.assertEqual(st_html, 200)
        self.assertIn("text/html", hdrs_html["Content-Type"])
        self.assertLess(len(b_html), 32768)
        self.assertIn(b"#FBFBF8", b_html)

        # v0.6.0: POST /api/verify REST endpoint for 30-second client checks
        rest_req = json.dumps({
            "tool": "compile_datadog_to_metricsql",
            "arguments": {"query": "avg:system.cpu.user{env:prod} by {host}"},
        }).encode("utf-8")
        st_rest, hdrs_rest, b_rest = svm.handle_http_mcp_request("POST", "/api/verify", rest_req)
        self.assertEqual(st_rest, 200)
        self.assertEqual(hdrs_rest["Access-Control-Allow-Origin"], "*")
        rest_payload = json.loads(b_rest.decode("utf-8"))
        self.assertTrue(rest_payload["ok"])
        self.assertEqual(rest_payload["version"], "0.7.0")
        self.assertEqual(rest_payload["tool"], "compile_datadog_to_metricsql")

        st_bad_rest, _, b_bad_rest = svm.handle_http_mcp_request(
            "POST", "/api/verify", json.dumps({"tool": "nonexistent"}).encode("utf-8")
        )
        self.assertEqual(st_bad_rest, 400)
        self.assertFalse(json.loads(b_bad_rest.decode("utf-8"))["ok"])


if __name__ == "__main__":
    unittest.main()
