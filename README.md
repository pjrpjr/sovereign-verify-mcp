# sovereign-verify-mcp

[![pjrpjr/sovereign-verify-mcp MCP server](https://glama.ai/mcp/servers/pjrpjr/sovereign-verify-mcp/badges/score.svg)](https://glama.ai/mcp/servers/pjrpjr/sovereign-verify-mcp)
[![License: MIT](https://img.shields.io/badge/License-MIT-10b981.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-38bdf8.svg)](pyproject.toml)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0%20(Pure%20Stdlib)-0ea5e9.svg)](sovereign_verify_mcp.py)
[![MCP Protocol](https://img.shields.io/badge/MCP-2024--11--05-a78bfa.svg)](https://spec.modelcontextprotocol.io/)

**Zero-dependency, pure Python 3 standard-library Model Context Protocol (MCP) server** exposing **14 deterministic, fail-closed verification & 2026–2028 regulatory compliance tools** over JSON-RPC 2.0 `stdio` and Streamable HTTP (`--http`), plus hosted remote Streamable HTTP clearing endpoints (`protocol 2025-06-18`) with **Creem card checkout (`$9–$249`)** and **Base USDC `x402`** bilateral Ed25519 + RFC3161 seals — published as `io.github.pjrpjr/sovereign-verify-mcp` (`v0.7.0`) on the Official MCP Registry and GHCR (`ghcr.io/pjrpjr/sovereign-verify-mcp:0.7.0`).

Run locally in 2 seconds OR connect immediately to the hosted Streamable HTTP endpoints with zero installation:

```bash
# Option A: uvx (zero install, local offline MIT server)
uvx --from git+https://github.com/pjrpjr/sovereign-verify-mcp sovereign-verify-mcp

# Option B: Official MCP Registry OCI image (Docker / Podman)
docker run -i --rm ghcr.io/pjrpjr/sovereign-verify-mcp:0.7.0

# Option C: Local Streamable HTTP MCP endpoint (/mcp + POST /api/verify + GET /health)
python3 sovereign_verify_mcp.py --http 8080

# Option D: Hosted Remote Streamable HTTP MCP (0-install, initialize & tools/list HTTP 200)
# Primary: https://bazaar.fastmesh.dev/x402/cards/sovereign_live_domain_compliance_dossier/mcp
```

- **Official MCP Registry**: `io.github.pjrpjr/sovereign-verify-mcp`
- **Hosted Remote MCP + Glama Connector**: [https://glama.ai/mcp/connectors/io.github.pjrpjr/sovereign-verify-mcp](https://glama.ai/mcp/connectors/io.github.pjrpjr/sovereign-verify-mcp)
- **Fiat Card Checkout (`$9 / $19 / $49 / $79 / $199 / $249` Creem) & Base USDC `x402` Wallet**: [https://bazaar.fastmesh.dev/wallet](https://bazaar.fastmesh.dev/wallet)
- **Interactive Config Generator & Live Inspector**: [https://pjrpjr.github.io/sovereign-verify-mcp/](https://pjrpjr.github.io/sovereign-verify-mcp/)
- **Sovereign Proof Hub (22 MIT Toolkits + Live x402 Oracles)**: [https://pjrpjr.github.io/](https://pjrpjr.github.io/)
- **CI/CD GitHub Action & pre-commit Gate**: [pjrpjr/sovereign-verify-action](https://github.com/pjrpjr/sovereign-verify-action)

---

## Quickstart: Client Configurations

### Hosted Remote Streamable HTTP (No Local Install Required)

```json
{
  "mcpServers": {
    "sovereign-verify-remote": {
      "type": "streamable-http",
      "url": "https://bazaar.fastmesh.dev/x402/cards/sovereign_live_domain_compliance_dossier/mcp"
    }
  }
}
```

> Pay per verified judicial receipt ($0 on verification failure) using **Creem Live Card Checkout (`$9 / $19 / $49 / $79 / $199 / $249` at `https://bazaar.fastmesh.dev/wallet`)** or **Base Mainnet USDC `x402`**. Sibling remote `/mcp` endpoints include `sovereign_defi_dora_nis2_protocol_seal/mcp`, `sovereign_supramolecular_chain_sealer/mcp`, `sovereign_eu_dora_roi_sealer/mcp`, `sovereign_eu_ai_act_annex4_sealer/mcp`, and `sovereign_sec_cyber_8k_sealer/mcp` under `https://bazaar.fastmesh.dev/x402/cards/<card_id>/mcp`.

### Claude Desktop (`claude_desktop_config.json`)

```json
{
  "mcpServers": {
    "sovereign-verify": {
      "command": "uvx",
      "args": [
        "--from",
        "git+https://github.com/pjrpjr/sovereign-verify-mcp",
        "sovereign-verify-mcp"
      ]
    }
  }
}
```

### Cursor (`.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "sovereign-verify": {
      "command": "uvx",
      "args": [
        "--from",
        "git+https://github.com/pjrpjr/sovereign-verify-mcp",
        "sovereign-verify-mcp"
      ]
    }
  }
}
```

### Windsurf (`~/.codeium/windsurf/mcp_config.json`)

```json
{
  "mcpServers": {
    "sovereign-verify": {
      "command": "uvx",
      "args": [
        "--from",
        "git+https://github.com/pjrpjr/sovereign-verify-mcp",
        "sovereign-verify-mcp"
      ]
    }
  }
}
```

### Antigravity (`mcp_config.json`)

```json
{
  "mcpServers": {
    "sovereign-verify": {
      "command": "uvx",
      "args": [
        "--from",
        "git+https://github.com/pjrpjr/sovereign-verify-mcp",
        "sovereign-verify-mcp"
      ]
    }
  }
}
```

### OpenAI Codex CLI (`~/.codex/config.toml`)

```toml
[mcp_servers.sovereign-verify]
command = "uvx"
args = ["--from", "git+https://github.com/pjrpjr/sovereign-verify-mcp", "sovereign-verify-mcp"]
```

---

## 14 Deterministic Verification Tools Exposed

All 14 tools are strictly **read-only, offline, idempotent, and pure Python 3 stdlib** (`dependencies = []`):

| # | MCP Tool Name | Verification Scope & Fail-Closed Guarantees | Standalone MIT Sibling |
|---|---|---|---|
| 1 | `compile_datadog_to_metricsql` | Brace-aware AST compiler converting Datadog metric & monitor queries to VictoriaMetrics MetricsQL with zero silent drops (`[RED FLAG]` quarantine for `anomalies()`, `forecast()`, `outliers()`, `logs()`, `events()`). Supports single queries or bulk `vmalert` YAML output. | [dd2vm](https://github.com/pjrpjr/dd2vm) |
| 2 | `audit_part202_ads_txt` | Passive, offline DOJ 28 CFR Part 202 (EO 14117) `/ads.txt` & SSP `sellers.json` cross-reference against publicly verifiable §202.209 corporate filings, §202.206 12-month bulk thresholds, and anti-defamation objective wording guardrails. | [part202-audit-lite](https://github.com/pjrpjr/part202-audit-lite) |
| 3 | `grade_gpu_escrow` | Fail-closed secondary-market NVIDIA H100/A100/H200 telemetry grader (`A+`/`A`/`B`/`C`/`FAIL`): checks HBM remapped-row bank exhaustion, uncorrectable SRAM/DRAM ECC, peer-relative thermal resistance $\Delta R_{th}$, NVLink lane loss, PCIe Gen/width downgrades, and escrow valuation risk. | [gpu-carfax-lite](https://github.com/pjrpjr/gpu-carfax-lite) |
| 4 | `scrub_hipaa_safe_harbor_835` | Offline HIPAA 45 CFR §164.514(b)(2) 18-identifier X12 835/837P de-identifier (17 restricted ZIP3 → `000`, `AGE90PLUS` DOB generalization, HMAC join keys, fail-closed zero-leak self-audit) + post-June-2026 `$15` / 50-item NSA-IDR batch EV & state fee-splitting compliance estimator. | [nsa-safe-harbor](https://github.com/pjrpjr/nsa-safe-harbor) |
| 5 | `verify_45z_mass_balance` | IRC §45Z (OBBBA / Notice 2026-53) North America (US/CA/MX) 100% feedstock tank mass conservation (`opening + verified_na_bol - closing >= gallons * yield_min`), 20 high-risk transshipment port detectors, SHA-256 Merkle doc anchoring, and in-memory OOXML `45ZCF-GREET*.xlsx` hash lock. | [feedlock-45z-lite](https://github.com/pjrpjr/feedlock-45z-lite) |
| 6 | `verify_machlog_1230_sbom` | EU Machinery Regulation (EU) 2023/1230 (2027-01-20 cliff) Art. 18 PLC safety baseline diff across Siemens TIA, Beckhoff TwinSAFE, Pilz PNOZ, Rockwell L5X, and CODESYS/ROS2 exports + Annex IV & EU CRA 2024/2847 Annex VII CycloneDX/SPDX + OpenVEX v0.2.0 CVE triage. | [machlog-1230-lite](https://github.com/pjrpjr/machlog-1230-lite) |
| 7 | `verify_bess_dpp` | EU Battery Regulation (EU) 2023/1542 Art. 77 (2027-02-18 cliff) BESS SAT external revenue meter vs OEM BMS SOH anti-tamper cross-verifier (exact Decimal trapezoidal integration across 6 OEM CSV templates) and 70-field JSON-LD Digital Battery Passport Day-1 completeness gate. | [bess-passport-lite](https://github.com/pjrpjr/bess-passport-lite) |
| 8 | `audit_admt_hitl` | California CPPA ADMT (2027-01-01) & EU AI Act Annex III (2027-12-02) zero-PII synthetic canary & meaningful human review verifier (`override_rate`, `canary_catch_rate`, latency percentiles, opt-out zero-webhook isolation) with Kovel privilege-safe non-accusatory wording. | [humangate-admt-lite](https://github.com/pjrpjr/humangate-admt-lite) |
| 9 | `verify_eu_cbam_2027` | EU CBAM `(EU) 2023/956` + `(EU) 2025/2083` 2027-09-30 surrender verifier: 50t single-mass de minimis exemption, CN-code embedded emissions, EU ETS free-allocation deduction, Q2 quarterly 50% holding floor, and exact Decimal certificate shortfall & €100/tCO2e penalty modeling. | [cbam-seal-2027-lite](https://github.com/pjrpjr/cbam-seal-2027-lite) |
| 10 | `verify_eu_cra_sbom_2027` | EU Cyber Resilience Act `(EU) 2024/2847` Art. 14 24h/72h/14d ENISA CSIRT reporting SLA gate (2026-09-11) + full Annex I/VII CycloneDX/SPDX SBOM + OpenVEX v0.2.0 exploited-CVE fail-closed verification (2027-12-11). | [cra-seal-2027-lite](https://github.com/pjrpjr/cra-seal-2027-lite) |
| 11 | `verify_eu_ai_act_annex_iv` | EU AI Act `(EU) 2024/1689` Art. 11/12/14/15/43/47 & Annex IV high-risk technical documentation dossier verifier (9/9 Annex IV sections, 6-month Art. 12 logging retention, Art. 14 human override, €15M/3% penalty exposure). | [aia-annex4-lite](https://github.com/pjrpjr/aia-annex4-lite) |
| 12 | `verify_eu_dora_roi` | EU DORA `(EU) 2022/2554` Art. 28(3) + `(EU) 2024/2956` Register of Information (RoI) & ISO 17442 Mod-97 LEI checksum verifier, Art. 30 contractual mandatory clauses, exit-strategy & concentration-risk audit. | [dora-roi-seal-lite](https://github.com/pjrpjr/dora-roi-seal-lite) |
| 13 | `verify_eu_nis2_2026` | EU NIS2 `(EU) 2022/2555` Art. 23 24h early warning / 72h notification / 1-month final CSIRT SLA + `(EU) 2024/2690` significance thresholds + 10/10 Art. 21 risk-management controls + Art. 20 management-body accountability. | [nis2-24h-seal-lite](https://github.com/pjrpjr/nis2-24h-seal-lite) |
| 14 | `verify_sec_cyber_8k` | US SEC Form 8-K Item 1.05 & `17 CFR 229.106` verifier with exact US Federal-Holiday-aware 4-business-day EDGAR deadline math, `without unreasonable delay` audit, DOJ Attorney General written delay gate, and insider-trading blackout verification. | [sec-8k-cyber-lite](https://github.com/pjrpjr/sec-8k-cyber-lite) |

---

## Try on Glama

You can explore **`sovereign-verify-mcp`** directly on [Glama MCP Servers](https://glama.ai/mcp/servers/pjrpjr/sovereign-verify-mcp) before installing it locally:

- Browse all 14 deterministic verification tools, their JSON schemas, and check the server's quality score on [https://glama.ai/mcp/servers/pjrpjr/sovereign-verify-mcp](https://glama.ai/mcp/servers/pjrpjr/sovereign-verify-mcp)
- Test the server interactively online using [MCP Inspector](https://glama.ai/mcp/inspector)

[![pjrpjr/sovereign-verify-mcp MCP server](https://glama.ai/mcp/servers/pjrpjr/sovereign-verify-mcp/badges/score.svg)](https://glama.ai/mcp/servers/pjrpjr/sovereign-verify-mcp)

---

## Security & Architecture Guarantees

- **Zero External Dependencies**: 100% Python 3.10+ standard library — zero supply-chain bloat, auditable in a single file (`sovereign_verify_mcp.py`).
- **Zero Outbound Network Calls**: Every verifier operates exclusively on caller-supplied inputs in memory (`openWorldHint: false`, `readOnlyHint: true`, `destructiveHint: false`).
- **Protocol Compliance**: Implements MCP `2024-11-05` JSON-RPC 2.0 over stdio (newline-delimited default + automatic `Content-Length` framing compatibility), graceful parse error recovery (`-32700`), and strict stdout hygiene (zero logging leakage).
- **Wording & Privacy Guardrails**: Built-in anti-defamation check on `audit_part202_ads_txt`, real-PII rejection + Kovel privilege-safe guardrail on `audit_admt_hitl`, and fail-closed zero-PHI-leak self-audit on `scrub_hipaa_safe_harbor_835`.

---

## Local Verification & Testing

```bash
# Inspect exposed tools and schemas via CLI
python3 sovereign_verify_mcp.py --list-tools

# Run full subprocess stdio + Streamable HTTP JSON-RPC 2.0 & 14-tool test suite (zero ResourceWarnings)
python3 -W error::ResourceWarning -m unittest test_standalone.py -v
```

## License

MIT License — see [LICENSE](LICENSE).
