# sovereign-verify-mcp — Live Ecosystem Listing & Verification Log

- **Recorded (UTC)**: `2026-12-06T18:21:34Z`
- **Package**: `sovereign-verify-mcp` `v0.1.0` (MIT License, pure Python 3.10+ stdlib, `dependencies = []`, MCP Protocol `2024-11-05`)

## 1. Live Public Artifacts

| Surface | Live URL | Verified Status |
|---|---|---|
| GitHub Repository | https://github.com/pjrpjr/sovereign-verify-mcp | Public, commit `4a11b0f`, topics: `mcp`, `mcp-server`, `model-context-protocol`, `compliance`, `finops`, `security`, `zero-dependency` |
| GitHub Release (`v0.1.0`) | https://github.com/pjrpjr/sovereign-verify-mcp/releases/tag/v0.1.0 | Published (`2026-12-06T18:07:13Z`) |
| GitHub Pages (`/docs`) | https://pjrpjr.github.io/sovereign-verify-mcp/ | Verified **`HTTP/2 200`** (`content-type: text/html; charset=utf-8`, zero-CDN dark-mode config generator & live 8-tool inspector) |
| GitHub Actions CI | https://github.com/pjrpjr/sovereign-verify-mcp/actions | **`CI`** (Python 3.10/3.11/3.12/3.13 + `-W error::ResourceWarning`) & **`pages-build-deployment`** both **PASSED (`✓`)** |
| Awesome MCP Servers PR | https://github.com/punkpeye/awesome-mcp-servers/pull/21964 | **OPEN** (`+1 -0` under `Security`, alphabetical after `piiiico/proof-of-commitment`), labels: `has-emoji`, `valid-name`, `has-glama`, **`check-submission` (`Check Glama Link`): `SUCCESS`** |
| Glama MCP Directory Listing | https://glama.ai/mcp/servers/pjrpjr/sovereign-verify-mcp | Backlinked via top badge + dedicated `## Try on Glama` section in `README.md` |

## 2. Live `uvx` & Protocol Smoke Verification

- **Live GitHub `uvx` launch**:
  ```bash
  uvx --from git+https://github.com/pjrpjr/sovereign-verify-mcp sovereign-verify-mcp --version
  # Installed 1 package in 17ms
  # sovereign-verify-mcp 0.1.0
  ```
- **Stdio JSON-RPC 2.0 (`2024-11-05`)**: Verified live `initialize`, `notifications/initialized`, `ping`, `tools/list` (all 8 tools), `tools/call` across all 8 tools (PASS + FAIL/quarantine/tamper cases), malformed JSON `-32700` recovery, unknown method `-32601`, unknown tool `-32602`, `Content-Length` framing, and zero `ResourceWarning`s in isolated `/tmp` and CI matrix.

## 3. Eight Exposed Deterministic Tools

1. `compile_datadog_to_metricsql` (`dd2vm`)
2. `audit_part202_ads_txt` (`part202-audit-lite`)
3. `grade_gpu_escrow` (`gpu-carfax-lite`)
4. `scrub_hipaa_safe_harbor_835` (`nsa-safe-harbor`)
5. `verify_45z_mass_balance` (`feedlock-45z-lite`)
6. `verify_machlog_1230_sbom` (`machlog-1230-lite`)
7. `verify_bess_dpp` (`bess-passport-lite`)
8. `audit_admt_hitl` (`humangate-admt-lite`)
