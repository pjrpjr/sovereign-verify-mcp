#!/usr/bin/env python3
"""Official MCP Registry (server.json) & Glama (glama.json) manifest validation suite."""

from __future__ import annotations

import json
from pathlib import Path
import re
import sys
import unittest

import sovereign_verify_mcp as svm

ROOT = Path(__file__).resolve().parent
SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
GITHUB_HANDLE_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}$")


def _load_pyproject() -> dict[str, object]:
    raw = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    if sys.version_info >= (3, 11):
        import tomllib

        return tomllib.loads(raw)
    name_m = re.search(r'^name\s*=\s*"([^"]+)"', raw, re.MULTILINE)
    ver_m = re.search(r'^version\s*=\s*"([^"]+)"', raw, re.MULTILINE)
    deps_m = re.search(r"^dependencies\s*=\s*\[\s*\]", raw, re.MULTILINE)
    script_m = re.search(r'^sovereign-verify-mcp\s*=\s*"([^"]+)"', raw, re.MULTILINE)
    return {
        "project": {
            "name": name_m.group(1) if name_m else "",
            "version": ver_m.group(1) if ver_m else "",
            "dependencies": [] if deps_m else ["NON_EMPTY"],
            "scripts": {"sovereign-verify-mcp": script_m.group(1) if script_m else ""},
        }
    }


class TestRegistryManifests(unittest.TestCase):
    def test_official_mcp_registry_server_json_schema(self) -> None:
        server = json.loads((ROOT / "server.json").read_text(encoding="utf-8"))

        self.assertEqual(
            server.get("$schema"),
            "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json",
        )
        self.assertEqual(server.get("name"), "io.github.pjrpjr/sovereign-verify-mcp")
        self.assertRegex(server["name"], r"^io\.github\.[A-Za-z0-9-]+/[a-z0-9-]+$")
        self.assertTrue(isinstance(server.get("title"), str) and server["title"].strip())

        desc = server.get("description", "")
        self.assertIsInstance(desc, str)
        self.assertGreater(len(desc.strip()), 0)
        self.assertLessEqual(
            len(desc),
            100,
            f"Official MCP Registry description must be <= 100 chars (got {len(desc)})",
        )

        ver = server.get("version", "")
        self.assertRegex(ver, SEMVER_RE)
        self.assertEqual(ver, svm.__version__)

        website = server.get("websiteUrl", "")
        self.assertTrue(website.startswith("https://"), f"Expected HTTPS websiteUrl, got {website!r}")

        repo = server.get("repository", {})
        self.assertIsInstance(repo, dict)
        self.assertEqual(repo.get("source"), "github")
        self.assertEqual(repo.get("url"), "https://github.com/pjrpjr/sovereign-verify-mcp")
        self.assertRegex(str(repo.get("id", "")), r"^\d+$")
        owner_repo = repo["url"].removeprefix("https://github.com/")
        owner, repo_slug = owner_repo.split("/", 1)
        self.assertEqual(server["name"], f"io.github.{owner}/{repo_slug}")

        packages = server.get("packages")
        self.assertIsInstance(packages, list)
        self.assertGreaterEqual(len(packages), 1)
        for pkg in packages:
            self.assertIn(pkg.get("registryType"), {"oci", "pypi", "npm", "nuget", "mcpb"})
            if pkg.get("registryType") == "oci":
                ident = pkg.get("identifier", "")
                self.assertEqual(ident, f"ghcr.io/pjrpjr/sovereign-verify-mcp:{ver}")
                self.assertFalse(ident.endswith(":latest"))
            transport = pkg.get("transport", {})
            self.assertEqual(transport.get("type"), "stdio")

        meta = server.get("_meta", {}).get("io.modelcontextprotocol.registry/publisher-provided", {})
        self.assertIs(meta.get("zero_external_dependencies"), True)
        self.assertEqual(meta.get("tools_count"), 14)
        self.assertEqual(meta.get("tools_count"), len(svm.TOOL_DEFINITIONS))
        self.assertEqual(meta.get("tools"), [t["name"] for t in svm.TOOL_DEFINITIONS])

        remotes = server.get("remotes")
        self.assertIsInstance(remotes, list)
        self.assertGreaterEqual(len(remotes), 1)
        for rem in remotes:
            self.assertEqual(rem.get("type"), "streamable-http")
            self.assertTrue(str(rem.get("url", "")).startswith("https://bazaar.fastmesh.dev/"))
        raw_server = (ROOT / "server.json").read_text(encoding="utf-8")
        self.assertNotIn("206.189.67.53", raw_server)

    def test_glama_json_and_readme_listing_contract(self) -> None:
        glama = json.loads((ROOT / "glama.json").read_text(encoding="utf-8"))
        self.assertEqual(glama.get("$schema"), "https://glama.ai/mcp/schemas/server.json")

        maintainers = glama.get("maintainers")
        self.assertIsInstance(maintainers, list)
        self.assertGreaterEqual(len(maintainers), 1)
        self.assertEqual(len(maintainers), len(set(maintainers)))
        for handle in maintainers:
            self.assertIsInstance(handle, str)
            self.assertRegex(handle, GITHUB_HANDLE_RE)
        self.assertIn("pjrpjr", maintainers)

        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("https://glama.ai/mcp/servers/pjrpjr/sovereign-verify-mcp", readme)
        self.assertIn("https://glama.ai/mcp/servers/pjrpjr/sovereign-verify-mcp/badges/score.svg", readme)

    def test_cross_manifest_consistency(self) -> None:
        server = json.loads((ROOT / "server.json").read_text(encoding="utf-8"))
        pyproject = _load_pyproject()
        proj = pyproject["project"]
        assert isinstance(proj, dict)
        self.assertEqual(proj["name"], "sovereign-verify-mcp")
        self.assertEqual(proj["version"], svm.__version__)
        self.assertEqual(proj["version"], server["version"])
        self.assertEqual(proj["dependencies"], [])
        self.assertEqual(proj["scripts"]["sovereign-verify-mcp"], "sovereign_verify_mcp:main")

        dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn(f'LABEL io.modelcontextprotocol.server.name="{server["name"]}"', dockerfile)
        self.assertIn(f'LABEL org.opencontainers.image.source="{server["repository"]["url"]}"', dockerfile)
        self.assertIn('LABEL org.opencontainers.image.licenses="MIT"', dockerfile)
        self.assertIn("COPY sovereign_verify_mcp.py /app/sovereign_verify_mcp.py", dockerfile)
        self.assertIn('ENTRYPOINT ["python3", "/app/sovereign_verify_mcp.py"]', dockerfile)

        smithery = (ROOT / "smithery.yaml").read_text(encoding="utf-8")
        self.assertIn("type: stdio", smithery)
        self.assertIn("https://github.com/pjrpjr/sovereign-verify-mcp", smithery)
        self.assertIn("sovereign-verify-mcp", smithery)

        vercel = json.loads((ROOT / "vercel.json").read_text(encoding="utf-8"))
        self.assertEqual(vercel["functions"]["api/mcp.py"]["includeFiles"], "sovereign_verify_mcp.py")
        rewrite_sources = {r["source"] for r in vercel["rewrites"]}
        self.assertTrue({"/", "/mcp", "/health", "/.well-known/mcp.json"}.issubset(rewrite_sources))

        status, _, body = svm.handle_http_mcp_request("GET", "/health")
        self.assertEqual(status, 200)
        discovery = json.loads(body.decode("utf-8"))
        self.assertEqual(discovery["registry_name"], server["name"])
        self.assertEqual(discovery["version"], server["version"])
        self.assertEqual(discovery["tools_count"], len(svm.TOOL_DEFINITIONS))
        self.assertEqual(discovery["tools"], [t["name"] for t in svm.TOOL_DEFINITIONS])
        self.assertEqual(discovery["repository"], server["repository"]["url"])

        pub_wf = (ROOT / ".github" / "workflows" / "publish-mcp-registry.yml").read_text(encoding="utf-8")
        self.assertIn("mcp-publisher validate", pub_wf)
        self.assertIn("server.json", pub_wf)
        self.assertIn("ghcr.io/pjrpjr/sovereign-verify-mcp", pub_wf)


if __name__ == "__main__":
    unittest.main()
