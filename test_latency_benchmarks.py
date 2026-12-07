#!/usr/bin/env python3
"""Latency benchmark regression & SLO validation tests for sovereign-verify-mcp."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import unittest

import benchmark_latency

ROOT = Path(__file__).resolve().parent
BENCH_SCRIPT = ROOT / "benchmark_latency.py"


class TestLatencyBenchmarks(unittest.TestCase):
    def test_latency_benchmarks_all_14_tools_and_transports(self) -> None:
        report = benchmark_latency.run_benchmarks(iterations=20, stdio_iterations=3, http_iterations=20)
        self.assertEqual(report["tools_benchmarked"], 14)
        self.assertEqual(report["inprocess_summary"]["total_errors"], 0)

        for name, stats in report["inprocess_tools"].items():
            self.assertEqual(stats["errors"], 0, f"{name} had errors")
            self.assertEqual(stats["iterations"], 20)
            self.assertGreater(stats["p50_ms"], 0.0)
            self.assertGreater(stats["ops_per_sec"], 0.0)
            self.assertLess(stats["p95_ms"], 50.0, f"{name} p95={stats['p95_ms']}ms exceeded 50ms SLO")

        for key in ("valid_tsr", "tampered_1byte_reject"):
            rstats = report["rfc3161_der_verify"][key]
            self.assertEqual(rstats["errors"], 0)
            self.assertGreater(rstats["p50_ms"], 0.0)
            self.assertLess(rstats["p95_ms"], 10.0, f"rfc3161 {key} p95={rstats['p95_ms']}ms exceeded 10ms SLO")

        for hkey, hstats in report["streamable_http"].items():
            self.assertEqual(hstats["errors"], 0)
            self.assertLess(hstats["p95_ms"], 50.0, f"http {hkey} p95={hstats['p95_ms']}ms exceeded 50ms SLO")

        cold = report["stdio_subprocess"]["cold_start_init_plus_list"]
        warm = report["stdio_subprocess"]["warm_roundtrip_all_14_tools"]
        self.assertEqual(cold["errors"], 0)
        self.assertEqual(warm["errors"], 0)
        self.assertLess(cold["p95_ms"], 2000.0, f"stdio cold start p95={cold['p95_ms']}ms exceeded 2000ms")
        self.assertLess(warm["p95_ms"], 100.0, f"stdio warm roundtrip p95={warm['p95_ms']}ms exceeded 100ms")

    def test_benchmark_cli_json_output(self) -> None:
        proc = subprocess.run(
            [
                sys.executable,
                "-W",
                "error::ResourceWarning",
                str(BENCH_SCRIPT),
                "--iterations",
                "10",
                "--stdio-iterations",
                "2",
                "--http-iterations",
                "10",
                "--json",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertEqual(proc.stderr, "")
        parsed = json.loads(proc.stdout)
        self.assertEqual(parsed["tools_benchmarked"], 14)
        self.assertEqual(parsed["inprocess_summary"]["total_errors"], 0)


if __name__ == "__main__":
    unittest.main()
