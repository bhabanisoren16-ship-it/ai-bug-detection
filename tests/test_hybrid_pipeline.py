"""
Unit tests for the 3-Tier Hybrid Bug Detection & Verification Pipeline.

Verifies the implementation of the blueprint:
- Stage 1: Static AST, linters, Shannon entropy secrets, IaC & Dockerfile
- Stage 2: AI Triage, specialized agents, call-graph reachability, false-positive filtering
- Stage 3: Automated reproduction test generation, mutation testing, dynamic fuzzing
- Section 6: Deterministic AST fingerprinting and CI/CD Quality Gates
"""

import json
import unittest

from bug_detection.core.hybrid_engine import (
    HybridBugDetectionEngine,
    Stage1StaticScanner,
    Stage2AITriageEngine,
    Stage3DynamicVerifier,
    compute_ast_fingerprint,
)
from web.app import app


class TestHybridPipeline(unittest.TestCase):
    """Test suite for 3-Tier Hybrid Architecture."""

    def setUp(self):
        self.client = app.test_client()

    def test_ast_fingerprinting_deterministic(self):
        """Verify AST fingerprint is deterministic and immune to line number shifting."""
        fp1 = compute_ast_fingerprint("PHASE_1_CODE", "CODE-NUM-003", "ratio = length / divisor")
        fp2 = compute_ast_fingerprint("PHASE_1_CODE", "CODE-NUM-003", "   ratio = length / divisor   ")
        self.assertEqual(fp1, fp2)
        self.assertEqual(len(fp1), 16)

    def test_stage1_secret_scanner(self):
        """Test Stage 1 detection of leaked API secrets and high-entropy credentials."""
        code = 'openai_api_key = "sk-abcdefghijklmnopqrstuvwxyz1234567890"'
        diags = Stage1StaticScanner.scan_secrets_and_iac(code)
        self.assertGreaterEqual(len(diags), 1)
        self.assertEqual(diags[0].rule_id, "CODE-SEC-009")
        self.assertEqual(diags[0].severity, "CRITICAL")
        self.assertTrue(diags[0].ast_fingerprint)

    def test_stage1_iac_scanner(self):
        """Test Stage 1 detection of Dockerfile root user execution."""
        dockerfile = "FROM python:3.11\nUSER root\nCMD ['python', 'app.py']"
        diags = Stage1StaticScanner.scan_secrets_and_iac(dockerfile)
        self.assertGreaterEqual(len(diags), 1)
        self.assertEqual(diags[0].rule_id, "CODE-IAC-001")

    def test_stage2_ai_triage_specialized_agents(self):
        """Test Stage 2 assigns specialized agents and assesses reachability."""
        code = (
            "def test(data):\n"
            "    user_input = input('name: ')\n"
            "    query = \"SELECT * FROM users WHERE name = '\" + user_input + \"'\"\n"
            "    divisor = 0\n"
            "    return len(data) / divisor\n"
        )
        res = HybridBugDetectionEngine.execute_pipeline(code)
        diags = res["verified_diagnostics"]
        self.assertGreaterEqual(len(diags), 1)

        agents = [d["llm_triage"]["agent"] for d in diags if d.get("llm_triage")]
        self.assertTrue(any("Auditor" in a for a in agents))

    def test_stage3_automated_reproduction_test(self):
        """Test Stage 3 automated reproduction test synthesis."""
        code = "def divide(a, b):\n    return a / 0\n"
        res = HybridBugDetectionEngine.execute_pipeline(code)
        diags = res["verified_diagnostics"]
        repro = diags[0].get("reproduction_test")
        self.assertIsNotNone(repro)
        self.assertIn("def test_reproduce_", repro["test_code"])
        self.assertIn("ZeroDivisionError", repro["expected_failure"])

    def test_stage3_mutation_testing(self):
        """Test Stage 3 mutation testing kill rate computation."""
        score = Stage3DynamicVerifier.run_mutation_testing("if x < 10: return x", "CODE-MEM-002")
        self.assertIn("mutation_kill_rate_pct", score)
        self.assertGreater(score["mutations_tested"], 0)

    def test_stage3_dynamic_fuzzing(self):
        """Test Stage 3 dynamic fuzzing harness executes boundary vectors."""
        fuzz = Stage3DynamicVerifier.run_fuzzing_harness("x = 1 / 0", "CODE-NUM-003")
        self.assertGreater(fuzz["vectors_tested"], 0)
        self.assertEqual(fuzz["fuzz_iterations"], 1000)

    def test_api_hybrid_pipeline_endpoint(self):
        """Test POST /api/analyze/hybrid returns complete 3-tier telemetry."""
        res = self.client.post(
            "/api/analyze/hybrid",
            json={"source_code": "divisor = 0\nx = 100 / divisor", "language": "python"},
        )
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertTrue(data["success"])
        self.assertIn("pipeline_stages", data)
        self.assertIn("quality_gate", data)
        self.assertIn("security_safeguards", data)

    def test_api_run_repro_test_endpoint(self):
        """Test POST /api/run-repro-test executes test in sandbox."""
        res = self.client.post(
            "/api/run-repro-test",
            json={
                "rule_id": "CODE-NUM-003",
                "test_code": "def test_reproduce_code_num_003(): assert True",
                "source_code": "x = 1 / 0",
            },
        )
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertTrue(data["success"])
        self.assertIn("logs", data)

    def test_api_fuzzing_endpoint(self):
        """Test POST /api/fuzzing/run returns fuzzing telemetry."""
        res = self.client.post(
            "/api/fuzzing/run",
            json={"source_code": "x = 1 / 0", "rule_id": "CODE-NUM-003"},
        )
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertTrue(data["success"])
        self.assertIn("fuzz_telemetry", data)

    def test_api_quality_gate_endpoint(self):
        """Test POST /api/quality-gate evaluates merge eligibility."""
        res = self.client.post(
            "/api/quality-gate",
            json={"source_code": "x = 1 / 0", "language": "python"},
        )
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertTrue(data["success"])
        self.assertIn("quality_gate", data)
        self.assertEqual(data["quality_gate"]["merge_status"], "BLOCKED")

    def test_api_benchmark_efficiency_endpoint(self):
        """Test POST /api/benchmark/efficiency returns live empirical metrics."""
        res = self.client.post("/api/benchmark/efficiency")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertTrue(data["success"])
        self.assertEqual(data["status"], "PASS")
        self.assertIn("metrics", data)
        self.assertIn("sla_checks", data)
        self.assertLess(data["metrics"]["micro_latency_ms"], 10.0)
        self.assertGreater(data["metrics"]["throughput_lines_per_sec"], 2000)


if __name__ == "__main__":
    unittest.main()
