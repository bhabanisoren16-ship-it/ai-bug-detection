"""
Comprehensive Unit Tests for Enhanced Phase 2 Hardware & Circuit Debugging.
Validates:
- CIRC-PWR-005 (SPICE IR-Drop / Latch-Up) detection
- Automated Engineering Change Orders (ECO) via remediate_circuit_netlist()
- Closed-loop regression analysis via AgansClosedLoopVerifier.verify_circuit_fix()
- Web API endpoints: /api/analyze/circuit, /api/autofix-circuit, /api/verify-fix
"""

import os
import sys
import json
import unittest

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from web.app import app, _analyze_phase2_circuit, remediate_circuit_netlist
from bug_detection.core.agans_rules import AgansClosedLoopVerifier


class TestCircuitDebugging(unittest.TestCase):
    """Test suite for circuit bug analysis, ECO auto-remediation, and verification."""

    def setUp(self):
        self.app = app.test_client()
        self.app.testing = True

        self.netlist_alu = {
            "module": "core_alu_pipeline",
            "gates": {
                "FF_Launch": {"id": "FF_Launch", "type": "DFF", "clock_domain": "CLK_A", "delay_ns": 0.0},
                "AND2_U1": {"id": "AND2_U1", "type": "AND", "clock_domain": "CLK_A", "delay_ns": 0.35},
                "LUT6_MUX": {"id": "LUT6_MUX", "type": "MUX", "clock_domain": "CLK_A", "delay_ns": 0.42},
                "FF_Capture": {"id": "FF_Capture", "type": "DFF", "clock_domain": "CLK_B", "delay_ns": 0.0}
            },
            "nets": [
                {"name": "alu_carry_n7", "drivers": ["AND2_U1"], "sinks": ["LUT6_MUX"], "bbox": ["M3", 160.0, 50.0, 210.0, 75.0]}
            ],
            "timing_paths": [
                {
                    "launch_ff": "FF_Launch",
                    "capture_ff": "FF_Capture",
                    "launch_clock": "CLK_A",
                    "capture_clock": "CLK_B",
                    "comb_cone": ["AND2_U1", "LUT6_MUX"],
                    "clk_period_ns": 2.0,
                    "slack": -0.420,
                    "delay_ns": 2.420,
                    "required_ns": 2.000,
                    "synced": False,
                    "crossing_net": "alu_carry_n7"
                }
            ]
        }

        self.netlist_spice = {
            "module": "power_grid_mesh",
            "gates": {},
            "nets": [
                {"name": "jtag_tck_scan", "drivers": ["PAD_TEST"], "sinks": ["CORE_FSM"]}
            ],
            "power_nodes": [
                {
                    "node_id": "VDD_M3_CORE",
                    "v_nominal": 1.0,
                    "v_actual": 0.915,
                    "i_load_ma": 45.0,
                    "r_metal_ohms": 8.0,
                    "metal_layer": "M3",
                    "bbox": [140.0, 80.0, 220.0, 110.0]
                }
            ]
        }

        self.netlist_loop = {
            "module": "seq_feedback_loop",
            "gates": {
                "G_LOOP_A": {"id": "G_LOOP_A", "type": "NAND2"},
                "G_LOOP_B": {"id": "G_LOOP_B", "type": "INV"},
                "G_LOOP_C": {"id": "G_LOOP_C", "type": "NOR2"}
            },
            "nets": [
                {"name": "n_ab", "drivers": ["G_LOOP_A"], "sinks": ["G_LOOP_B"]},
                {"name": "n_bc", "drivers": ["G_LOOP_B"], "sinks": ["G_LOOP_C"]},
                {"name": "n_feedback", "drivers": ["G_LOOP_C"], "sinks": ["G_LOOP_A"]},
                {"name": "n_floating", "drivers": [], "sinks": ["G_LOOP_A"]}
            ]
        }

    def test_spice_power_and_trojan_detection(self):
        """Verify CIRC-PWR-005 and CIRC-SEC-006 are detected correctly."""
        diags = _analyze_phase2_circuit(self.netlist_spice)
        rule_ids = [d.rule_id for d in diags]
        self.assertIn("CIRC-PWR-005", rule_ids)
        self.assertIn("CIRC-SEC-006", rule_ids)

        pwr_diag = next(d for d in diags if d.rule_id == "CIRC-PWR-005")
        self.assertEqual(pwr_diag.severity, "CRITICAL")
        self.assertIn("Voltage droop", pwr_diag.message)

    def test_sta_and_cdc_detection(self):
        """Verify CIRC-STA-001 and CIRC-CDC-002 are detected on ALU pipeline."""
        diags = _analyze_phase2_circuit(self.netlist_alu)
        rule_ids = [d.rule_id for d in diags]
        self.assertIn("CIRC-STA-001", rule_ids)
        self.assertIn("CIRC-CDC-002", rule_ids)

    def test_feedback_loop_and_floating_net_detection(self):
        """Verify CIRC-ERC-003 and CIRC-ERC-004 are detected on sequential loop."""
        diags = _analyze_phase2_circuit(self.netlist_loop)
        rule_ids = [d.rule_id for d in diags]
        self.assertIn("CIRC-ERC-003", rule_ids)
        self.assertIn("CIRC-ERC-004", rule_ids)

    def test_remediate_circuit_netlist_closed_loop(self):
        """Verify remediate_circuit_netlist fixes all violations with 0 regressions."""
        # 1. ALU pipeline
        fixed_alu, fixed_rules_alu = remediate_circuit_netlist(self.netlist_alu)
        self.assertIn("CIRC-STA-001", fixed_rules_alu)
        self.assertIn("CIRC-CDC-002", fixed_rules_alu)
        diags_after_alu = _analyze_phase2_circuit(fixed_alu)
        self.assertEqual(len(diags_after_alu), 0)

        # 2. SPICE Power & Security
        fixed_spice, fixed_rules_spice = remediate_circuit_netlist(self.netlist_spice)
        self.assertIn("CIRC-PWR-005", fixed_rules_spice)
        self.assertIn("CIRC-SEC-006", fixed_rules_spice)
        diags_after_spice = _analyze_phase2_circuit(fixed_spice)
        self.assertEqual(len(diags_after_spice), 0)

        # 3. Feedback Loop & Floating Net
        fixed_loop, fixed_rules_loop = remediate_circuit_netlist(self.netlist_loop)
        self.assertIn("CIRC-ERC-003", fixed_rules_loop)
        self.assertIn("CIRC-ERC-004", fixed_rules_loop)
        diags_after_loop = _analyze_phase2_circuit(fixed_loop)
        self.assertEqual(len(diags_after_loop), 0)

    def test_api_analyze_circuit_all_samples(self):
        """Test POST /api/analyze/circuit succeeds on ALU, Loop, and SPICE netlists."""
        for nl in [self.netlist_alu, self.netlist_loop, self.netlist_spice]:
            res = self.app.post(
                "/api/analyze/circuit",
                json={"netlist": nl},
                content_type="application/json"
            )
            self.assertEqual(res.status_code, 200)
            data = res.get_json()
            self.assertIn("highlights", data)
            self.assertGreater(len(data["highlights"]), 0)

    def test_api_autofix_circuit_endpoint(self):
        """Test POST /api/autofix-circuit returns clean remediated netlist."""
        res = self.app.post(
            "/api/autofix-circuit",
            json={"netlist": self.netlist_alu},
            content_type="application/json"
        )
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertTrue(data["success"])
        self.assertEqual(data["status"], "CLEAN")
        self.assertEqual(data["remaining_count"], 0)
        self.assertIn("CIRC-STA-001", data["fixed_rules"])
        self.assertIn("CIRC-CDC-002", data["fixed_rules"])

    def test_api_verify_fix_circuit_branch(self):
        """Test POST /api/verify-fix handles circuit netlists under Agans Rule 9."""
        res = self.app.post(
            "/api/verify-fix",
            json={
                "original_netlist": self.netlist_alu,
                "target_rule_id": "CIRC-STA-001"
            },
            content_type="application/json"
        )
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertTrue(data["verified"])
        self.assertEqual(data["status"], "VERIFIED_CLEAN")
        self.assertEqual(data["regressions_count"], 0)


if __name__ == "__main__":
    unittest.main()
