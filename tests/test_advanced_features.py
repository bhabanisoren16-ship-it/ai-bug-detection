import unittest
import json
from web.app import app


class AdvancedFeaturesTestCase(unittest.TestCase):
    def setUp(self):
        self.client = app.test_client()

    def test_cfg_dfg_graph_generation_python(self):
        code = (
            "def test_flow(data):\n"
            "    buf = allocate_buffer(1024)\n"
            "    free_buf(buf)\n"
            "    process(buf)\n"
            "    val = input()\n"
            "    query = 'SELECT ' + val\n"
        )
        res = self.client.post("/api/graph/cfg-dfg", json={
            "source_code": code,
            "language": "python"
        })
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertTrue(data.get("success"))
        graph = data.get("graph", {})
        self.assertIn("nodes", graph)
        self.assertIn("edges", graph)
        self.assertIn("metrics", graph)
        self.assertGreater(graph["metrics"]["total_nodes"], 0)
        self.assertGreater(graph["metrics"]["total_edges"], 0)

    def test_cfg_dfg_graph_generation_c(self):
        code = (
            "void handle(int sock) {\n"
            "    char *p = (char *)malloc(100);\n"
            "    if (sock < 0) {\n"
            "        free(p);\n"
            "    }\n"
            "    p[0] = 'A';\n"
            "}\n"
        )
        res = self.client.post("/api/graph/cfg-dfg", json={
            "source_code": code,
            "language": "c"
        })
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertTrue(data.get("success"))
        graph = data.get("graph", {})
        self.assertIn("nodes", graph)

    def test_export_audit_report(self):
        highlights = [
            {
                "rule_id": "CODE-MEM-001",
                "category": "Use-After-Free",
                "severity": "CRITICAL",
                "message": "Use-after-free detected at line 4",
                "scores": {"r_total": 0.96},
                "auto_remediation": {
                    "unified_diff": "- process(buf)\n+ if buf is not None:\n+     process(buf)"
                }
            }
        ]
        res = self.client.post("/api/export/report", json={
            "highlights": highlights,
            "source_code": "buf = allocate_buffer(10)\nfree_buf(buf)\nprocess(buf)",
            "phase": "PHASE_1_CODE",
            "format": "markdown"
        })
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertTrue(data.get("success"))
        self.assertIn("report", data)
        report = data["report"]
        self.assertIn("Verification Audit Report", report)
        self.assertIn("CODE-MEM-001", report)
        self.assertIn("Synthesized Patch Diff", report)


if __name__ == "__main__":
    unittest.main()
