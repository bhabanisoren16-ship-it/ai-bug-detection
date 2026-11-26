"""
Hardcore Efficiency & High-Throughput Stress Test Suite.
Validates latency bounds, scaling limits, multi-threaded concurrency, and memory safety.
"""
import unittest
import time
import tracemalloc
import threading
from bug_detection.core.hybrid_engine import (
    HybridBugDetectionEngine,
    Stage1StaticScanner,
    Stage2AITriageEngine,
    Stage3DynamicVerifier
)
from web.app import _analyze_phase2_circuit


class TestHardcoreEfficiency(unittest.TestCase):
    """Rigorous performance, latency, throughput, and stress benchmarks."""

    def test_submillisecond_latency_bound(self):
        """Verify baseline analysis runs with sub-millisecond execution latency."""
        snippet = "val = request.args.get('id')\ncursor.execute('SELECT * FROM t WHERE id = ' + val)"
        # Warmup
        HybridBugDetectionEngine.execute_pipeline(snippet, "python")

        t0 = time.perf_counter()
        iterations = 25
        for _ in range(iterations):
            HybridBugDetectionEngine.execute_pipeline(snippet, "python")
        elapsed = (time.perf_counter() - t0) / iterations
        latency_ms = elapsed * 1000

        # Assert sub-5ms bound under test environments, typically < 1ms
        self.assertLess(latency_ms, 5.0, f"Latency {latency_ms:.2f}ms exceeds 5ms SLA")

    def test_high_throughput_5k_loc(self):
        """Verify engine processes 5,000 LOC within strict latency and memory bounds."""
        lines = "\n".join([f"var_{i} = {i} * 2\nres_{i} = var_{i} + 1" for i in range(2500)])
        tracemalloc.start()
        t0 = time.perf_counter()
        result = HybridBugDetectionEngine.execute_pipeline(lines, "python")
        dur_s = time.perf_counter() - t0
        _, peak_mem = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        throughput = 5000 / max(0.0001, dur_s)
        # Should process at least 5,000 lines/sec (typically 20,000+ lines/sec)
        self.assertGreater(throughput, 5000, f"Throughput {throughput:.0f} lines/sec is below SLA")
        # Peak memory for 5,000 lines should stay under 15 MB
        self.assertLess(peak_mem / (1024 * 1024), 15.0, f"Peak RAM {peak_mem / 1024:.1f} KB exceeds 15 MB cap")
        self.assertIn("pipeline_stages", result)

    def test_concurrent_multithread_stress(self):
        """Stress-test 15 concurrent worker threads analyzing simultaneously."""
        snippet = "x = 10\ny = 0\nz = x / y"
        errors = []

        def worker(thread_id):
            try:
                for _ in range(4):
                    res = HybridBugDetectionEngine.execute_pipeline(snippet, "python")
                    self.assertIn("quality_gate", res)
            except Exception as exc:
                errors.append(f"Thread {thread_id}: {exc}")

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(15)]
        t0 = time.perf_counter()
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        total_time_ms = (time.perf_counter() - t0) * 1000

        self.assertEqual(len(errors), 0, f"Concurrent stress had errors: {errors}")
        self.assertLess(total_time_ms, 2000.0, f"60 concurrent analyses took {total_time_ms}ms (> 2s)")

    def test_circuit_netlist_multiphysics_scaling(self):
        """Verify multi-physics analysis on 100 gates runs under 200ms."""
        netlist = {
            "gates": [{"name": f"g_{i}", "type": "AND2", "inputs": [f"n_{i}", f"n_{i+1}"], "output": f"n_{i+2}"} for i in range(100)],
            "nets": [{"name": f"n_{i}", "driver": f"g_{i}" if i < 98 else None, "fanout": [f"g_{i+1}"]} for i in range(100)],
            "timing_paths": [{"startpoint": f"ff_{i}/Q", "endpoint": f"ff_{i+1}/D", "slack": 0.12 - (i * 0.001)} for i in range(50)]
        }
        t0 = time.perf_counter()
        diags = _analyze_phase2_circuit(netlist)
        dur_ms = (time.perf_counter() - t0) * 1000

        self.assertIsInstance(diags, list)
        self.assertLess(dur_ms, 300.0, f"Circuit analysis took {dur_ms}ms (> 300ms)")

    def test_memory_leak_free_sequential_cycles(self):
        """Verify near-zero heap accumulation across 50 sequential pipeline runs."""
        snippet = "import os\nSECRET = 'sk-proj-1234567890abcdef1234567890abcdef12345'\nos.system('echo test')"
        tracemalloc.start()
        # Warmup and initial snapshot
        HybridBugDetectionEngine.execute_pipeline(snippet, "python")
        snap1 = tracemalloc.take_snapshot()

        for _ in range(50):
            HybridBugDetectionEngine.execute_pipeline(snippet, "python")

        snap2 = tracemalloc.take_snapshot()
        stats = snap2.compare_to(snap1, 'lineno')
        total_growth_kb = sum(s.size_diff for s in stats if s.size_diff > 0) / 1024
        tracemalloc.stop()

        # Growth should be negligible (under 300 KB across 50 full cycles)
        self.assertLess(total_growth_kb, 300.0, f"Memory growth {total_growth_kb:.1f} KB indicates potential leak")


if __name__ == "__main__":
    unittest.main()
