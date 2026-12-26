"""Exercise benchmark checks offline with small generated projects."""

import csv
import io
import os
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from bench.incremental import measure as incremental
from bench.scanner import source_memory
from examples.agent.runner import BINARY


class BenchmarkTests(unittest.TestCase):
    def test_optimized_python_rejects_agent_timings(self):
        for module, option in [("measure", "--copies"), ("paired", "--files")]:
            command = [sys.executable, "-B", "-O", "-m", f"bench.agent.{module}",
                       option, "1", "--runs", "1"]
            result = subprocess.run(command, capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("requires enabled assertions", result.stderr)
            self.assertEqual(result.stdout, "")

    @patch.object(source_memory, "FILES", 1)
    def test_source_memory_requires_the_generated_flow(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "lib").mkdir()
            for profile in ("pipelines", "controllers", "project"):
                source_memory.generate(root, profile, files=1)
                report, peak, seconds = source_memory.measure(str(BINARY), root)
                self.assertGreater(peak, 0)
                self.assertGreater(seconds, 0)

        finding, = report["findings"]
        evidence = finding["evidence"]
        path = evidence["paths"][0]
        for invalid in [
            dict(finding, confidence="medium"),
            dict(finding, rule_id="SBLW021"),
            dict(finding, location=dict(finding["location"], line=4)),
            dict(finding, evidence=dict(evidence, basis="parameter")),
            dict(finding, evidence=dict(evidence, paths=[])),
            dict(finding, evidence=dict(evidence, paths=[path[:1], path[1:]])),
        ]:
            with self.assertRaises(RuntimeError):
                source_memory.check_flow(invalid)

    def test_incremental_measurements_compare_all_modes(self):
        output = io.StringIO()
        incremental.compare(csv.writer(output), 1, "pipelines", files=1, edits=2, clients=1)
        rows = list(csv.reader(output.getvalue().splitlines()))
        self.assertEqual([row[5] for row in rows], ["fresh", "snapshot", "incremental"])

    def test_child_errors_precede_json_decoding(self):
        command = [sys.executable, "-c", "raise SystemExit(7)"]
        with self.assertRaisesRegex(RuntimeError, "scanner exit 7"):
            source_memory.measure_child(os.posix_spawn, command, "scanner exit")


if __name__ == "__main__":
    unittest.main()
