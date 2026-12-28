#!/usr/bin/env python3
"""Check scripts/ci/measurements.py against recorded VM results.

testdata/vm-results.jsonl holds the lines that `RESULTS=... kernel-vm.sh`
wrote for real smoke boots of all four kernels and a bench boot of 7.0, on
a workstation that was running other VMs at the time.
The expected tables sit next to it. After an intended change to the table
format, regenerate them with:

    python3 scripts/ci/test_measurements.py --update
"""
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import measurements  # noqa: E402

DATA = HERE / "testdata"
SAMPLE = DATA / "vm-results.jsonl"
TITLE = "Blackbox sample measurements"
HOST = "a shared i5-1135G7 workstation (recorded sample)"
REQUIRED = "5.15,6.1,6.8,7.0"


def run(results, *extra):
    """Run the script on result lines; return (exit code, markdown, summary, json)."""
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        source = tmp / "results.jsonl"
        source.write_text(results)
        md, summary, raw = tmp / "m.md", tmp / "s.md", tmp / "m.json"
        with redirect_stderr(io.StringIO()):
            code = measurements.main([str(source), "--title", TITLE, "--host", HOST, "--markdown", str(md),
                                      "--summary", str(summary), "--json", str(raw), *extra])
        return code, md.read_text(), summary.read_text(), json.loads(raw.read_text())


class Measurements(unittest.TestCase):
    def test_recorded_sample_matches_expected_tables(self):
        code, md, summary, raw = run(SAMPLE.read_text(), "--require", REQUIRED)
        self.assertEqual(code, 0)
        self.assertEqual(md, (DATA / "measurements.md").read_text())
        self.assertEqual(summary, (DATA / "summary.md").read_text())
        self.assertEqual(len(raw["results"]), len(SAMPLE.read_text().splitlines()))

    def test_failed_smoke_boot_fails_and_shows(self):
        lines = []
        for text in SAMPLE.read_text().splitlines():
            line = json.loads(text)
            if line["kind"] == "vm" and line["kernel"] == "6.8":
                line["pass"] = False
            lines.append(json.dumps(line))
        code, md, summary, _ = run("\n".join(lines) + "\n", "--require", REQUIRED)
        self.assertEqual(code, 1)
        self.assertIn("| 6.8 | Ubuntu", md)
        self.assertIn("**FAIL** |", md)
        self.assertIn("| 6.8 | **FAIL** |", summary)

    def test_missing_kernel_fails(self):
        lines = [t for t in SAMPLE.read_text().splitlines() if json.loads(t)["kernel"] != "5.15"]
        code, md, _, _ = run("\n".join(lines) + "\n", "--require", REQUIRED)
        self.assertEqual(code, 1)
        self.assertIn("| 5.15 | - | - | none | not run |", md)

    def test_failed_and_missing_bench_cells(self):
        lines = []
        for text in SAMPLE.read_text().splitlines():
            line = json.loads(text)
            if line["kind"] == "bench" and line["config"] == "stacks":
                if line["scenario"] == "cpu":
                    continue
                line = {k: line[k] for k in ("kind", "kernel", "scenario", "config", "accel")}
                line["error"] = "CalledProcessError(1)"
            lines.append(json.dumps(line))
        code, md, _, _ = run("\n".join(lines) + "\n")
        self.assertEqual(code, 0)
        switch, cpu = md.split("### Switch-heavy")[1].split("### Compute-bound")
        self.assertRegex(switch, r"\| `stacks` \| not run \| not run \| not run \| failed \|")
        self.assertRegex(cpu, r"\| `stacks` \| not run \| not run \| not run \| not run \|")

    def test_tcg_results_are_labelled(self):
        lines = []
        for text in SAMPLE.read_text().splitlines():
            line = json.loads(text)
            if line["kernel"] == "7.0":
                line["accel"] = "tcg"
            lines.append(json.dumps(line))
        _, md, summary, _ = run("\n".join(lines) + "\n")
        self.assertIn("| 7.0 (TCG) |", md)
        self.assertIn("TCG software emulation", md)
        self.assertIn("pass (TCG)", md)
        self.assertIn("| 7.0 (TCG) |", summary)

    def test_unparsable_console_line_is_skipped(self):
        code, md, _, raw = run(SAMPLE.read_text() + '{"kind": "bench", "ker[  3.1] oops\n',
                               "--require", REQUIRED)
        self.assertEqual(code, 0)
        self.assertEqual(md, (DATA / "measurements.md").read_text())

    def test_change_and_spread(self):
        median, q1, q3 = measurements.change([100, 100, 100], [110, 110, 110])
        self.assertAlmostEqual(median, 10.0)
        self.assertAlmostEqual(q1, 10.0)
        self.assertAlmostEqual(q3, 10.0)
        median, q1, q3 = measurements.change([100, 200], [150])
        self.assertAlmostEqual(median, 0.0)
        self.assertLess(q1, 0)
        self.assertGreater(q3, 0)
        self.assertIsNone(measurements.change([], [1]))
        self.assertEqual(measurements.pct(-0.46), "\u22120.5%")
        self.assertEqual(measurements.pct(18.24), "+18.2%")


def update():
    _, md, summary, _ = run(SAMPLE.read_text(), "--require", REQUIRED)
    (DATA / "measurements.md").write_text(md)
    (DATA / "summary.md").write_text(summary)


if __name__ == "__main__":
    if sys.argv[1:] == ["--update"]:
        update()
    else:
        unittest.main()
