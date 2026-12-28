#!/usr/bin/env python3
"""Turn kernel VM result lines into the release's measurement tables.

Reads the JSON lines that `RESULTS=file scripts/ci/kernel-vm.sh` writes
(guest `smoke` and `bench` lines, one host `vm` verdict per boot) and writes:

  --markdown FILE  measurements.md: overhead per kernel and configuration,
                   and the supported-kernel table
  --summary FILE   a short table for the release notes
  --json FILE      every input line, for the raw-data release asset

With --require KERNELS (comma-separated) it exits 1 when any of them has no
passing smoke boot. The files are written first either way.

Standard library only: it runs in the publish path and in PR CI.
"""
import argparse
import json
import os
import statistics
import sys
from pathlib import Path

KERNELS = ("5.15", "6.1", "6.8", "7.0")
CONFIGS = (
    ("default", "Default (machine-wide)"),
    ("filter_pids", "`filter_pids`, no match"),
    ("cgroups", "`cgroups`"),
    ("stacks", "`stacks`"),
    ("block_io", "`block_io`"),
    ("irq", "`irq`"),
    ("cmdlines", "`cmdlines`"),
)
SCENARIOS = (
    ("switch", "Switch-heavy workload (`blackbox-bench switch`)"),
    ("cpu", "Compute-bound control (`blackbox-bench cpu`)"),
)
# Opt-in sources the smoke test exercises, in table order.
SOURCES = ("cgroups", "filter_tgids", "filter_cgroups", "stacks", "block_io", "irq", "cmdlines")


def version_key(kernel):
    return tuple(int(part) if part.isdigit() else part for part in kernel.split("."))


def load(paths):
    lines = []
    for path in paths:
        for number, text in enumerate(Path(path).read_text().splitlines(), 1):
            text = text.strip()
            if not text:
                continue
            try:
                line = json.loads(text)
            except ValueError:
                # A kernel message can interleave with a guest line on the
                # serial console; that line is lost, not the whole run.
                print(f"{path}:{number}: skipping unparsable line", file=sys.stderr)
                continue
            if isinstance(line, dict) and "kind" in line:
                lines.append(line)
    return lines


def change(baseline, traced):
    """Median change and the interquartile range of every traced/baseline
    pair, both in percent. None when either side has no runs."""
    if not baseline or not traced:
        return None
    median = (statistics.median(traced) / statistics.median(baseline) - 1) * 100
    pairs = sorted((t / b - 1) * 100 for t in traced for b in baseline)
    if len(pairs) == 1:
        return median, pairs[0], pairs[0]
    q1, _, q3 = statistics.quantiles(pairs, n=4, method="inclusive")
    return median, q1, q3


def pct(value):
    # U+2212 keeps a negative sign the same width as the plus in tables.
    text = f"{abs(value):.1f}%"
    return ("+" if value >= 0 else "\u2212") + text


class Results:
    def __init__(self, lines, host="a GitHub-hosted runner"):
        self.host = host
        self.vm = {}
        self.smoke = {}
        self.bench = {}
        for line in lines:
            kernel = str(line.get("kernel", "?"))
            if line["kind"] == "vm":
                # A later boot of the same kernel and mode replaces an earlier one.
                self.vm[(kernel, line.get("mode", "smoke"))] = line
            elif line["kind"] == "smoke":
                self.smoke[kernel] = line
            elif line["kind"] == "bench":
                self.bench[(kernel, line.get("scenario"), line.get("config"))] = line
        found = {k for k, _ in self.vm} | set(self.smoke) | {k for k, _, _ in self.bench}
        self.kernels = sorted(set(KERNELS) | found, key=version_key)
        # Every kernel gets a column once anything was benchmarked, so a boot
        # that produced nothing shows as "not run" instead of vanishing.
        benched = self.bench or any(mode == "bench" for _, mode in self.vm)
        self.bench_kernels = self.kernels if benched else []

    def smoke_passed(self, kernel):
        vm = self.vm.get((kernel, "smoke"))
        return bool(vm and vm.get("pass"))

    def accel(self, kernel):
        for (k, _, _), line in self.bench.items():
            if k == kernel:
                return line.get("accel", "kvm")
        return "kvm"

    def kernel_heading(self, kernel):
        return kernel if self.accel(kernel) == "kvm" else f"{kernel} (TCG)"

    def cell(self, kernel, scenario, config, spread=True):
        line = self.bench.get((kernel, scenario, config))
        if line is None:
            return "not run"
        if "error" in line:
            return "failed"
        measured = change(line.get("baseline_ns", []), line.get("traced_ns", []))
        if measured is None:
            return "no data"
        median, q1, q3 = measured
        text = pct(median)
        if spread:
            text += f" ({pct(q1)} to {pct(q3)})"
        if line.get("kernel_drops"):
            text += " \u2020"
        return text

    def daemon_cpu(self, kernel, scenario, config):
        line = self.bench.get((kernel, scenario, config))
        if not line or "error" in line or not line.get("traced_wall_s"):
            return "-"
        return f"{line['daemon_cpu_s'] / line['traced_wall_s'] * 100:.2f}%"

    def any_drops(self):
        return any(line.get("kernel_drops") for line in self.bench.values())

    def runs(self):
        reps = {(len(l.get("baseline_ns", [])), len(l.get("traced_ns", []))) for l in self.bench.values()
                if "error" not in l}
        rounds = {(l.get("scenario"), l.get("rounds")) for l in self.bench.values() if "error" not in l}
        return reps, dict(rounds)

    def markdown(self, title):
        out = [f"# {title}", ""]
        out += self.overhead_tables()
        out += self.kernel_table()
        return "\n".join(out).rstrip() + "\n"

    def overhead_tables(self):
        out = ["## Overhead", ""]
        if not self.bench_kernels:
            return out + ["No benchmark results.", ""]
        reps, rounds = self.runs()
        rep_text = ", ".join(sorted({f"{b} untraced and {t} traced" for b, t in reps}))
        accels = sorted({self.accel(k) for k in self.bench_kernels})
        alternating = {bool(l.get("alternate")) for l in self.bench.values() if "error" not in l}
        order = ", taking turns" if alternating == {True} else ""
        out += [
            "Each kernel ran in a four-vCPU QEMU guest ("
            + " and ".join("KVM" if a == "kvm" else "TCG software emulation" for a in accels)
            + f") on {self.host}. Each configuration has its own untraced baseline: "
            f"{rep_text} runs per configuration{order}. "
            "A cell is the change in median elapsed time with the daemon recording, "
            "followed by the interquartile range of every traced/untraced pair of runs. "
            "These are VM numbers: compare them release to release, not with bare metal "
            "(see \"Release measurements\" in docs/overhead.md).",
            "",
        ]
        for scenario, heading in SCENARIOS:
            if not any(s == scenario for _, s, _ in self.bench):
                continue
            out += [f"### {heading}", ""]
            if scenario in rounds:
                out += [f"{rounds[scenario]:,} rounds per run.", ""]
            out += ["| Configuration | " + " | ".join(self.kernel_heading(k) for k in self.bench_kernels) + " |",
                    "|---|" + "---:|" * len(self.bench_kernels)]
            for config, label in CONFIGS:
                cells = [self.cell(k, scenario, config) for k in self.bench_kernels]
                out.append(f"| {label} | " + " | ".join(cells) + " |")
            out.append("")
        out += ["### Daemon CPU, switch-heavy workload", "",
                "Share of one core used by `blackboxd` during the traced runs.", "",
                "| Configuration | " + " | ".join(self.kernel_heading(k) for k in self.bench_kernels) + " |",
                "|---|" + "---:|" * len(self.bench_kernels)]
        for config, label in CONFIGS:
            cells = [self.daemon_cpu(k, "switch", config) for k in self.bench_kernels]
            out.append(f"| {label} | " + " | ".join(cells) + " |")
        out.append("")
        if self.any_drops():
            out += ["\u2020 The kernel dropped records during the timed runs, so that "
                    "configuration did less work than a complete recording would.", ""]
        return out

    def kernel_table(self):
        out = ["## Supported kernels", "",
               "From the release's smoke boots: the guest loads the object, checks every hook "
               "with independent perf counters, then exercises each opt-in source. Programs "
               "attached counts the default configuration; a source's extra programs are in "
               "brackets.", "",
               "| Kernel | Package | Programs attached | Opt-in sources attached | Smoke test |",
               "|---|---|---:|---|---|"]
        for kernel in self.kernels:
            vm = self.vm.get((kernel, "smoke"), {})
            smoke = self.smoke.get(kernel, {})
            package = vm.get("package")
            package = f"{vm.get('distro', '')} `{package}`".strip() if package else "-"
            programs = smoke.get("programs")
            attached = smoke.get("sources", {})
            sources = []
            for source in SOURCES:
                if not attached.get(source):
                    continue
                extra = attached[source] - programs if isinstance(programs, int) else 0
                sources.append(f"`{source}` (+{extra})" if extra > 0 else f"`{source}`")
            source_text = ", ".join(sources) if sources else "none"
            if not vm:
                verdict = "not run"
            elif vm.get("pass"):
                verdict = "pass" if vm.get("accel", "kvm") == "kvm" else "pass (TCG)"
            else:
                verdict = "**FAIL**"
            out.append(f"| {kernel} | {package} | {programs if programs is not None else '-'} "
                       f"| {source_text} | {verdict} |")
        out.append("")
        return out

    def summary(self):
        out = ["### Measured by this release's pipeline", "",
               "| Kernel | Smoke test | Switch-heavy, default | `filter_pids`, no match | Compute-bound, default |",
               "|---|---|---:|---:|---:|"]
        for kernel in self.kernels:
            vm = self.vm.get((kernel, "smoke"))
            verdict = "not run" if vm is None else ("pass" if vm.get("pass") else "**FAIL**")
            name = self.kernel_heading(kernel) if kernel in self.bench_kernels else kernel
            out.append(f"| {name} | {verdict} | {self.cell(kernel, 'switch', 'default', False)} "
                       f"| {self.cell(kernel, 'switch', 'filter_pids', False)} "
                       f"| {self.cell(kernel, 'cpu', 'default', False)} |")
        out += ["", "Median change in elapsed time with the daemon recording, in a QEMU guest. "
                "Per-source overhead, spreads and the kernel table are in the attached "
                "`measurements.md`; raw runs in `measurements.json`.", ""]
        return "\n".join(out)


def warn(message, error=False):
    # Annotations in GitHub Actions, plain lines elsewhere.
    if os.environ.get("GITHUB_ACTIONS") == "true":
        print(f"::{'error' if error else 'warning'}::{message}", file=sys.stderr)
    else:
        print(("error: " if error else "warning: ") + message, file=sys.stderr)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("results", nargs="+", help="JSON-lines result files")
    parser.add_argument("--title", default="Release measurements")
    parser.add_argument("--markdown", type=Path)
    parser.add_argument("--summary", type=Path)
    parser.add_argument("--json", type=Path)
    parser.add_argument("--host", default="a GitHub-hosted runner",
                        help="where the VMs ran, for the table's description")
    parser.add_argument("--require", default="",
                        help="comma-separated kernels that must pass their smoke boot")
    args = parser.parse_args(argv)

    lines = load(args.results)
    results = Results(lines, args.host)
    if args.markdown:
        args.markdown.write_text(results.markdown(args.title))
    if args.summary:
        args.summary.write_text(results.summary())
    if args.json:
        args.json.write_text(json.dumps({"title": args.title, "results": lines}, indent=1, sort_keys=True) + "\n")

    for kernel in results.bench_kernels:
        bad = [f"{scenario}/{config} {results.cell(kernel, scenario, config)}"
               for scenario, _ in SCENARIOS for config, _ in CONFIGS
               if results.cell(kernel, scenario, config) in ("not run", "failed", "no data")]
        if len(bad) == len(SCENARIOS) * len(CONFIGS) and all(b.endswith("not run") for b in bad):
            warn(f"no benchmark results for {kernel}")
        elif bad:
            warn(f"benchmarks on {kernel}: " + ", ".join(bad))
    failed = [k for k in args.require.split(",") if k and not results.smoke_passed(k)]
    if failed:
        warn("smoke test failed or missing on: " + ", ".join(failed), error=True)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
