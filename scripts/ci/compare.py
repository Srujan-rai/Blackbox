"""Cross-check one contention workload in the diskless VM against BCC and perf."""
from collections import Counter
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time


def contend(worker):
    # Two runnable threads share one CPU. Vary the length of each turn so
    # the comparison exercises several runqlat buckets, well above 1 us.
    os.sched_setaffinity(0, {0})
    durations = (250_000,) if worker else (350_000, 700_000, 1_400_000, 2_800_000)
    end = time.monotonic() + 2.5
    i = 0
    while time.monotonic() < end:
        until = time.monotonic_ns() + durations[i % len(durations)]
        while time.monotonic_ns() < until:
            pass
        os.sched_yield()
        i += 1


def workload():
    # Give runqlat a single-threaded target PID before starting contention.
    worker = os.fork()
    if worker == 0:
        os.kill(os.getpid(), signal.SIGSTOP)
        contend(True)
        os._exit(0)
    _, status = os.waitpid(worker, os.WUNTRACED)
    assert os.WIFSTOPPED(status)
    Path("/tmp/pid").write_text(str(worker))
    with subprocess.Popen(["runqlat", "-p", str(worker)], stdout=subprocess.PIPE,
                          text=True) as bcc:
        try:
            time.sleep(0.5)
            assert bcc.poll() is None, "runqlat exited before the workload"
            os.kill(worker, signal.SIGCONT)
            contend(False)
            _, status = os.waitpid(worker, 0)
            assert status == 0
            bcc.send_signal(signal.SIGINT)
            histogram, _ = bcc.communicate(timeout=5)
            assert bcc.returncode == 0
            Path("/tmp/histogram").write_text(histogram)
        finally:
            if bcc.poll() is None:
                bcc.kill()


def compare_waits(events, pid, histogram):
    # runqlat folds 0 and 1 us together, then reports 2-3, 4-7, etc.
    reference = Counter()
    for upper, count in re.findall(r"->\s*(\d+)\s*:\s*(\d+)", histogram):
        reference[int(upper).bit_length() - 1] += int(count)
    measured = Counter(max(0, (e["runq_ns"] // 1000).bit_length() - 1)
                       for e in events if e["next_pid"] == pid and e.get("runq_ns"))
    n, m = sum(reference.values()), sum(measured.values())
    print(f"Wait samples for PID {pid}  runqlat {n}, Blackbox {m}")
    assert min(n, m) >= 300, "insufficient samples"
    a = b = 0
    distance = 0
    for bucket in sorted(reference.keys() | measured.keys()):
        a += reference[bucket]
        b += measured[bucket]
        distance = max(distance, abs(a / n - b / m))
        print(f"  < {2 ** (bucket + 1):6d} us   {a/n:7.2%}   {b/m:7.2%}")
    print(f"Maximum cumulative difference {distance:.2%}")
    assert abs(m - n) / n <= 0.05, "sample count differs by over 5%"
    assert distance <= 0.10, "cumulative percentages differ by over 10 points"


def compare_cpu(pid, summary, report):
    row = re.search(rf"^\s*[\d.]+%\s+([\d.]+)(ms|s)\s+pid {pid}\s", report, re.M)
    assert row, report
    measured = float(row[1]) * (1000 if row[2] == "s" else 1)
    perf = re.search(rf"^\s*[^|\n]+:{pid}\s+\|\s*([\d.]+) ms\s*\|\s*(\d+)", summary, re.M)
    assert perf and int(perf[2]) >= 300, summary
    reference = float(perf[1])
    assert reference > 0, "empty perf sched runtime"
    difference = abs(measured - reference) / reference
    print(f"On-CPU for PID {pid}  perf sched {reference} ms, Blackbox {measured} ms "
          f"(difference {difference:.2%})")
    assert difference <= 0.05, "on-CPU time differs by over 5%"


def compare():
    data = "/tmp/perf.data"
    subprocess.run(["perf", "sched", "record", "-a", "-o", data, "--", "python3",
                    __file__, "workload"], check=True, timeout=20)
    pid = int(Path("/tmp/pid").read_text())
    summary = subprocess.check_output(["perf", "sched", "latency", "-i", data, "-p"], text=True, timeout=10)
    trace = "/tmp/compare.json"
    subprocess.run(["blackbox", "dump", "-o", trace], check=True, timeout=5)
    dump = json.loads(Path(trace).read_text())
    assert dump["runq_measured"] and not dump["window"]["truncated"]
    assert dump["overhead"]["events_dropped_kernel"] == 0
    report = subprocess.check_output(["blackbox", "report", trace, "--top", "100"],
                                     text=True, timeout=5)
    histogram = Path("/tmp/histogram").read_text()
    compare_waits(dump["events"], pid, histogram)
    compare_cpu(pid, summary, report)


if __name__ == "__main__":
    if not Path("/test-args").is_file():
        raise SystemExit("run this inside kernel-vm.sh ... compare")
    if sys.argv[1:] == ["workload"]:
        workload()
    else:
        compare()
