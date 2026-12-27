"""Guest entry point. Any failure prevents the VM success marker."""
from contextlib import ExitStack
import ctypes
import json
import os
from pathlib import Path
import struct
import subprocess
import time

version, mode = Path("/test-args").read_text().splitlines()
kernel = os.uname().release
print("Running on", kernel)
assert kernel.startswith(version + ".")
assert Path("/sys/kernel/btf/vmlinux").is_file()


def cli(*args):
    return subprocess.check_output(["blackbox", *args], text=True, timeout=15)


def perf_counters(stack):
    # A zero return from a BPF tracepoint can hide the event from perf.
    # Open counting listeners for every hook on all vCPUs before the child runs.
    libc = ctypes.CDLL(None, use_errno=True)
    counters = {}
    for name in ("switch", "wakeup", "wakeup_new", "process_fork", "process_exec", "process_exit"):
        event = int(Path(f"/sys/kernel/tracing/events/sched/sched_{name}/id").read_text())
        # x86_64 perf_event_open, PERF_TYPE_TRACEPOINT, PERF_ATTR_SIZE_VER0.
        attr = struct.pack("=IIQ48x", 2, 64, event)
        counters[name] = []
        for cpu in os.sched_getaffinity(0):
            fd = libc.syscall(298, attr, -1, cpu, -1, 0)
            if fd < 0:
                raise OSError(ctypes.get_errno(), name)
            stack.callback(os.close, fd)
            counters[name].append(fd)
    return counters


def smoke():
    with subprocess.Popen(["blackboxd"]) as daemon:
        try:
            for _ in range(100):
                assert daemon.poll() is None, "daemon exited"
                if Path("/run/blackbox/blackboxd.sock").exists():
                    status = cli("status")
                    if "starting up" not in status:
                        break
                time.sleep(0.1)
            else:
                raise RuntimeError("daemon startup timed out")
            print(status)
            assert "bpf collection    attached" in status
            assert "runq latency    measured" in status
            # One known child must be seen on all three lifecycle hooks.
            with ExitStack() as stack:
                counters = perf_counters(stack)
                with subprocess.Popen(["/bin/busybox", "sleep", "0.05"]) as child:
                    assert child.wait(timeout=5) == 0
                for name, fds in counters.items():
                    count = sum(int.from_bytes(os.read(fd, 8), "little") for fd in fds)
                    assert count > 0, f"perf could not observe sched_{name}"
            time.sleep(0.3)
            cli("dump", "-o", "/tmp/trace.json")
            trace = json.loads(Path("/tmp/trace.json").read_bytes())
            assert trace["runq_measured"]
            pid = child.pid
            kinds = {e["kind"] for e in trace["lifecycle"]
                     if e["peer_pid" if e["kind"] == "fork" else "pid"] == pid}
            assert kinds == {"fork", "exec", "exit"}, kinds
            switches = [e for e in trace["events"] if e["next_pid"] == pid]
            assert any(e.get("runq_ns", 0) > 0 for e in switches), switches
            assert any(e["prev_pid"] == pid for e in trace["events"])
            assert "run-queue latency" in cli("report", "/tmp/trace.json")
            assert json.loads(cli("report", "/tmp/trace.json", "--perfetto"))["traceEvents"]
            print("Switches:", len(trace["events"]), "child:", pid, "lifecycle:", sorted(kinds))
            if mode == "compare":
                subprocess.run(["python3", "-u", "/compare.py"], check=True, timeout=45)
            cli("stop")
            assert daemon.wait(timeout=5) == 0
        finally:
            if daemon.poll() is None:
                daemon.kill()


smoke()
if mode == "bench":
    for pid in ("", "999999"):
        subprocess.run(["bash", "/bench.sh"], check=True,
                       env=dict(os.environ, FILTER_PIDS=pid, KEEP="/tmp/bench.json",
                                PIN_BENCH="0", REPS="7"))
        if pid:
            dump = json.loads(Path("/tmp/bench.json").read_text())
            assert dump["filter_pids"] == [int(pid)] and not dump["events"]
