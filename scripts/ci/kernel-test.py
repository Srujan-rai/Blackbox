"""Guest entry point. Any failure prevents the VM success marker."""
from contextlib import ExitStack, contextmanager
import ctypes
import json
import mmap
import os
from pathlib import Path
import re
import signal
import struct
import subprocess
import time
import threading

version, mode, *rest = Path("/test-args").read_text().splitlines()
accel = rest[0] if rest else "kvm"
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


# What the smoke test saw attach, for the supported-kernel table
# (scripts/ci/measurements.py). Printed as one JSON line at the end.
RESULT = {"kind": "smoke", "kernel": version, "release": kernel, "accel": accel,
          "programs": None, "hooks": [], "sources": {}}  # source -> programs
# `status` lines that show an opt-in source attached and recording.
SOURCE_LINES = {
    "cgroups": "  cgroups         recorded",
    "stacks": "  kernel stacks   recorded",
    "block_io": "  block i/o       latency recorded",
    "irq": "  interrupts      time per cpu",
    "cmdlines": "  exec arguments  recorded",
    "filter_tgids": "  scope           all threads of process",
    "filter_cgroups": "  scope           cgroups ",
}


def attached_programs(pid):
    """Count the daemon's attached BPF programs from its descriptors: one
    bpf link per attachment, or a perf event where the kernel or loader
    attaches a tracepoint without a link."""
    links, perf = [], 0
    for fd in Path(f"/proc/{pid}/fd").iterdir():
        try:
            target = os.readlink(fd)
        except OSError:
            continue
        if target == "anon_inode:[perf_event]":
            perf += 1
        elif target in ("anon_inode:bpf_link", "anon_inode:bpf-link",
                        "anon_inode:bpf-raw-tracepoint"):
            info = (Path(f"/proc/{pid}/fdinfo") / fd.name).read_text()
            kind = re.search(r"^link_type:\s*(\S+)", info, re.M)
            links.append(kind.group(1) if kind else "raw_tracepoint")
    # A perf link keeps its perf event alive without the daemon holding it.
    return len(links) + perf


def note_attached(pid, status):
    programs = attached_programs(pid)
    if RESULT["programs"] is None:
        RESULT["programs"] = programs
    for name, line in SOURCE_LINES.items():
        if line in status:
            # Programs attached with this source on, where it was tested.
            RESULT["sources"][name] = max(programs, RESULT["sources"].get(name, 0))


def wait_ready(daemon):
    for _ in range(300):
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
    note_attached(daemon.pid, status)
    return status


@contextmanager
def recording(*args):
    with subprocess.Popen(["blackboxd", *args]) as daemon:
        try:
            status = wait_ready(daemon)
            yield status
            cli("stop")
            assert daemon.wait(timeout=5) == 0
        finally:
            if daemon.poll() is None:
                daemon.kill()


def smoke():
    with recording():
        # One known child must be seen on all three lifecycle hooks.
        with ExitStack() as stack:
            counters = perf_counters(stack)
            with subprocess.Popen(["/bin/busybox", "sleep", "0.05"]) as child:
                assert child.wait(timeout=5) == 0
            for name, fds in counters.items():
                count = sum(int.from_bytes(os.read(fd, 8), "little") for fd in fds)
                assert count > 0, f"perf could not observe sched_{name}"
                RESULT["hooks"].append(f"sched_{name}")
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


def parse_exposition(text):
    """Samples of a Prometheus text exposition, checking every one is typed."""
    typed, samples = set(), {}
    line_re = re.compile(r'^([a-zA-Z_:][a-zA-Z0-9_:]*)(\{(?:[a-zA-Z_][a-zA-Z0-9_]*="(?:[^"\\\n]|\\.)*",?)*\})? (\S+)$')
    for line in text.splitlines():
        if line.startswith("# TYPE "):
            name, kind = line.split()[2:4]
            assert kind in ("counter", "gauge"), line
            typed.add(name)
        elif line.startswith("# HELP "):
            continue
        else:
            m = line_re.match(line)
            assert m, f"not exposition format: {line!r}"
            assert m.group(1) in typed, f"untyped sample: {line!r}"
            samples[m.group(1) + (m.group(2) or "")] = float(m.group(3))
    return samples


def metrics():
    # The textfile appears with a readable mode, parses, counts switches
    # and the manual dump, and is removed by a clean stop.
    prom = Path("/var/lib/node_exporter/textfile_collector/blackbox.prom")
    config = Path("/tmp/metrics.toml")
    config.write_text(f'[metrics]\ntextfile = "{prom}"\ninterval_ms = 1000\n')
    with recording("--config", config):
        cli("dump", "-o", "/tmp/metrics-dump.json")
        time.sleep(2.5)
        assert prom.stat().st_mode & 0o777 == 0o644, oct(prom.stat().st_mode)
        samples = parse_exposition(prom.read_text())
        assert samples["blackbox_bpf_attached"] == 1, samples
        assert samples['blackbox_events_recorded_total{stream="sched"}'] > 0, samples
        assert samples['blackbox_triggers_total{reason="manual"}'] == 1, samples
        assert samples["blackbox_dumps_written_total"] == 1, samples
        assert samples["blackbox_runq_measured"] == 1, samples
        assert 'blackbox_runq_latency_seconds{quantile="0.99"}' in samples, samples
        assert 'blackbox_kernel_drops_total{stream="lifecycle"}' in samples, samples
        status = cli("status")
        assert f"metrics           {prom}" in status, status
        assert not list(prom.parent.glob(".*.tmp"))
    assert not prom.exists(), "a clean stop must remove the metrics file"
    print("Metrics passed:", int(samples['blackbox_events_recorded_total{stream="sched"}']),
          "switches")


def process_scope():
    # Both workers exit before the dump. The daemon must see new and
    # existing threads without a procfs snapshot or a list of their TIDs.
    tgid = os.getpid()
    config = Path("/tmp/process.toml")
    config.write_text(f"[bpf]\nfilter_tgids = [{tgid}]\n")
    go = threading.Event()

    def work():
        go.wait()
        for _ in range(6):
            time.sleep(0.01)

    workers = [threading.Thread(target=work, daemon=True) for _ in range(2)]
    workers[0].start()
    with recording("--config", config) as status:
        assert f"all threads of process(es) [{tgid}]" in status
        workers[1].start()
        go.set()
        # Another process running the same executable is outside the scope.
        with subprocess.Popen(["python3", "-c", "import time; time.sleep(.05)"]) as child:
            assert child.wait(timeout=5) == 0
        for thread in workers:
            thread.join(timeout=5)
            assert not thread.is_alive()
        time.sleep(0.2)
        path = "/tmp/process.json"
        cli("dump", "-o", path)
        dump = json.loads(Path(path).read_text())
        assert dump["schema_version"] == 4 and dump["filter_tgids"] == [tgid]
        for event in dump["events"]:
            assert tgid in (event.get("prev_tgid"), event.get("next_tgid")), event
            if event.get("next_tgid") != tgid:
                assert not event.get("runq_ns")
        for thread in workers:
            tid = thread.native_id
            assert any(e["next_pid"] == tid and e.get("next_tgid") == tgid and e.get("runq_ns")
                       for e in dump["events"])
            assert any(e["pid"] == tid and e["kind"] == "exit" for e in dump["lifecycle"])
        assert all(e["pid"] != child.pid for e in dump["lifecycle"])
        report = cli("report", path)
        assert "CPU by process" in report and f"tgid {tgid}" in report
        assert all(f"tid {t.native_id}" in report for t in workers)
        assert all(e["tgid"] == tgid for e in dump["lifecycle"])
        trace = json.loads(cli("report", path, "--perfetto"))
        sched = [e for e in trace["traceEvents"] if e.get("cat") == "sched"]
        assert all(e["pid"] == tgid for e in sched)
        tids = {e["tid"] for e in sched}
        assert tids == {tgid, *(t.native_id for t in workers)}, tids
        print("Process scope passed for worker TIDs", sorted(tids))


def cgroup_attribution():
    # The same executable in two cgroups must be told apart, and a cgroup
    # removed before the dump keeps its ID without a path.
    root = Path("/sys/fs/cgroup")
    groups = {name: root / name for name in ("svc-a", "svc-b", "gone")}
    for group in groups.values():
        group.mkdir()
    ids = {name: group.stat().st_ino for name, group in groups.items()}
    config = Path("/tmp/cgroups.toml")
    config.write_text("[bpf]\ncgroups = true\n")
    spin = "echo $$ > {}/cgroup.procs; i=0; while [ $i -lt 30000 ]; do i=$((i+1)); done"
    with recording("--config", config) as status:
        assert "cgroups         recorded" in status
        children = {}
        for name, group in groups.items():
            with subprocess.Popen(["/bin/busybox", "sh", "-c", spin.format(group)]) as child:
                assert child.wait(timeout=30) == 0
            children[name] = child.pid
        groups["gone"].rmdir()
        time.sleep(0.2)
        path = "/tmp/cgroups.json"
        cli("dump", "-o", path)
    dump = json.loads(Path(path).read_text())
    assert dump["schema_version"] == 3 and dump["cgroups_recorded"]
    assert "filter_tgids" not in dump
    assert all("prev_tgid" not in e and "next_tgid" not in e for e in dump["events"])
    assert all(not e.get("tgid") for e in dump["lifecycle"])
    names = {c["id"]: c["path"] for c in dump["cgroups"]}
    for name, pid in children.items():
        seen = {e["next_cgroup"] for e in dump["events"] if e["next_pid"] == pid}
        assert ids[name] in seen, (name, seen, ids)
        assert all(e["prev_cgroup"] in seen for e in dump["events"] if e["prev_pid"] == pid)
    assert names[ids["svc-a"]] == "/svc-a" and names[ids["svc-b"]] == "/svc-b", names
    assert names[ids["gone"]] is None, names
    assert names[root.stat().st_ino] == "/", names
    report = cli("report", path)
    assert "cpu by cgroup" in report and "/svc-a" in report and "/svc-b" in report
    assert f"cgroup {ids['gone']} (removed before the dump)" in report
    trace = json.loads(cli("report", path, "--perfetto"))
    labels = {e["args"].get("cgroup") for e in trace["traceEvents"]
              if e.get("name") == "on-cpu" and e["tid"] == children["svc-a"]}
    assert "/svc-a" in labels, labels
    print("Cgroup attribution passed for", {n: ids[n] for n in groups})


def cgroup_scope():
    # Only /svc-a and /later and below. /later does not exist at startup, a
    # child cgroup appears after attachment, and /svc-a is recreated with a
    # new ID as `systemctl restart` does. /svc-b runs the same loop outside.
    root = Path("/sys/fs/cgroup")
    for name in ("svc-a", "svc-b"):
        (root / name).mkdir(exist_ok=True)
    config = Path("/tmp/scope.toml")
    config.write_text('[bpf]\nfilter_cgroups = ["/svc-a", "/later"]\n')
    spin = "echo $$ > {}/cgroup.procs; i=0; while [ $i -lt 30000 ]; do i=$((i+1)); done"

    def run(group):
        with subprocess.Popen(["/bin/busybox", "sh", "-c", spin.format(group)]) as child:
            assert child.wait(timeout=30) == 0
        return child.pid

    with recording("--config", config) as status:
        assert "cgroups /svc-a, /later and below" in status, status
        assert "not present     /later" in status, status
        (root / "svc-a" / "child").mkdir()
        kept = {"child": run(root / "svc-a" / "child")}
        outside = run(root / "svc-b")
        (root / "svc-a" / "child").rmdir()
        old_id = (root / "svc-a").stat().st_ino
        (root / "svc-a").rmdir()
        (root / "svc-a").mkdir()
        (root / "later").mkdir()
        assert (root / "svc-a").stat().st_ino != old_id
        time.sleep(1.2)  # two refresh periods
        assert "not present" not in cli("status")
        kept["restarted"] = run(root / "svc-a")
        kept["later"] = run(root / "later")
        time.sleep(0.2)
        path = "/tmp/scope.json"
        cli("dump", "-o", path)
    dump = json.loads(Path(path).read_text())
    assert dump["schema_version"] == 5 and dump["filter_cgroups"] == ["/svc-a", "/later"]
    names = {c["id"]: c["path"] for c in dump["cgroups"]}
    for name, pid in kept.items():
        ids = {e["next_cgroup"] for e in dump["events"] if e["next_pid"] == pid}
        assert ids and 0 not in ids, (name, ids)
        assert any(e["pid"] == pid and e["kind"] == "exit" for e in dump["lifecycle"]), name
    assert names[next(e["next_cgroup"] for e in dump["events"]
                      if e["next_pid"] == kept["later"])] == "/later"
    assert all(e.get("next_cgroup", 0) == 0 for e in dump["events"] if e["next_pid"] == outside)
    assert all(e.get("prev_cgroup", 0) == 0 for e in dump["events"] if e["prev_pid"] == outside)
    assert all(e["pid"] != outside for e in dump["lifecycle"])
    assert "/svc-b" not in names.values(), names
    report = cli("report", path)
    assert "cgroups /svc-a, /later and below" in report and "/later" in report
    assert f"pid {outside} " not in report, report
    print("Cgroup scope passed for", kept, "outside", outside)


def cmdlines():
    # Arguments are recorded, long ones are cut and flagged, and the
    # environment that follows argv in memory never appears.
    config = Path("/tmp/cmdlines.toml")
    config.write_text("[bpf]\ncmdlines = true\n")
    secret = "env-secret-" + "x" * 20
    long_arg = "a" * 300
    with recording("--config", config) as status:
        assert "exec arguments  recorded" in status
        env = dict(os.environ, BLACKBOX_SECRET=secret)
        for args in (["echo", "hello world", "two"], ["echo", long_arg]):
            subprocess.run(["/bin/busybox", *args], check=True, env=env,
                           stdout=subprocess.DEVNULL)
        time.sleep(0.2)
        path = "/tmp/cmdlines.json"
        cli("dump", "-o", path)
    text = Path(path).read_text()
    assert secret not in text, "environment leaked into the dump"
    execs = [e for e in json.loads(text)["lifecycle"]
             if e["kind"] == "exec" and e["name"].endswith("busybox")]
    argvs = [e.get("argv") for e in execs]
    assert ["/bin/busybox", "echo", "hello world", "two"] in argvs, argvs
    cut = [e for e in execs if e.get("argv", [""])[1:2] == ["echo"]
           and e["argv"][-1].startswith("aaa")]
    assert cut and cut[0]["argv_truncated"], cut
    assert len("\0".join(cut[0]["argv"])) <= 248
    report = cli("report", path)
    assert "/bin/busybox echo hello world two" in report, report
    print("Command lines passed:", len(execs), "execs")


def stacks():
    # A task blocked in a known place must carry that place in its stack:
    # nanosleep for `sleep`, pipe_read for `cat` on an empty pipe.
    config = Path("/tmp/stacks.toml")
    config.write_text("[bpf]\nstacks = true\n")
    with recording("--config", config) as status:
        assert "kernel stacks   recorded" in status, status
        sleeper = subprocess.Popen(["/bin/busybox", "sleep", "0.3"])
        reader = subprocess.Popen(["/bin/busybox", "cat"], stdin=subprocess.PIPE,
                                  stdout=subprocess.DEVNULL)
        time.sleep(0.3)
        reader.communicate(b"done")
        sleeper.wait()
        time.sleep(0.2)
        path = "/tmp/stacks.json"
        cli("dump", "-o", path)
    text = Path(path).read_text()
    dump = json.loads(text)
    assert dump["stacks_recorded"] and dump["stacks"], "no stacks recorded"
    assert "ffffffff" not in text, "raw kernel address in the dump"
    stacks = {s["id"]: s["frames"] for s in dump["stacks"]}

    def frames_of(pid):
        return [stacks[e["prev_stack"]] for e in dump["events"]
                if e["prev_pid"] == pid and e.get("prev_stack")]

    for pid, needle in ((sleeper.pid, "nanosleep"), (reader.pid, "pipe_read")):
        seen = frames_of(pid)
        assert any(needle in f for frames in seen for f in frames), (needle, seen)
    report = cli("report", path)
    assert "blocked time by kernel stack" in report, report
    assert "pipe_read" in report, report
    section = report.split("blocked time by kernel stack")[1].split("\n\n\n")[0]
    print("\n".join(section.splitlines()[:16]))
    print("Kernel stacks passed:", len(stacks), "distinct stacks")


def block_io():
    # Direct I/O to a loop device over a tmpfs file goes through the block
    # layer like any disk: each request must appear with its latency.
    if not Path("/dev/loop-control").exists() and Path("/loop.ko").exists():
        subprocess.run(["insmod", "/loop.ko"], check=True)
    for _ in range(50):
        if Path("/dev/loop0").exists():
            break
        time.sleep(0.1)
    image = Path("/tmp/disk.img")
    with image.open("wb") as f:
        f.truncate(16 << 20)
    subprocess.run(["losetup", "/dev/loop0", str(image)], check=True)
    config = Path("/tmp/block.toml")
    config.write_text("[bpf]\nblock_io = true\n")
    blocks = 64
    try:
        with recording("--config", config) as status:
            assert "block i/o       latency recorded" in status, status
            buf = mmap.mmap(-1, 4096)  # page-aligned, as O_DIRECT requires
            buf.write(b"b" * 4096)
            fd = os.open("/dev/loop0", os.O_RDWR | os.O_DIRECT)
            try:
                for i in range(blocks):
                    os.pwritev(fd, [buf], i * 4096)
                os.fsync(fd)
                for i in range(blocks):
                    os.preadv(fd, [buf], i * 4096)
            finally:
                os.close(fd)
            time.sleep(0.3)
            path = "/tmp/block.json"
            cli("dump", "-o", path)
    finally:
        subprocess.run(["losetup", "-d", "/dev/loop0"], check=False)
    dump = json.loads(Path(path).read_text())
    assert dump["block_io_recorded"], "block I/O not recorded"
    names = {d["dev"]: d.get("name") for d in dump["block_devices"]}
    ios = [e for e in dump["block_io"] if names.get(e["dev"]) == "loop0"]
    reads = [e for e in ios if e["rwbs"].startswith("R")]
    writes = [e for e in ios if "W" in e["rwbs"] and e["nr_sector"]]
    # Requests may be merged, never multiplied; all bytes must be there.
    for kind, done in (("read", reads), ("write", writes)):
        assert sum(e["nr_sector"] for e in done) * 512 >= blocks * 4096, (kind, done)
        assert all(0 < e["latency_ns"] < 10**9 for e in done), done
    report = cli("report", path)
    section = report.split("block i/o latency")[1].split("\n\n\n")[0]
    assert "loop0" in section and "read" in section and "write" in section, report
    assert any(l.split()[1:3] == ["write", str(blocks)] for l in section.splitlines()
               if l.strip().startswith("loop0")), section
    print("\n".join(section.splitlines()[:8]))
    print("Block I/O passed:", len(reads), "reads and", len(writes), "writes on loop0")


def irq_time():
    # Even an idle guest runs timer, RCU and scheduler softirqs: samples must
    # arrive every ~250 ms with some softirq time and no CPU above 100%.
    config = Path("/tmp/irq.toml")
    config.write_text("[bpf]\nirq = true\n")
    with recording("--config", config) as status:
        assert "interrupts      time per cpu sampled" in status, status
        end = time.time() + 1.5
        while time.time() < end:
            sum(range(20000))
            time.sleep(0.001)
        path = "/tmp/irq.json"
        cli("dump", "-o", path)
    dump = json.loads(Path(path).read_text())
    assert dump["irq_recorded"], "interrupt time not recorded"
    samples = dump["irq"]
    assert len(samples) >= 4, samples
    for s in samples:
        assert 0.2e9 <= s["interval_ns"] <= 1e9, s["interval_ns"]
        for c in s["cpus"]:
            spent = c["hardirq_ns"] + sum(c["softirq_ns"])
            assert spent <= s["interval_ns"] * 1.05, (c, s["interval_ns"])
    soft = sum(sum(c["softirq_ns"]) for s in samples for c in s["cpus"])
    hard = sum(c["hardirq_ns"] for s in samples for c in s["cpus"])
    assert soft > 0, "no softirq time at all"
    report = cli("report", path)
    section = report.split("interrupt time")[1].split("\n\n\n")[0]
    print("\n".join(section.splitlines()[:8]))
    print(f"Interrupt time passed: {len(samples)} samples, softirq {soft} ns, hardirq {hard} ns")


def journal():
    # SIGKILL leaves the last window on disk, and `blackbox recover` rebuilds
    # it from the files alone, with no daemon (as after a reboot).
    jdir = Path("/tmp/journal")
    config = Path("/tmp/journal.toml")
    config.write_text("[bpf]\nstacks = true\ncmdlines = true\n"
                      f'[journal]\nenabled = true\ndir = "{jdir}"\nflush_interval_ms = 200\n')
    with subprocess.Popen(["blackboxd", "--config", config]) as daemon:
        try:
            status = wait_ready(daemon)
            assert f"journal           {jdir}" in status, status
            children = []
            for i in range(3):
                with subprocess.Popen(["/bin/busybox", "echo", "journal-marker", str(i)],
                                      stdout=subprocess.DEVNULL) as child:
                    assert child.wait(timeout=5) == 0
                children.append(child.pid)
            # Wait until records from after the children are on disk. The
            # first flush with stacks parses /proc/kallsyms, slow under TCG.
            done = time.time_ns()
            for _ in range(300):
                status = cli("status")
                flushed = [int(l.split("unix ")[1].rstrip("ns")) for l in status.splitlines()
                           if l.strip().startswith("on disk up to")]
                if flushed and flushed[0] > done + 300_000_000:
                    break
                time.sleep(0.1)
            else:
                raise AssertionError("the journal never flushed:\n" + status)
            print(status.split("journal  ")[1])
            assert "FAILING" not in status, status
            daemon.kill()
            assert daemon.wait(timeout=5) == -9
        finally:
            if daemon.poll() is None:
                daemon.kill()
    # The killed daemon left its socket and PID file behind.
    Path("/run/blackbox/blackboxd.sock").unlink(missing_ok=True)
    Path("/run/blackbox/blackboxd.pid").unlink(missing_ok=True)
    assert jdir.stat().st_mode & 0o777 == 0o700
    segments = sorted(jdir.iterdir())
    assert segments and all(p.stat().st_mode & 0o777 == 0o600 for p in segments), segments
    out = "/tmp/recovered.json"
    print(cli("recover", "--dir", str(jdir), "-o", out))
    assert Path(out).stat().st_mode & 0o777 == 0o600
    dump = json.loads(Path(out).read_text())
    assert dump["trigger"]["reason"] == "recovered"
    assert dump["events"] and dump["lifecycle"]
    assert dump["stacks_recorded"] and dump["stacks"]
    assert dump["host"]["boot_id"] == Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    for pid in children:
        execs = [e for e in dump["lifecycle"] if e["pid"] == pid and e["kind"] == "exec"]
        assert execs and "journal-marker" in execs[0].get("argv", []), (pid, execs)
        assert any(e["next_pid"] == pid for e in dump["events"]), pid
    report = cli("report", out)
    assert "recovered" in report, report
    assert json.loads(cli("report", out, "--perfetto"))["traceEvents"]
    print(cli("recover", "--dir", str(jdir), "--list"))

    # A disk smaller than the budget fills up: the journal reports it, keeps
    # the newest history in what fits, and recording never stops.
    small = Path("/tmp/small")
    small.mkdir()
    subprocess.run(["mount", "-t", "tmpfs", "-o", "size=1m,mode=0700", "tmpfs", str(small)],
                   check=True)
    try:
        sdir = small / "journal"
        config.write_text(f'[journal]\nenabled = true\ndir = "{sdir}"\nmax_bytes = 4194304\n'
                          "segment_bytes = 262144\nflush_interval_ms = 200\n")
        with recording("--config", config):
            spin = "i=0; while [ $i -lt 200 ]; do /bin/busybox true; i=$((i+1)); done"
            failed = False
            for _ in range(60):
                subprocess.run(["/bin/busybox", "sh", "-c", spin], check=True, timeout=30)
                status = cli("status")
                if "failed flushes" in status:
                    failed = True
                    break
            print(status.split("journal  ")[1])
            assert failed, "the journal never hit the full disk"
            assert "bpf collection    attached" in status
            used = sum(p.stat().st_size for p in sdir.iterdir())
            assert used <= 1 << 20, used
            # Space is reclaimed from the oldest segments and writes resume.
            for _ in range(20):
                subprocess.run(["/bin/busybox", "sh", "-c", spin], check=True, timeout=30)
                if "FAILING" not in cli("status"):
                    break
            else:
                raise AssertionError("journal writes never resumed:\n" + cli("status"))
            # With the budget lowered to what fits, rotation makes room in
            # time: more load causes no more failures.
            def failures():
                line = [l for l in cli("status").splitlines() if "failed flushes" in l]
                return int(line[0].split()[2])
            before = failures()
            for _ in range(3):
                subprocess.run(["/bin/busybox", "sh", "-c", spin], check=True, timeout=30)
            assert failures() == before, (before, cli("status"))
        print(cli("recover", "--dir", str(sdir), "-o", "/tmp/small.json"))
        assert json.loads(Path("/tmp/small.json").read_text())["events"]
    finally:
        subprocess.run(["umount", str(small)], check=False)
    print("Journal passed:", len(dump["events"]), "switches recovered after SIGKILL")


def wait_for(predicate, what, tries=150):
    for _ in range(tries):
        value = predicate()
        if value:
            return value
        time.sleep(0.1)
    raise AssertionError(what)


def status_with(text):
    status = cli("status")
    return status if text in status else None


def hook():
    # The post-dump hook gets the dump path and its environment, and a hook
    # that hangs is killed at its timeout together with what it started.
    work = Path("/tmp/hook")
    work.mkdir(mode=0o755)
    script = work / "ship.sh"
    script.write_text(f"""#!/bin/sh
{{ for a in "$@"; do echo "arg=$a"; done; env; grep '^Cap' /proc/self/status; }} > {work}/out.tmp
mv {work}/out.tmp {work}/out
if [ -e {work}/hang ]; then sleep 60 & echo $! > {work}/sleeper; wait; fi
""")
    script.chmod(0o755)
    config = Path("/tmp/hook.toml")
    config.write_text(f'[dump]\ndir = "{work}/dumps"\n'
                      f'[hook]\ncommand = ["{script}", "--flag"]\ntimeout_ms = 1000\n')
    with recording("--config", str(config)) as status:
        assert f"post-dump hook    {script} --flag" in status, status
        cli("dump")
        status = wait_for(lambda: status_with("exited with status 0"), "the hook never finished")
        [dump] = list((work / "dumps").glob("blackbox-*.json"))
        lines = (work / "out").read_text().splitlines()
        assert lines[:2] == ["arg=--flag", f"arg={dump}"], lines
        assert f"BLACKBOX_DUMP_PATH={dump}" in lines and "BLACKBOX_TRIGGER=manual" in lines
        assert not any(l.startswith(("HOME=", "BLACKBOX_BPF_OBJECT=")) for l in lines), lines
        (work / "hang").touch()
        cli("dump")
        status = wait_for(lambda: status_with("1000 ms timeout"), "the hanging hook was not killed")
        print("\n".join(status.split("post-dump hook")[1].splitlines()[:4]))
        sleeper = (work / "sleeper").read_text().strip()
        stat = Path(f"/proc/{sleeper}/stat")
        assert not stat.exists() or ") Z" in stat.read_text(), "the hook's child survived"
    print("Hook passed")


CAP_DAC_READ_SEARCH, CAP_SYSLOG, CAP_PERFMON, CAP_BPF = 2, 34, 38, 39
SERVICE_CAPS = (CAP_BPF, CAP_PERFMON, CAP_DAC_READ_SEARCH, CAP_SYSLOG)


def as_user(uid, caps=()):
    """preexec_fn: become `uid` keeping exactly `caps`, as systemd does
    with User= and AmbientCapabilities= (no setpriv or capsh here)."""
    def drop():
        libc = ctypes.CDLL(None, use_errno=True)

        def check(ret, what):
            if ret != 0:
                raise OSError(ctypes.get_errno(), what)

        check(libc.prctl(8, 1, 0, 0, 0), "PR_SET_KEEPCAPS")
        os.setgroups([])
        os.setgid(uid)
        os.setuid(uid)
        mask = sum(1 << c for c in caps)
        low, high = mask & 0xffffffff, mask >> 32
        # _LINUX_CAPABILITY_VERSION_3 header, then two
        # {effective, permitted, inheritable} words.
        header = struct.pack("=Ii", 0x20080522, 0)
        data = struct.pack("=6I", low, low, low, high, high, high)
        check(libc.capset(header, data), "capset")
        for cap in caps:
            # PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE: kept across execve.
            check(libc.prctl(47, 2, cap, 0, 0), f"ambient {cap}")
    return drop


def cap_eff(pid):
    for line in Path(f"/proc/{pid}/status").read_text().splitlines():
        if line.startswith("CapEff:"):
            return int(line.split()[1], 16)
    raise AssertionError("no CapEff")


@contextmanager
def service(uid, caps, config):
    """blackboxd as the systemd unit runs it: a service user owning the
    pre-created runtime and state directories."""
    run = Path("/run/blackbox")
    run.mkdir(mode=0o755, exist_ok=True)
    os.chown(run, uid, uid)
    state = Path("/tmp/state-%d" % uid)
    state.mkdir(mode=0o755, exist_ok=True)
    os.chown(state, uid, uid)
    with subprocess.Popen(["blackboxd", "--config", config],
                          preexec_fn=as_user(uid, caps)) as daemon:
        try:
            for _ in range(300):
                assert daemon.poll() is None, "daemon exited"
                if (run / "blackboxd.sock").exists():
                    status = cli("status")
                    if "starting up" not in status:
                        break
                time.sleep(0.1)
            else:
                raise RuntimeError("daemon startup timed out")
            print(status)
            assert cap_eff(daemon.pid) == sum(1 << c for c in caps), hex(cap_eff(daemon.pid))
            assert os.stat(run / "blackboxd.sock").st_uid == uid
            assert (run / "blackboxd.pid").read_text() == str(daemon.pid)
            yield status
            cli("stop")
            assert daemon.wait(timeout=5) == 0
        finally:
            if daemon.poll() is None:
                daemon.kill()
            os.chown(run, 0, 0)


def capabilities():
    # The systemd unit's setup: uid 65534 with CAP_BPF, CAP_PERFMON,
    # CAP_DAC_READ_SEARCH (tracefs) and CAP_SYSLOG (kernel symbols) only.
    uid = 65534
    # Most distributions mount tracefs 0700 root; so does the kernel default
    # on some versions. Make it so, where tracefs allows it, to show that
    # CAP_DAC_READ_SEARCH is what lets the service user resolve tracepoints.
    tracefs = Path("/sys/kernel/tracing")
    old_mode = tracefs.stat().st_mode & 0o777
    try:
        os.chmod(tracefs, 0o700)
    except OSError as err:
        print("cannot chmod tracefs:", err)
    try:
        capabilities_with(uid, tracefs.stat().st_mode & 0o777)
    finally:
        os.chmod(tracefs, old_mode)


def sysctl(name, value=None):
    path = Path(f"/proc/sys/kernel/{name}")
    if value is not None:
        path.write_text(str(value))
    return int(path.read_text())


def check_service_user(uid, config):
    # Stacks use a raw tracepoint for switches and the tracefs-resolved
    # tracepoints for fork/exec/exit, so this covers both kinds of attach,
    # kernel memory reads and /proc/kallsyms.
    with service(uid, SERVICE_CAPS, config) as status:
        if "perf_event_open refused" in status:
            # Debian/Ubuntu paranoid levels above 2 that predate CAP_PERFMON:
            # the raw switch hook attaches, the rest is named as lost.
            assert "bpf collection    attached" in status, status
            assert "fork/exec/exit not recorded" in status, status
            assert f"perf_event_paranoid is {sysctl('perf_event_paranoid')}" in status
            return False
        assert "bpf collection    attached" in status and "kernel stacks" in status
        assert "runq latency    measured" in status
        assert "warning" not in status, status
        with subprocess.Popen(["/bin/busybox", "sleep", "0.2"]) as child:
            assert child.wait(timeout=5) == 0
        time.sleep(0.3)
        # Root and the service user may dump; another user may not.
        cli("dump")
        dumps = sorted(Path(f"/tmp/state-{uid}/dumps").glob("blackbox-*.json"))
        assert dumps and os.stat(dumps[0]).st_uid == uid
        assert os.stat(dumps[0]).st_mode & 0o777 == 0o600
        trace = json.loads(dumps[0].read_text())
        # The hook runs as the service user, without the daemon's ambient
        # capabilities.
        caps_file = Path(f"/tmp/state-{uid}/hook-caps")
        text = wait_for(lambda: caps_file.exists() and caps_file.read_text(),
                        "the service user's hook never ran")
        sets = dict(line.split(":\t") for line in text.splitlines())
        assert all(int(sets[k], 16) == 0 for k in ("CapInh", "CapPrm", "CapEff", "CapAmb")), sets
        assert any(e["next_pid"] == child.pid for e in trace["events"])
        kinds = {e["kind"] for e in trace["lifecycle"]
                 if child.pid in (e["pid"], e.get("peer_pid"))}
        assert kinds == {"fork", "exec", "exit"}, kinds
        frames = [f for s in trace["stacks"] for f in s["frames"]]
        assert any("nanosleep" in f for f in frames), frames[:40]
        own = subprocess.run(["blackbox", "dump"], preexec_fn=as_user(uid),
                             capture_output=True, text=True, timeout=15)
        assert own.returncode == 0, own
        other = subprocess.run(["blackbox", "dump"], preexec_fn=as_user(65533),
                               capture_output=True, text=True, timeout=15)
        assert other.returncode != 0, other
        assert "permission denied" in other.stdout + other.stderr, other
        assert "running" in subprocess.check_output(["blackbox", "status"], text=True,
                                                     preexec_fn=as_user(65533), timeout=15)
        print("Service user dump:", dumps[0], len(trace["events"]), "switches")
    return True


def capabilities_with(uid, tracefs_mode):
    paranoid = sysctl("perf_event_paranoid")
    print("tracefs mode", oct(tracefs_mode), "perf_event_paranoid", paranoid,
          "kptr_restrict", sysctl("kptr_restrict"))
    config = Path("/tmp/caps.toml")
    hook_script = Path("/tmp/hook-caps.sh")
    hook_script.write_text(f"""#!/bin/sh
grep '^Cap' /proc/self/status > /tmp/state-{uid}/hook-caps.tmp
mv /tmp/state-{uid}/hook-caps.tmp /tmp/state-{uid}/hook-caps
""")
    hook_script.chmod(0o755)
    config.write_text(f'[dump]\ndir = "/tmp/state-{uid}/dumps"\n[bpf]\nstacks = true\n'
                      f'[hook]\ncommand = ["{hook_script}"]\n')
    if not check_service_user(uid, config):
        # The documented way out on such kernels.
        print("perf_event_paranoid", paranoid, "refuses CAP_PERFMON here; retrying at 2")
        sysctl("perf_event_paranoid", 2)
        assert check_service_user(uid, config)

    # Without CAP_SYSLOG, stacks would record but not be named; without
    # CAP_DAC_READ_SEARCH a 0700 tracefs stops every tracepoint attach.
    # kallsyms_show_value(): addresses need CAP_SYSLOG unless kptr_restrict
    # is 0 and perf_event_paranoid allows kernel profiling.
    hidden = sysctl("kptr_restrict") > 0 or sysctl("perf_event_paranoid") > 1
    with service(uid, (CAP_BPF, CAP_PERFMON), config) as status:
        assert ("CAP_SYSLOG missing" in status) == hidden, (hidden, status)
        if tracefs_mode & 0o005 != 0o005:
            # The raw switch hook still attaches; status names what is lost.
            assert "tracefs unreadable" in status and "fork/exec/exit" in status, status
    config.write_text(f'[dump]\ndir = "/tmp/state-{uid}/dumps"\n')
    if tracefs_mode & 0o005 != 0o005:
        with service(uid, (CAP_BPF, CAP_PERFMON), config) as status:
            assert "NOT attached" in status, status
            assert "CAP_DAC_READ_SEARCH missing" in status, status

    # No capabilities at all: degraded, still serving status and dumps.
    with service(uid, (), config) as status:
        assert "bpf collection    NOT attached" in status
        assert "CAP_BPF missing" in status and "CAP_PERFMON missing" in status, status
        cli("dump", "-o", "/tmp/caps-none.json")
        assert json.loads(Path("/tmp/caps-none.json").read_text())["events"] == []
    sysctl("perf_event_paranoid", paranoid)
    print("Capabilities passed")


def diff_check():
    # One dump at rest, one under a named busybox spinner. The diff must load
    # both, match tasks by name and show the spinner as new.
    # Bursts with sleeps between them: the spinner must switch out inside
    # the window for its on-CPU time to be recorded.
    spin = ("printf diffspin > /proc/$$/comm; n=0; while [ $n -lt 40 ]; do "
            "i=0; while [ $i -lt 3000 ]; do i=$((i+1)); done; "
            "/bin/busybox usleep 10000; n=$((n+1)); done")
    with recording():
        time.sleep(1.5)
        cli("dump", "-o", "/tmp/idle.json")
        subprocess.run(["/bin/busybox", "sh", "-c", spin], check=True, timeout=60)
        time.sleep(0.2)
        cli("dump", "-o", "/tmp/busy.json")
    out = cli("diff", "/tmp/idle.json", "/tmp/busy.json", "--top", "1000")
    print(out)
    assert "matched by name (comm), not pid" in out
    assert "different hosts" not in out and "different boots" not in out
    task = out.split("\ncpu by task\n")[1].split("\n\n\n")[0]
    rows = [l for l in task.splitlines() if l.endswith("  diffspin")]
    assert rows and "new" in rows[0], task
    print("Diff passed:", rows[0].strip())


def bench_args():
    args = dict(line.split("=", 1) for line in Path("/bench-args").read_text().splitlines())
    return (int(args["reps"]), {"switch": int(args["switch_rounds"]), "cpu": int(args["cpu_rounds"])},
            args["configs"].split() or list(BENCH_CONFIGS))


# Each configuration gets its own untraced baseline, alternating with its
# traced runs, so drift on the host shows up in both halves of a comparison.
BENCH_CONFIGS = {
    "default": {},
    "filter_pids": {"FILTER_PIDS": "999999"},
    "cgroups": {"CGROUPS": "1"},
    "stacks": {"STACKS": "1"},
    "block_io": {"BLOCK_IO": "1"},
    "irq": {"IRQ": "1"},
    "cmdlines": {"CMDLINES": "1"},
}


def bench():
    reps, rounds, configs = bench_args()
    failed = []
    for scenario in ("switch", "cpu"):
        for config in configs:
            result = Path("/tmp/bench-result.json")
            result.unlink(missing_ok=True)
            env = dict(os.environ, **BENCH_CONFIGS[config], SCENARIO=scenario,
                       ROUNDS=str(rounds[scenario]), REPS=str(reps), PIN_BENCH="0", ALTERNATE="1",
                       KEEP="/tmp/bench.json", RESULT_JSON=str(result))
            line = {"kind": "bench", "kernel": version, "release": kernel, "accel": accel,
                    "scenario": scenario, "config": config}
            try:
                subprocess.run(["bash", "/bench.sh"], check=True, env=env, timeout=900)
                line.update(json.loads(result.read_text()))
                if config == "filter_pids":
                    dump = json.loads(Path("/tmp/bench.json").read_text())
                    assert dump["filter_pids"] == [999999] and not dump["events"]
            except (subprocess.SubprocessError, OSError, AssertionError, ValueError) as err:
                print(f"bench {scenario}/{config} failed: {err!r}")
                line["error"] = repr(err)
                failed.append(f"{scenario}/{config}")
            print("BLACKBOX_RESULT", json.dumps(line, sort_keys=True))
    assert not failed, failed


def schedstat(pid):
    """On-CPU ns, run-queue wait ns and times run, from the kernel's own
    CONFIG_SCHED_INFO accounting, independent of every hook Blackbox uses."""
    path = Path(f"/proc/{pid}/task/{pid}/schedstat")
    assert path.exists(), "no schedstat: kernel built without CONFIG_SCHED_INFO"
    return tuple(map(int, path.read_text().split()))


def contended_child(cpu, busy):
    # A forked child must never return into the test.
    try:
        os.sched_setaffinity(0, {cpu})
        while True:
            if busy:
                continue
            # Run about 0.3 ms, then sleep about 1 ms: every turn is a wakeup.
            spin = time.monotonic_ns() + 300_000
            while time.monotonic_ns() < spin:
                pass
            time.sleep(0.001)
    finally:
        os._exit(1)


def stop_all(tasks):
    """Stop every task and wait until none is running or queued, so a
    schedstat read falls where neither tool has a wait or slice open."""
    for pid in tasks:
        os.kill(pid, signal.SIGSTOP)
    for pid in tasks:
        wait_for(lambda: Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0] == "T",
                 f"pid {pid} to stop")
    # The state is visible just before the task's own switch-out.
    time.sleep(0.05)


def schedstat_crosscheck():
    """Compare per-task on-CPU time and run-queue waits with schedstat.

    The guests have neither runqlat nor perf, so the reference is the
    kernel's per-task accounting. Three busy processes and two that sleep
    and wake share CPU 3 for 2 s, covering preemption and wakeup waits.
    The reader stays on CPU 0 so it neither competes nor delays itself.

    Window edges: a read while a task runs or waits splits a slice or a
    wait, and each tool would split it at a slightly different time. So
    the tasks are stopped (SIGSTOP) for both reads and resumed in between:
    every slice and wait then starts and ends between the reads, in both
    views, and Blackbox's are summed whole. SIGCONT is a wakeup, so the
    first wait of each task is measured like any other.

    The remaining difference is where each tool puts a switch. Blackbox
    stamps the sched_switch tracepoint; the kernel charges both tasks at
    its cached run-queue clock, read earlier in __schedule() and, after a
    wakeup preemption, at the wakeup itself (rq_clock_skip_update). That
    moves time between a task and its neighbour, or between a task's
    on-CPU time and its wait, but never creates or loses any. The
    measured spread and how the allowances follow from it are in
    docs/validation.md ("Kernel scheduler accounting").
    """
    cpu, span = 3, 2.0
    affinity = os.sched_getaffinity(0)
    os.sched_setaffinity(0, {0})
    busy = (True, True, True, False, False)
    tasks = []
    try:
        with recording():
            for spin in busy:
                pid = os.fork()
                if pid == 0:
                    contended_child(cpu, spin)
                tasks.append(pid)
            time.sleep(0.3)
            stop_all(tasks)
            before = {pid: schedstat(pid) for pid in tasks}
            t0 = time.monotonic_ns()
            for pid in tasks:
                os.kill(pid, signal.SIGCONT)
            time.sleep(span)
            stop_all(tasks)
            after = {pid: schedstat(pid) for pid in tasks}
            t1 = time.monotonic_ns()
            path = "/tmp/schedstat.json"
            cli("dump", "-o", path)
    finally:
        for pid in tasks:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
        os.sched_setaffinity(0, affinity)
    dump = json.loads(Path(path).read_text())
    assert dump["runq_measured"] and dump["overhead"]["events_dropped_kernel"] == 0
    base = dump["window"]["start_monotonic_ns"]
    assert base < t0, dump["window"]
    lo, hi = (t0 - base) / 1000, (t1 - base) / 1000
    # Perfetto slices come from the same reconstruction as the report:
    # on-cpu slices, and runnable gaps split by the measured waits.
    trace = json.loads(cli("report", path, "--perfetto"))

    ms = 1e6
    totals = [0, 0]
    for pid, spin in zip(tasks, busy):
        (run0, wait0, n0), (run1, wait1, n1) = before[pid], after[pid]
        mine = [e for e in trace["traceEvents"] if e.get("cat") == "sched" and e["tid"] == pid
                and lo < e["ts"] + e["dur"] <= hi]
        oncpu = 1000 * sum(e["dur"] for e in mine if e["name"] == "on-cpu")
        waited = 1000 * sum(e["dur"] for e in mine if e["name"] == "runnable")
        switch_ins = [e for e in dump["events"] if e["next_pid"] == pid and t0 < e["ts_ns"] <= t1]
        runs = len(switch_ins)
        # The BPF measurement itself, independent of the gap reconstruction:
        # every switch-in carries its wait, so the sum is the task's run-queue
        # time from the RUNQ stamps alone.
        measured = sum(e.get("runq_ns", 0) for e in switch_ins)
        unmeasured = sum(1 for e in switch_ins if not e.get("runq_ns"))
        run, wait, count = run1 - run0, wait1 - wait0, n1 - n0
        print(f"  {'busy ' if spin else 'sleep'} pid {pid}: on-cpu {run / ms:.3f} / "
              f"{oncpu / ms:.3f} ms, wait {wait / ms:.3f} / {waited / ms:.3f} ms, "
              f"runq_ns {measured / ms:.3f} ms, runs {count} / {runs} (schedstat / Blackbox)")
        assert count > 100 and wait > 0, "schedstat is not counting"
        assert abs(runs - count) <= 2, (runs, count)
        allowed = 3 * ms + 2 * count * 40_000
        assert abs(oncpu - run) <= allowed, ("on-cpu", pid, oncpu, run, allowed)
        assert abs(waited - wait) <= allowed, ("wait", pid, waited, wait, allowed)
        assert unmeasured == 0, ("switch-ins without runq_ns", pid, unmeasured)
        assert abs(measured - wait) <= allowed, ("runq_ns", pid, measured, wait, allowed)
        if spin:
            # Never blocked between the stops: on-CPU time plus waiting
            # is its whole runnable time in both views, however split.
            assert abs(oncpu + waited - run - wait) <= 2 * ms + (run + wait) / 1000, pid
        totals[0] += run
        totals[1] += oncpu
    run, oncpu = totals
    print(f"  total on-cpu {run / ms:.3f} / {oncpu / ms:.3f} ms "
          f"({(oncpu - run) / run:+.3%})")
    assert abs(oncpu - run) <= 2 * ms + run / 500, "total on-CPU time differs"
    print("Schedstat cross-check passed")

smoke()
if mode == "smoke":
    schedstat_crosscheck()
    # The guest's root comes from an initramfs built without root: owned by
    # the builder and group/world writable. A real root is root's and 0755,
    # and the journal refuses to sit below anything else.
    os.chown("/", 0, 0)
    os.chmod("/", 0o755)
    metrics()
    journal()
    hook()
    capabilities()
    irq_time()
    block_io()
    stacks()
    cmdlines()
    process_scope()
    cgroup_attribution()
    cgroup_scope()
    diff_check()
    print("BLACKBOX_RESULT", json.dumps(RESULT, sort_keys=True))
elif mode == "bench":
    bench()
