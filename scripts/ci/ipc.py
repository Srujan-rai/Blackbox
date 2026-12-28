"""Exercise both binaries as an ordinary user on a private socket."""
import json
import os
from pathlib import Path
import re
import socket as socket_mod
import stat
import subprocess
import tempfile
import time


def exercise(work):
    binaries = Path("target/release").resolve()
    socket = work / "test.sock"
    config = work / "config.toml"
    dumps = work / "dumps"
    hook = work / "hook.sh"
    hook.write_text(f"""#!/bin/sh
{{ printf 'argc=%s\\n' "$#"; for a in "$@"; do printf 'arg=%s\\n' "$a"; done; env; }} > {work}/hook.tmp
mv {work}/hook.tmp {work}/hook.last
printf 'shipped \\033[31m%s\\n' "$3" >&2
if [ -e {work}/hang ]; then sleep 30 & echo $! > {work}/sleeper; wait; fi
""")
    hook.chmod(0o755)
    prom = work / "metrics" / "blackbox.prom"
    config.write_text(f"""
[pressure]
cpu = {{ enabled = false }}
memory = {{ enabled = false }}
io = {{ enabled = false }}
oom = {{ enabled = false }}
[dump]
dir = {json.dumps(str(dumps))}
keep_last = 1
[hook]
command = [{json.dumps(str(hook))}, "--to", "a b"]
timeout_ms = 1500
[metrics]
textfile = {json.dumps(str(prom))}
interval_ms = 1000
""")

    def cli(*args):
        return subprocess.check_output([binaries / "blackbox", "--socket", socket, *args],
                                       cwd=work, timeout=10, text=True)

    # A hook others could change is a startup error, not a warning.
    hook.chmod(0o775)
    refused = subprocess.run([binaries / "blackboxd", "--config", config, "--socket", socket,
                              "--no-bpf"], capture_output=True, text=True, timeout=5)
    assert refused.returncode != 0 and "hook.command" in refused.stderr, refused
    assert "writable by group or others" in refused.stderr, refused
    hook.chmod(0o755)

    cmd = [binaries / "blackboxd", "--config", config, "--socket", socket, "--no-bpf"]
    log = open(work / "daemon.log", "w")
    with log, subprocess.Popen(cmd, stderr=log) as daemon:
        try:
            for _ in range(100):
                assert daemon.poll() is None, "daemon exited during startup"
                if socket.is_socket():
                    break
                time.sleep(0.05)
            else:
                raise RuntimeError("no control socket after 5 seconds")

            # Silent clients each hold a connection. With every slot taken a
            # client is told the daemon is busy; with one free, status must
            # answer at once instead of waiting behind the others. (This runs
            # as the daemon's owner, which only the total limit applies to.)
            silent = []
            for _ in range(32):
                conn = socket_mod.socket(socket_mod.AF_UNIX)
                conn.connect(str(socket))
                silent.append(conn)
            time.sleep(0.1)
            started = time.monotonic()
            busy = subprocess.run([binaries / "blackbox", "--socket", socket, "status"],
                                  capture_output=True, text=True, timeout=10)
            assert "busy" in busy.stdout + busy.stderr, busy
            assert time.monotonic() - started < 1, "a full daemon must refuse quickly"
            silent.pop().close()
            time.sleep(0.1)
            started = time.monotonic()
            cli("status")
            assert time.monotonic() - started < 1, "status waited behind a silent client"
            for conn in silent:
                conn.close()

            # A request this daemon does not know (a newer CLI's) gets an
            # error reply, not a silent hang-up.
            with socket_mod.socket(socket_mod.AF_UNIX) as conn:
                conn.settimeout(5)
                conn.connect(str(socket))
                conn.sendall(b'{"Frobnicate":null}\n')
                reply = b""
                while not reply.endswith(b"\n"):
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    reply += chunk
            assert b"unknown or malformed request" in reply, reply

            status = cli("status")
            assert re.search(rf"^  pid +{daemon.pid}$", status, re.M), status
            assert str(socket) in status and "collection disabled by --no-bpf" in status
            assert stat.S_IMODE(socket.stat().st_mode) == 0o600
            # A duplicate start must leave the first listener reachable.
            assert subprocess.run(cmd, capture_output=True, timeout=5).returncode != 0

            cli("dump")
            message = cli("dump")
            [generated] = list(dumps.iterdir())
            assert str(generated) in message
            # The CLI and daemon have different working directories.
            cli("dump", "-o", "manual.json")
            manual = work / "manual.json"
            for file in (generated, manual):
                trace = json.loads(file.read_text())
                if file == generated:
                    assert stat.S_IMODE(file.stat().st_mode) == 0o600
                assert trace["trigger"]["reason"] == "manual"
                assert trace["events"] == [] and not trace["runq_measured"]
            assert "no events were retained" in cli("report", manual)
            perfetto = json.loads(cli("report", manual, "--perfetto"))
            assert any(e["name"] == "trigger: manual" for e in perfetto["traceEvents"])
            assert "manual" in cli("status")
            # The metrics thread rewrites the textfile every second. Checked
            # before the hook test, which makes dumps of its own.
            time.sleep(1.5)
            assert stat.S_IMODE(prom.stat().st_mode) == 0o644
            samples = {}
            for line in prom.read_text().splitlines():
                if not line.startswith("#"):
                    name, value = line.rsplit(" ", 1)
                    samples[name] = float(value)
            assert samples['blackbox_triggers_total{reason="manual"}'] == 3, samples
            assert samples["blackbox_dumps_written_total"] == 3, samples
            assert samples["blackbox_bpf_attached"] == 0, samples
            assert f"metrics           {prom}" in cli("status")
            check_hook(work, cli, dumps)
            assert "blackboxd stopped" in cli("stop")
            assert daemon.wait(timeout=5) == 0
            assert not socket.exists()
            assert not prom.exists(), "a clean stop removes the metrics file"
        finally:
            if daemon.poll() is None:
                daemon.kill()


def hook_state(cli):
    status = cli("status")
    runs, failed, skipped = map(int, re.search(
        r"^  runs +(\d+) \((\d+) failed, (\d+) skipped", status, re.M).groups())
    return status, runs, failed, skipped


def wait_hook(cli, runs):
    for _ in range(100):
        status, done, failed, skipped = hook_state(cli)
        if done >= runs and "running now" not in status:
            return status, failed, skipped
        time.sleep(0.05)
    raise AssertionError("hook did not finish:\n" + status)


def check_hook(work, cli, dumps):
    # Earlier dumps ran it too (or were skipped while it ran): settle first.
    for _ in range(100):
        status, runs, failed, skipped = hook_state(cli)
        if "running now" not in status:
            break
        time.sleep(0.05)
    assert "post-dump hook    " + str(work / "hook.sh") + " --to a b" in status, status
    message = cli("dump")
    [path] = list(dumps.iterdir())
    assert str(path) in message
    status, failed_now, _ = wait_hook(cli, runs + 1)
    assert failed_now == failed, status
    assert f"exited with status 0 for {path}" in status, status
    record = (work / "hook.last").read_text().splitlines()
    assert record[:4] == ["argc=3", "arg=--to", "arg=a b", f"arg={path}"], record
    env = dict(line.split("=", 1) for line in record[4:] if "=" in line)
    env = {k: v for k, v in env.items() if k not in ("PWD", "OLDPWD", "SHLVL", "_")}
    assert env == {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                   "BLACKBOX_DUMP_PATH": str(path), "BLACKBOX_TRIGGER": "manual",
                   "BLACKBOX_TRIGGER_DETAIL": "requested via CLI"}, env

    # A hanging hook is killed at its timeout with what it started; a dump
    # meanwhile is not held up, and its hook is skipped, not queued.
    (work / "hang").touch()
    cli("dump")
    for _ in range(100):
        if (work / "sleeper").exists():
            break
        time.sleep(0.02)
    started = time.monotonic()
    cli("dump")
    assert time.monotonic() - started < 1, "a dump waited for the hook"
    status, failed_after, skipped_after = wait_hook(cli, runs + 2)
    assert skipped_after == skipped + 1 and failed_after == failed + 1, status
    assert "killed after the 1500 ms timeout" in status, status
    sleeper = int((work / "sleeper").read_text())
    time.sleep(0.1)
    try:
        state = Path(f"/proc/{sleeper}/stat").read_text()
    except FileNotFoundError:
        state = ""
    assert not state or ") Z" in state, f"the hook's child survived: {state}"
    (work / "hang").unlink()
    # Output reaches the log escaped: no raw terminal escapes.
    log = (work / "daemon.log").read_text()
    assert "blackboxd: hook stderr: shipped \\u{1b}[31m" in log, log
    assert "\x1b" not in log


if __name__ == "__main__":
    if os.geteuid() == 0:
        raise SystemExit("run as an unprivileged user")
    with tempfile.TemporaryDirectory() as directory:
        exercise(Path(directory).resolve())
    print("Unprivileged IPC test passed")
