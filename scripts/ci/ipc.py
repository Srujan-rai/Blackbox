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
    config.write_text(f"""
[pressure]
cpu = {{ enabled = false }}
memory = {{ enabled = false }}
io = {{ enabled = false }}
oom = {{ enabled = false }}
[dump]
dir = {json.dumps(str(dumps))}
keep_last = 1
""")

    def cli(*args):
        return subprocess.check_output([binaries / "blackbox", "--socket", socket, *args],
                                       cwd=work, timeout=10, text=True)

    cmd = [binaries / "blackboxd", "--config", config, "--socket", socket, "--no-bpf"]
    with subprocess.Popen(cmd) as daemon:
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
            assert "blackboxd stopped" in cli("stop")
            assert daemon.wait(timeout=5) == 0
            assert not socket.exists()
        finally:
            if daemon.poll() is None:
                daemon.kill()


if __name__ == "__main__":
    if os.geteuid() == 0:
        raise SystemExit("run as an unprivileged user")
    with tempfile.TemporaryDirectory() as directory:
        exercise(Path(directory))
    print("Unprivileged IPC test passed")
