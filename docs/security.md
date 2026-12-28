# Privileges, privacy and threat model

## Least privilege

Loading and attaching the BPF program is the only privileged act. Reading
PSI and generating reports need no capabilities.

The systemd unit (`contrib/blackboxd.service`) runs the daemon as the
unprivileged `blackbox` system user with only these capabilities, both
ambient and as the bounding set, and `NoNewPrivileges=yes`:

- `CAP_BPF` and `CAP_PERFMON`: load and attach the tracing programs (Linux
  5.8+). `CAP_PERFMON` lets the programs read kernel memory, which is how
  they read task fields; that is inherent to the job.
- `CAP_DAC_READ_SEARCH`: read tracefs, which is `0700 root` on most
  distributions. It allows reading any file, so the unit pairs it with
  `ProtectSystem=strict` and `ProtectHome=yes`; the daemon itself only
  reads tracefs, `/proc`, `/sys`, its config and the BPF object.
- `CAP_SYSLOG`: see kernel symbol addresses for `[bpf].stacks`. Dumps
  never contain those addresses (see below). Remove it when stacks are off.

Compared with root the daemon cannot write outside `/run/blackbox` and
`/var/lib/blackbox`, load modules, change ownership or permissions of other
users' files, or use the network (`PrivateNetwork=yes`,
`RestrictAddressFamilies=AF_UNIX`). Kernels before 5.8 have no `CAP_BPF`, so
there the daemon must run as root (`contrib/blackboxd-root.conf`); and so it
must on Debian and Ubuntu kernels whose `perf_event_paranoid` levels above
2 accept only `CAP_SYS_ADMIN`, unless the level is lowered to the upstream
default of 2 (`contrib/blackbox.sysctl.conf`). Level 2 still keeps
unprivileged users from profiling the kernel. Missing
capabilities are named in `blackbox status`; see
[operations.md](operations.md#privileges).

## What is recorded

Only what the kernel puts in the scheduler tracepoints:

- the 15-character `comm` of switching and exiting tasks
- pids, the previous task state, a timestamp and a CPU id
- on `fork`, the child's `comm`; on `exec`, the **executed path** (up to 15
  characters, e.g. `/usr/bin/psql`)

By default Blackbox does **not** capture command lines, arguments,
environment variables or memory contents.

With `[bpf].cmdlines = true` (off by default) each recorded exec also keeps
the new program's arguments, up to 248 bytes. Arguments can carry
passwords, tokens or customer data (`mysql -pSECRET`, `curl -H
"Authorization: ..."`), and dumps keep them for as long as the files
exist. Enable it only where whoever can read the dump directory may also
see those arguments. The BPF program reads only the `mm->arg_start` to
`arg_end` range, never the environment that follows it, and the kernel
VM tests check that an environment variable set for the child never
appears in the dump. Cgroup paths (`[bpf].cgroups`) are recorded as they
appear in the cgroup2 hierarchy and can include unit or container names.

With `[bpf].block_io` dumps hold device numbers, sector positions and
sizes of block requests, but no file names, data or processes.

With `[bpf].stacks` dumps hold kernel function names and offsets from the
stacks of blocked tasks. They never hold raw kernel addresses, which would
reveal the randomized kernel base (KASLR) to anyone who can read a dump:
addresses are resolved when the dump is written, and an address with no
symbol is written as `?`.

## No network

The daemon neither listens on nor dials a network socket. It speaks
line-delimited JSON over a local Unix socket, one request per connection.

## Control socket access

- The default socket is mode `0666`, so any local user can run `blackbox status`.
  An explicit [private socket](operations.md#private-control-socket) uses mode `0600`.
- `blackbox dump` and `blackbox stop` are restricted to the daemon's owner
  (the `blackbox` service user under the systemd unit, otherwise whoever
  started it) and root via `SO_PEERCRED` (the kernel-reported peer identity, which cannot be
  spoofed). Set `[ipc].restrict_mutations = false` to open them to every
  local user.
- Choosing a dump path with `-o` is always restricted to root or the daemon's
  owner, because the daemon writes that file with its own privileges. Under
  the systemd unit those are the service user's, inside a read-only file
  system except `/run/blackbox` and `/var/lib/blackbox`, so even root cannot
  use `-o` to make the daemon write elsewhere.
- To restrict even `status`, pre-create `/run/blackbox` with a stricter mode.
  The daemon never loosens a directory it did not create.
- Requests are capped at 8 KiB and must arrive in full within 2 s, and the
  response write has the same timeout. A client that sends an endless line or
  trickles bytes is dropped instead of growing memory or holding the control
  thread. Each connection is served on its own thread, and an unprivileged
  user may hold at most 4 connections (32 in all), so a user who floods the
  socket is refused with a "busy" error without delaying anyone else.
  Root and the daemon owner are not limited per user, so such a flood
  cannot lock them out. Dumps run one at a time.

## Names in reports are untrusted

Any local user can name a process anything, including terminal escape
sequences. `blackbox report` prints control and invisible characters as escapes
such as `\u{1b}`. The dump file keeps the original names, so do not print it raw
to a terminal.

## Dumps at rest

Dumps in the dump directory are mode `0600`. A dump written to an explicit
`blackbox dump -o PATH` (allowed only for root or the daemon owner) is
`0644`, so it can be read straight back, unless it carries exec arguments
from `[bpf].cmdlines`; then it is `0600` too. Writes use a fresh `O_EXCL`
temporary file followed by a rename or hard link, so a symlink planted in a
shared directory such as `/tmp` is replaced, never followed.

## Journal at rest

The optional journal (`[journal]`, off by default) holds the same data as a
dump: every process name on the host, and with `[bpf].cmdlines` exec
arguments. It is kept as long as the disk budget allows, not just for the
window, so treat it like the dump directory.

- The daemon creates the directory mode `0700` and refuses one that is a
  symlink, writable by group or others, or owned by another user. Every
  existing ancestor must belong to root or the daemon and not be writable by
  group or others unless sticky (like `/tmp`), so no other user can rename
  one and swap the directory: segment files are opened by path, so the path
  must be one only root or the daemon can change. Segment files are `0600`.
- No frame is larger than a segment (or the reader's limit): a flush too big
  for one is split, and a single record that cannot fit alone (an interrupt
  sample of a very large machine against a small `segment_bytes`) is left
  out, counted as `skipped records` in `status` and logged, never reported
  as written. Older history is never deleted to make room for one frame.
- Segments are created with `O_CREAT | O_EXCL`, which fails rather than
  follows a symlink planted at the name. The journal only ever deletes
  regular files named `segment-<16 digits>.bbj` in its own directory, and
  never follows a symlink; recovery skips symlinks too.
- Kernel stacks are symbolised before they are written: no raw kernel
  addresses reach the disk.
- `blackbox recover` writes its dump `0600`.

## Post-dump hook

`[hook].command` (off by default) is a program the daemon starts after every
dump. It runs as the daemon's user: root if the daemon runs as root, the
`blackbox` user under the systemd unit. Treat configuring it like adding a
root cron job, and keep the program as simple as the job allows.

- **No shell.** The command is an argv array; the dump path is one more
  argument. Nothing is interpreted, so a dump path or trigger detail can
  never become shell syntax.
- **No capabilities.** Under the systemd unit the daemon's capabilities
  are ambient, and an unprivileged `execve` keeps ambient capabilities. The
  daemon clears its ambient and inheritable sets at startup, before any
  thread exists (its own effective and permitted sets are untouched, and it
  never executes anything else), and refuses to run the hook if
  `/proc/thread-self/status` still shows an ambient capability. A hook
  under the unit therefore runs as the plain `blackbox` user with no
  capabilities. A daemon running as root starts a root hook with root's
  capabilities.
- **The program file is trusted only if only root or the daemon can change
  it.** It must be a regular executable file owned by root or the daemon's
  user and not writable by group or others, and every directory above it
  must be owned by root or the daemon's user and not writable by group or
  others unless sticky. The configured path must be canonical (no symlink
  in any component, no `..`), so every component that is checked is the one
  executed; a symlink could be swapped by its owner between the check and
  the `execve`.
  Checked at startup (a configuration error) and before every run (a
  refused run, logged and counted), so a file loosened later is not run.
  An interpreter named by a `#!` line is not checked: point it at a system
  interpreter such as `/bin/sh`.
- **Minimal environment.** Only `PATH` (fixed), `BLACKBOX_DUMP_PATH`,
  `BLACKBOX_TRIGGER` and `BLACKBOX_TRIGGER_DETAIL`; nothing else of the
  daemon's environment. Working directory `/`, stdin `/dev/null`.
- **Bounded.** One hook at a time, in its own process group, killed with
  everything left in that group at `timeout_ms` and at daemon shutdown, and
  always reaped. A process that leaves the group (`setsid`) is not tracked.
- **Untrusted output.** The first 4 KiB of stdout and of stderr go to the
  daemon's log on one line each, with newlines, terminal escapes and
  invisible characters escaped, so a hook cannot forge log lines or drive
  the terminal of whoever reads the log.
- **Sandbox.** Under the systemd unit the hook inherits the unit's sandbox:
  no network (`PrivateNetwork=yes`), a read-only file system except
  `/run/blackbox` and `/var/lib/blackbox`, and `NoNewPrivileges=yes`, so
  setuid programs such as `sudo` do not gain privileges.
  [operations.md](operations.md#shipping-dumps-off-the-host) shows how to
  ship dumps without loosening it.
- **Arguments stay private.** `blackbox status` shows the full command and
  the last dump path only to root and the daemon's owner; other users see
  the program and how many arguments follow it. The startup log names only
  the program. Arguments can still be read from `/proc/<pid>/cmdline` while
  the hook runs, like any process's, so pass secrets in a file the hook
  reads, not on the command line.
- The dump the hook receives is the `0600` file the daemon wrote, readable
  by the hook because it runs as the same user.

## Metrics file

The optional `[metrics].textfile` (off by default) holds only counters and
run-queue percentiles: no process names, pids, cgroups or paths, so it is
written `0644` for node_exporter to read. Its directory may not belong to
the daemon, so each write follows the journal's ownership rule, with the
last directory relaxed for node_exporter setups:

- Every ancestor of the directory must belong to root or the daemon and not
  be writable by group or others unless sticky (like `/tmp`). Existing
  ancestors are checked before a missing directory is created (`0755`), and
  the whole path is checked again after.
- The directory itself may belong to any user (such as `node_exporter`),
  but must not be a symlink and must not be writable by group or others
  unless sticky. A sticky group-writable directory (`1775 root:blackbox`)
  lets the daemon add its file without letting group members replace it.

After the check the directory is opened once with `O_DIRECTORY |
O_NOFOLLOW`, and the daemon refuses it if the descriptor is not the
directory it checked. The temporary file is created `O_EXCL | O_NOFOLLOW`
through that descriptor, renamed over the target within it and, on failure,
unlinked within it, so a directory swapped after the check is never written
to and a symlink planted at either name is replaced, never followed.

A clean stop removes the file only if it is still the one the daemon last
put there (same device and inode, a regular file, checked with no symlink
followed), and only after the directory passes the same check again.
Anything else at that name is left alone.

## Honest output

Dumps carry their own completeness counters (evictions and kernel drops), so a
trace that lost events says so rather than looking authoritative.
