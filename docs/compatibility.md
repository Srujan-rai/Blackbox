# Compatibility policy

What a 1.x release promises, and what it does not. "1.x" means every
release from 1.0 up to, not including, 2.0.

## Dumps

- Every 1.x reader loads every dump any earlier release wrote, back to
  schema 1. `blackbox report`, `--perfetto` and `diff` work on all of them;
  sections a dump has no data for say so instead of failing.
- Recordings write schema 3 (machine-wide or thread-filtered), 4 (process
  filter) or 5 (cgroup filter). A higher version only appears when a
  recording uses a feature whose fields an older reader would misread, and
  older readers refuse it with an error naming the version.
- Fields keep their name, type and meaning; additions are optional. The
  full rules are in [the dump format](dump-format.md#stability), enforced by
  `crates/cli/tests/frozen.rs`.

## Configuration

- Every key in [the configuration reference](configuration.md) keeps its
  name, default and meaning for all of 1.x, enforced by the same test.
- New keys are optional and default to earlier behaviour.
- Deprecation: a key that is to go away is first documented as deprecated
  and logged as a warning at startup for at least one minor release, keeps
  working throughout 1.x, and is removed no earlier than 2.0.
- Unknown keys are rejected at startup with an error naming them. A config
  written for a later 1.x release therefore fails loudly on an older daemon
  instead of being half-applied.

## Journal

- A 1.x `blackbox recover` reads journals written by any earlier 1.x daemon
  (segment format 1). A segment with a newer format number is skipped, and
  `recover --list` shows it as unreadable; it is never misread.

## Daemon, CLI and BPF object

- Install the daemon, CLI and `blackbox-bpf.o` from the same release; that
  is the supported combination, and the packages and tarball ship them
  together.
- Across 1.x the control socket protocol only grows: a newer CLI reads
  `status` from an older daemon (every field defaults when absent), and an
  older CLI ignores fields it does not know. A request a daemon does not
  know is answered with an error, not misread.
- A daemon run with an older BPF object degrades instead of failing:
  sources the object lacks are reported as not recorded in `status` and in
  dumps (for example `runq_measured: false`). A newer object with an older
  daemon is not supported.

## Kernels

- Supported: Linux 5.15 or newer with BTF (`/sys/kernel/btf/vmlinux`) and
  PSI. Every release is tested in CI on 5.15 (Ubuntu), 6.1 (Debian), 6.8
  (Ubuntu) and 7.0 (Ubuntu), and the release notes carry the tested list.
- A kernel series stays supported while it is maintained upstream as a
  longterm kernel or shipped by a supported release of Debian, Ubuntu LTS,
  Fedora or RHEL. Dropping one happens only in a minor release, announced
  in the previous release's notes.
- Newer kernels are expected to work: tracepoint layouts are read from
  tracefs and BTF at startup, not hard-coded. A kernel that moves a field we
  read is a bug; report it.
- Some sources need more than the base: `[bpf].stacks` needs `CAP_SYSLOG`
  for symbols, and on kernels whose distribution sets
  `kernel.perf_event_paranoid` above 2 an unprivileged service needs the
  sysctl lowered (see [operations](operations.md)). `status` names what is
  missing.

## Build

- The minimum supported Rust version (MSRV) is in `Cargo.toml`
  (`rust-version`). Raising it is allowed in a minor release and is noted in
  the release notes. The BPF object builds with the pinned nightly and
  `bpf-linker` described in `crates/bpf/BUILD_NOTES.md`.
- Released binaries are built for x86_64 Linux with glibc 2.39 or newer.
  Older distributions build from source.

## Not covered

- The text output of `report`, `diff` and `status` is for people and may
  change in any release. Scripts should read dumps, `blackbox report
  --perfetto`, or the metrics file.
- Metric names in the node_exporter file are stable within 1.x; HELP texts
  are not.
- Anything marked experimental in the docs.
