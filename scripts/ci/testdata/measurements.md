# Blackbox sample measurements

## Overhead

Each kernel ran in a four-vCPU QEMU guest (KVM) on a shared i5-1135G7 workstation (recorded sample). Each configuration has its own untraced baseline: 7 untraced and 7 traced runs per configuration, taking turns. A cell is the change in median elapsed time with the daemon recording, followed by the interquartile range of every traced/untraced pair of runs. These are VM numbers: compare them release to release, not with bare metal (see "Release measurements" in docs/overhead.md).

### Switch-heavy workload (`blackbox-bench switch`)

100,000 rounds per run.

| Configuration | 5.15 | 6.1 | 6.8 | 7.0 |
|---|---:|---:|---:|---:|
| Default (machine-wide) | not run | not run | not run | +26.3% (+14.7% to +37.0%) |
| `filter_pids`, no match | not run | not run | not run | +15.5% (+0.5% to +28.9%) |
| `cgroups` | not run | not run | not run | +33.0% (+27.7% to +41.1%) |
| `stacks` | not run | not run | not run | +41.1% (+35.5% to +44.0%) |
| `block_io` | not run | not run | not run | +29.3% (+26.3% to +31.1%) |
| `irq` | not run | not run | not run | +28.2% (+24.0% to +31.7%) |
| `cmdlines` | not run | not run | not run | +34.4% (+24.9% to +37.5%) |

### Compute-bound control (`blackbox-bench cpu`)

200,000 rounds per run.

| Configuration | 5.15 | 6.1 | 6.8 | 7.0 |
|---|---:|---:|---:|---:|
| Default (machine-wide) | not run | not run | not run | −0.1% (−2.6% to +1.0%) |
| `filter_pids`, no match | not run | not run | not run | +2.1% (−1.4% to +6.3%) |
| `cgroups` | not run | not run | not run | +4.0% (−0.8% to +5.9%) |
| `stacks` | not run | not run | not run | +0.6% (−6.6% to +6.4%) |
| `block_io` | not run | not run | not run | +10.0% (−4.8% to +16.2%) |
| `irq` | not run | not run | not run | +8.6% (−4.9% to +20.5%) |
| `cmdlines` | not run | not run | not run | −0.8% (−11.0% to +9.3%) |

### Daemon CPU, switch-heavy workload

Share of one core used by `blackboxd` during the traced runs.

| Configuration | 5.15 | 6.1 | 6.8 | 7.0 |
|---|---:|---:|---:|---:|
| Default (machine-wide) | - | - | - | 4.15% |
| `filter_pids`, no match | - | - | - | 0.23% |
| `cgroups` | - | - | - | 4.49% |
| `stacks` | - | - | - | 4.59% |
| `block_io` | - | - | - | 4.33% |
| `irq` | - | - | - | 4.26% |
| `cmdlines` | - | - | - | 4.18% |

## Supported kernels

From the release's smoke boots: the guest loads the object, checks every hook with independent perf counters, then exercises each opt-in source. Programs attached counts the default configuration; a source's extra programs are in brackets.

| Kernel | Package | Programs attached | Opt-in sources attached | Smoke test |
|---|---|---:|---|---|
| 5.15 | Ubuntu `linux-image-5.15.0-25-generic_5.15.0-25.25_amd64` | 6 | `cgroups`, `filter_tgids`, `filter_cgroups`, `stacks`, `block_io` (+2), `irq` (+4), `cmdlines` | pass |
| 6.1 | Debian `linux-image-6.1.0-47-cloud-amd64_6.1.170-3_amd64` | 6 | `cgroups`, `filter_tgids`, `filter_cgroups`, `stacks`, `block_io` (+2), `irq` (+4), `cmdlines` | pass |
| 6.8 | Ubuntu `linux-image-6.8.0-31-generic_6.8.0-31.31_amd64` | 6 | `cgroups`, `filter_tgids`, `filter_cgroups`, `stacks`, `block_io` (+2), `irq` (+4), `cmdlines` | pass |
| 7.0 | Ubuntu `linux-image-7.0.0-14-generic_7.0.0-14.14_amd64` | 6 | `cgroups`, `filter_tgids`, `filter_cgroups`, `stacks`, `block_io` (+2), `irq` (+4), `cmdlines` | pass |
