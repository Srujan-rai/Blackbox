### Measured by this release's pipeline

| Kernel | Smoke test | Switch-heavy, default | `filter_pids`, no match | Compute-bound, default |
|---|---|---:|---:|---:|
| 5.15 | pass | not run | not run | not run |
| 6.1 | pass | not run | not run | not run |
| 6.8 | pass | not run | not run | not run |
| 7.0 | pass | +26.3% | +15.5% | −0.1% |

Median change in elapsed time with the daemon recording, in a QEMU guest. Per-source overhead, spreads and the kernel table are in the attached `measurements.md`; raw runs in `measurements.json`.
