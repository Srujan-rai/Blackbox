//! Which Linux capabilities the daemon has, and what that means for
//! collection.
//!
//! The daemon does not need to be root. On kernels since 5.8 it needs
//! `CAP_BPF` (maps and programs) and `CAP_PERFMON` (tracing programs, kernel
//! memory reads, perf events), plus read access to tracefs, which most
//! distributions mount `0700 root` (`CAP_DAC_READ_SEARCH` bypasses that).
//! `CAP_SYSLOG` is only needed for `[bpf].stacks`, to read kernel symbol
//! addresses. When one is missing the kernel answers with a bare `EPERM`, or
//! aya reports "tracefs not found"; this module turns what the daemon can
//! observe about itself into a precise explanation instead.
//!
//! Everything here is pure: the caller reads `/proc/self/status` and probes
//! tracefs and `/proc/kallsyms`, then passes the results in.

/// Capability numbers from `linux/capability.h`.
pub const CAP_DAC_OVERRIDE: u32 = 1;
pub const CAP_DAC_READ_SEARCH: u32 = 2;
pub const CAP_SYS_ADMIN: u32 = 21;
pub const CAP_SYSLOG: u32 = 34;
pub const CAP_PERFMON: u32 = 38;
pub const CAP_BPF: u32 = 39;

/// The capabilities this module knows how to explain, in display order.
const KNOWN: &[(u32, &str)] = &[
    (CAP_BPF, "CAP_BPF"),
    (CAP_PERFMON, "CAP_PERFMON"),
    (CAP_DAC_READ_SEARCH, "CAP_DAC_READ_SEARCH"),
    (CAP_SYSLOG, "CAP_SYSLOG"),
    (CAP_DAC_OVERRIDE, "CAP_DAC_OVERRIDE"),
    (CAP_SYS_ADMIN, "CAP_SYS_ADMIN"),
];

/// A capability bit mask, as in the `Cap*` lines of `/proc/<pid>/status`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CapSet(pub u64);

impl CapSet {
    pub fn has(self, cap: u32) -> bool {
        cap < 64 && self.0 & (1u64 << cap) != 0
    }

    /// `CAP_BPF`, or `CAP_SYS_ADMIN`, which the kernel still accepts in its
    /// place (`bpf_capable()`).
    pub fn bpf(self) -> bool {
        self.has(CAP_BPF) || self.has(CAP_SYS_ADMIN)
    }

    /// `CAP_PERFMON`, or `CAP_SYS_ADMIN` (`perfmon_capable()`).
    pub fn perfmon(self) -> bool {
        self.has(CAP_PERFMON) || self.has(CAP_SYS_ADMIN)
    }

    /// May read files regardless of their mode.
    pub fn read_any_file(self) -> bool {
        self.has(CAP_DAC_READ_SEARCH) || self.has(CAP_DAC_OVERRIDE)
    }

    /// The relevant capabilities held, for the startup log line.
    pub fn names(self) -> Vec<&'static str> {
        KNOWN
            .iter()
            .filter(|(cap, _)| self.has(*cap))
            .map(|(_, name)| *name)
            .collect()
    }
}

/// The effective set from `/proc/self/status` text (`CapEff:\t...`, hex).
pub fn effective(status: &str) -> Option<CapSet> {
    field(status, "CapEff:")
}

/// The ambient set (`CapAmb:`): what an unprivileged `execve` keeps.
pub fn ambient(status: &str) -> Option<CapSet> {
    field(status, "CapAmb:")
}

/// The inheritable set (`CapInh:`).
pub fn inheritable(status: &str) -> Option<CapSet> {
    field(status, "CapInh:")
}

fn field(status: &str, name: &str) -> Option<CapSet> {
    status.lines().find_map(|line| {
        let hex = line.strip_prefix(name)?.trim();
        u64::from_str_radix(hex, 16).ok().map(CapSet)
    })
}

/// Can the daemon list tracefs, where aya resolves tracepoint ids and the
/// daemon reads event layouts?
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tracefs {
    Readable,
    /// Mounted, but `EACCES` (typically `0700 root`).
    Denied,
    /// Neither known mount point has anything in it.
    Missing,
}

/// What the daemon found out about its own privileges.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Probe {
    pub caps: CapSet,
    /// `/proc/sys/kernel/cap_last_cap`. Below [`CAP_BPF`] means a kernel
    /// older than 5.8, where only `CAP_SYS_ADMIN` can load tracing programs.
    pub last_cap: Option<u32>,
    pub tracefs: Tracefs,
    /// `/proc/kallsyms` shows only zero addresses. `None` when not probed.
    pub kallsyms_hidden: Option<bool>,
}

impl Probe {
    fn legacy_kernel(&self) -> bool {
        self.last_cap.is_some_and(|last| last < CAP_BPF)
    }
}

/// Reasons BPF collection cannot work, most fundamental first. Empty when
/// nothing is known to be missing (the load may still fail for other
/// reasons, which the caller reports from the error itself).
pub fn bpf_blockers(probe: &Probe) -> Vec<String> {
    let caps = probe.caps;
    let mut out = Vec::new();
    if probe.legacy_kernel() {
        if !caps.has(CAP_SYS_ADMIN) {
            out.push(
                "CAP_SYS_ADMIN missing: this kernel predates CAP_BPF and CAP_PERFMON (5.8), \
                 so loading tracing programs needs root or CAP_SYS_ADMIN"
                    .to_string(),
            );
        }
    } else {
        if !caps.bpf() {
            out.push("CAP_BPF missing: BPF maps and programs cannot be created".to_string());
        }
        if !caps.perfmon() {
            out.push(
                "CAP_PERFMON missing: tracepoint and raw tracepoint programs cannot load \
                 or attach"
                    .to_string(),
            );
        }
    }
    match probe.tracefs {
        Tracefs::Readable => {}
        Tracefs::Denied if !caps.read_any_file() => out.push(
            "CAP_DAC_READ_SEARCH missing: tracefs (/sys/kernel/tracing) is not readable, \
             so tracepoint ids cannot be resolved and nothing can attach"
                .to_string(),
        ),
        Tracefs::Denied => out.push(
            "tracefs (/sys/kernel/tracing) is not readable despite CAP_DAC_READ_SEARCH; \
             check for a security module or a read-only mount namespace denying it"
                .to_string(),
        ),
        Tracefs::Missing => out.push(
            "tracefs is not mounted: mount -t tracefs tracefs /sys/kernel/tracing".to_string(),
        ),
    }
    out
}

/// Things that work, but worse, with the privileges found. `stacks` is
/// whether `[bpf].stacks` is on.
///
/// An unreadable tracefs is also a blocker (see [`bpf_blockers`]), but with
/// `[bpf].stacks`, `filter_tgids` or cgroups the switch hook is a raw
/// tracepoint, which attaches without tracefs: collection then runs with the
/// tracefs-based hooks missing, and this says which.
pub fn warnings(probe: &Probe, stacks: bool) -> Vec<String> {
    let mut out = Vec::new();
    if probe.tracefs == Tracefs::Denied {
        out.push(
            "tracefs unreadable (CAP_DAC_READ_SEARCH missing?): fork/exec/exit, block I/O \
             and interrupt tracepoints cannot attach"
                .to_string(),
        );
    }
    if stacks && probe.kallsyms_hidden == Some(true) {
        out.push(if probe.caps.has(CAP_SYSLOG) {
            "/proc/kallsyms hides kernel addresses (kernel.kptr_restrict = 2?): \
             kernel stack frames will print as ?"
                .to_string()
        } else {
            "CAP_SYSLOG missing: /proc/kallsyms hides kernel addresses, so kernel stack \
             frames will print as ?"
                .to_string()
        });
    }
    out
}

/// Does this `/proc/kallsyms` line show that addresses are hidden? Only a
/// text symbol (type `T`/`t`) can tell: per-CPU symbols legitimately sit at
/// address 0 at the top of the file, while a text symbol at 0 means the
/// kernel zeroed it for a reader it does not trust (`kptr_restrict`).
/// `None` for any other line.
pub fn kallsyms_line_hidden(line: &str) -> Option<bool> {
    let mut fields = line.split_whitespace();
    let addr = fields.next()?;
    if !matches!(fields.next()?, "T" | "t") {
        return None;
    }
    Some(addr.bytes().all(|b| b == b'0'))
}

/// Why `perf_event_open` refused a tracepoint (`EACCES`), which is how every
/// non-raw tracepoint attaches. `paranoid` is `kernel.perf_event_paranoid`.
///
/// Upstream, `CAP_PERFMON` passes every paranoid level. Debian and Ubuntu
/// add levels above 2 that refuse even system-wide tracepoints, and some of
/// their kernels (Debian 6.1, Ubuntu 5.15 and 6.8) still accept only
/// `CAP_SYS_ADMIN` there.
pub fn perf_refusal(caps: CapSet, paranoid: Option<i32>) -> String {
    match paranoid {
        Some(level) if level > 2 && caps.has(CAP_PERFMON) && !caps.has(CAP_SYS_ADMIN) => format!(
            "perf_event_open refused tracepoints although CAP_PERFMON is held: \
             kernel.perf_event_paranoid is {level}, and this kernel's restriction above 2 \
             accepts only CAP_SYS_ADMIN; set kernel.perf_event_paranoid = 2 or run as root"
        ),
        Some(level) if level > 2 && !caps.perfmon() => format!(
            "perf_event_open refused tracepoints: CAP_PERFMON missing and \
             kernel.perf_event_paranoid is {level}"
        ),
        _ => "perf_event_open refused tracepoints: check kernel.perf_event_paranoid and any \
              security module (SELinux, AppArmor, lockdown)"
            .to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: &str = "Name:\tblackboxd\nUmask:\t0022\nState:\tS (sleeping)\n\
CapInh:\t0000000000000000\nCapPrm:\t000001ffffffffff\nCapEff:\t000001ffffffffff\n\
CapBnd:\t000001ffffffffff\nCapAmb:\t0000000000000000\nNoNewPrivs:\t0\n";

    fn set(caps: &[u32]) -> CapSet {
        CapSet(caps.iter().fold(0, |acc, c| acc | 1 << c))
    }

    fn probe(caps: &[u32]) -> Probe {
        Probe {
            caps: set(caps),
            last_cap: Some(40),
            tracefs: Tracefs::Readable,
            kallsyms_hidden: Some(false),
        }
    }

    #[test]
    fn parses_cap_eff_from_proc_status() {
        let caps = effective(ROOT).unwrap();
        assert!(caps.has(CAP_BPF) && caps.has(CAP_PERFMON) && caps.has(CAP_SYS_ADMIN));
        let service = "CapPrm:\t000000c000000004\nCapEff:\t000000c000000004\n";
        let caps = effective(service).unwrap();
        assert_eq!(caps, set(&[CAP_BPF, CAP_PERFMON, CAP_DAC_READ_SEARCH]));
        assert_eq!(
            caps.names(),
            ["CAP_BPF", "CAP_PERFMON", "CAP_DAC_READ_SEARCH"]
        );
        assert!(!caps.has(CAP_SYSLOG) && !caps.has(64));
        assert_eq!(effective("CapEff:\t0000000000000000\n"), Some(CapSet(0)));
        assert_eq!(effective("Name:\tx\n"), None);
        assert_eq!(effective("CapEff:\tzz\n"), None);
    }

    #[test]
    fn parses_ambient_and_inheritable_sets() {
        assert_eq!(ambient(ROOT), Some(CapSet(0)));
        assert_eq!(inheritable(ROOT), Some(CapSet(0)));
        let service = "CapInh:\t000000c000000004\nCapAmb:\t0000008000000000\n";
        assert_eq!(
            inheritable(service),
            Some(set(&[CAP_BPF, CAP_PERFMON, CAP_DAC_READ_SEARCH]))
        );
        assert_eq!(ambient(service), Some(set(&[CAP_BPF])));
        assert_eq!(ambient("CapEff:\t0\n"), None);
    }

    #[test]
    fn the_service_capability_set_has_no_blockers_or_warnings() {
        let p = probe(&[CAP_BPF, CAP_PERFMON, CAP_DAC_READ_SEARCH, CAP_SYSLOG]);
        assert!(bpf_blockers(&p).is_empty());
        assert!(warnings(&p, true).is_empty());
    }

    #[test]
    fn root_and_cap_sys_admin_count_as_bpf_and_perfmon() {
        let root = probe(&[CAP_SYS_ADMIN, CAP_DAC_OVERRIDE]);
        assert!(bpf_blockers(&root).is_empty(), "{:?}", bpf_blockers(&root));
        assert!(bpf_blockers(&effective_probe(ROOT)).is_empty());
    }

    fn effective_probe(status: &str) -> Probe {
        Probe {
            caps: effective(status).unwrap(),
            ..probe(&[])
        }
    }

    #[test]
    fn each_missing_capability_is_named_with_its_consequence() {
        let none = bpf_blockers(&Probe {
            tracefs: Tracefs::Denied,
            ..probe(&[])
        });
        assert_eq!(none.len(), 3, "{none:?}");
        assert!(none[0].starts_with("CAP_BPF missing"));
        assert!(none[1].starts_with("CAP_PERFMON missing") && none[1].contains("raw tracepoint"));
        assert!(none[2].starts_with("CAP_DAC_READ_SEARCH missing") && none[2].contains("tracefs"));

        let no_perfmon = bpf_blockers(&probe(&[CAP_BPF, CAP_DAC_READ_SEARCH]));
        assert_eq!(no_perfmon.len(), 1);
        assert!(no_perfmon[0].starts_with("CAP_PERFMON missing"));
    }

    #[test]
    fn tracefs_that_is_absent_or_denied_despite_caps_says_so() {
        let missing = bpf_blockers(&Probe {
            tracefs: Tracefs::Missing,
            ..probe(&[CAP_SYS_ADMIN])
        });
        assert_eq!(missing.len(), 1);
        assert!(missing[0].contains("mount -t tracefs"));
        let denied = bpf_blockers(&Probe {
            tracefs: Tracefs::Denied,
            ..probe(&[CAP_SYS_ADMIN, CAP_DAC_READ_SEARCH])
        });
        assert!(denied[0].contains("despite"), "{denied:?}");
    }

    #[test]
    fn kernels_before_cap_bpf_need_cap_sys_admin() {
        let old = Probe {
            last_cap: Some(37),
            ..probe(&[CAP_BPF, CAP_PERFMON, CAP_DAC_READ_SEARCH])
        };
        let reasons = bpf_blockers(&old);
        assert_eq!(reasons.len(), 1);
        assert!(reasons[0].contains("CAP_SYS_ADMIN") && reasons[0].contains("5.8"));
        let old_root = Probe {
            last_cap: Some(37),
            ..probe(&[CAP_SYS_ADMIN])
        };
        assert!(bpf_blockers(&old_root).is_empty());
    }

    #[test]
    fn hidden_kernel_symbols_warn_only_when_stacks_are_on() {
        let hidden = Probe {
            kallsyms_hidden: Some(true),
            ..probe(&[CAP_BPF, CAP_PERFMON, CAP_DAC_READ_SEARCH])
        };
        assert!(warnings(&hidden, false).is_empty());
        let w = warnings(&hidden, true);
        assert_eq!(w.len(), 1);
        assert!(w[0].starts_with("CAP_SYSLOG missing"), "{w:?}");
        let restricted = Probe {
            caps: set(&[CAP_SYSLOG]),
            ..hidden
        };
        assert!(warnings(&restricted, true)[0].contains("kptr_restrict"));
    }

    #[test]
    fn unreadable_tracefs_warns_about_the_hooks_it_costs() {
        let denied = Probe {
            tracefs: Tracefs::Denied,
            ..probe(&[CAP_BPF, CAP_PERFMON, CAP_SYSLOG])
        };
        let w = warnings(&denied, false);
        assert_eq!(w.len(), 1);
        assert!(w[0].contains("fork/exec/exit"), "{w:?}");
    }

    #[test]
    fn kallsyms_text_symbols_tell_whether_addresses_are_hidden() {
        // Per-CPU data starts at 0 whoever reads it.
        assert_eq!(
            kallsyms_line_hidden("0000000000000000 A fixed_percpu_data\n"),
            None
        );
        assert_eq!(
            kallsyms_line_hidden("0000000000000000 T _stext\n"),
            Some(true)
        );
        assert_eq!(
            kallsyms_line_hidden("ffffffff81000000 T _stext\n"),
            Some(false)
        );
        assert_eq!(
            kallsyms_line_hidden("ffffffffc0a01000 t foo_init\t[foo]\n"),
            Some(false)
        );
        assert_eq!(kallsyms_line_hidden(""), None);
    }

    #[test]
    fn perf_refusals_name_the_paranoid_level_and_the_way_out() {
        let service = set(&[CAP_BPF, CAP_PERFMON, CAP_DAC_READ_SEARCH]);
        let ubuntu = perf_refusal(service, Some(4));
        assert!(
            ubuntu.contains("is 4") && ubuntu.contains("= 2"),
            "{ubuntu}"
        );
        let no_perfmon = perf_refusal(set(&[CAP_BPF]), Some(3));
        assert!(no_perfmon.contains("CAP_PERFMON missing"), "{no_perfmon}");
        let other = perf_refusal(service, Some(2));
        assert!(other.contains("security module"), "{other}");
        assert!(perf_refusal(set(&[CAP_SYS_ADMIN]), Some(4)).contains("security module"));
    }
}
