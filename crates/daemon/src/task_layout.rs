//! Resolve fields from this kernel only when process filtering or cgroup
//! recording is requested.
//! A raw scheduler tracepoint gives us both task_struct pointers. Reading
//! current alone would assign the outgoing process to the incoming thread.

use anyhow::{anyhow, bail, ensure, Context, Result};
use btfparse::{Offset, Readable, TypeInformation, TypeVariant};
use std::io::Read;

struct Bytes(Vec<u8>);

impl Readable for Bytes {
    fn read(&self, offset: u64, buffer: &mut [u8]) -> btfparse::Result<()> {
        let mut bytes = self.0.get(offset as usize..).unwrap_or_default();
        bytes.read_exact(buffer).map_err(Into::into)
    }
}

pub struct TaskLayout {
    // Order matches TASK_LAYOUT in the BPF crate.
    pub offsets: [u32; 5],
    pub switch_program: &'static str,
    /// CGROUP_LAYOUT in the BPF crate, when cgroups were requested.
    pub cgroups: Option<[u32; 6]>,
}

/// Byte offset of `ty.field` in this kernel, checking the field's width.
fn field_offset(btf: &TypeInformation, ty: &str, field: &str, size: usize) -> Result<u32> {
    let id = btf
        .id_of(ty)
        .with_context(|| format!("missing {ty} in BTF"))?;
    let (field_ty, off) = btf
        .offset_of(id, field)
        .map_err(|err| anyhow!("{ty}.{field}: {err:?}"))?;
    let Offset::ByteOffset(bytes) = off else {
        bail!("{ty}.{field} is a bitfield")
    };
    ensure!(
        btf.size_of(field_ty).ok() == Some(size),
        "unexpected width for {ty}.{field}"
    );
    Ok(bytes)
}

/// CMDLINE_LAYOUT in the BPF crate: `[1, task_struct.mm,
/// mm_struct.arg_start, mm_struct.arg_end]`.
pub fn cmdline_layout() -> Result<[u32; 4]> {
    let btf = load_btf()?;
    Ok([
        1,
        field_offset(&btf, "task_struct", "mm", 8)?,
        field_offset(&btf, "mm_struct", "arg_start", 8)?,
        field_offset(&btf, "mm_struct", "arg_end", 8)?,
    ])
}

fn load_btf() -> Result<TypeInformation> {
    let bytes = std::fs::read("/sys/kernel/btf/vmlinux").context("reading kernel BTF")?;
    TypeInformation::new(&Bytes(bytes)).map_err(|err| anyhow!("parsing kernel BTF: {err:?}"))
}

impl TaskLayout {
    /// `cgroup_mode` is CGROUP_LAYOUT's first word: 0 none, 1 record,
    /// 2 record and filter.
    pub fn load(cgroup_mode: u32) -> Result<Self> {
        let btf = load_btf()?;
        let offset = |field: &str, size: usize| field_offset(&btf, "task_struct", field, size);
        // BTF includes the callback's extra data pointer before the raw args.
        // A 5.15 kernel can lack the final prev_state argument. Reading it
        // there would fail verification, even behind a runtime condition.
        let proto = btf
            .id_of("btf_trace_sched_switch")
            .and_then(|id| btf.from_id(id))
            .and_then(|t| match t {
                TypeVariant::Typedef(t) => btf.from_id(*t.tid()),
                _ => None,
            })
            .and_then(|t| match t {
                TypeVariant::Ptr(t) => btf.from_id(*t.tid()),
                _ => None,
            });
        let Some(TypeVariant::FuncProto(proto)) = proto else {
            bail!("missing sched_switch BTF prototype")
        };
        let switch_program = match proto.parameter_list().len() {
            4 => "group_switch_old",
            5 => "group_switch",
            n => bail!("unsupported sched_switch BTF prototype with {n} parameters"),
        };
        // The default-hierarchy cgroup's kernfs ID, the value
        // bpf_get_current_cgroup_id reports: task->cgroups->dfl_cgrp->kn->id.
        let cgroups = if cgroup_mode != 0 {
            // Renamed to __parent when it became RCU-protected (Linux 6.15).
            let parent = field_offset(&btf, "kernfs_node", "parent", 8)
                .or_else(|_| field_offset(&btf, "kernfs_node", "__parent", 8))?;
            Some([
                cgroup_mode,
                offset("cgroups", 8)?,
                field_offset(&btf, "css_set", "dfl_cgrp", 8)?,
                field_offset(&btf, "cgroup", "kn", 8)?,
                field_offset(&btf, "kernfs_node", "id", 8)?,
                parent,
            ])
        } else {
            None
        };
        Ok(Self {
            cgroups,
            offsets: [
                offset("pid", 4)?,
                offset("tgid", 4)?,
                offset("comm", 16)?,
                offset("__state", 4)?,
                offset("exit_state", 4)?,
            ],
            switch_program,
        })
    }
}

#[cfg(test)]
mod tests {
    /// Reads this machine's BTF, so it checks real kernel layouts; skipped
    /// where the kernel has none.
    #[test]
    fn offsets_resolve_on_this_kernel() {
        if !std::path::Path::new("/sys/kernel/btf/vmlinux").exists() {
            return;
        }
        let args = super::cmdline_layout().unwrap();
        assert!(
            args[3] == args[2] + 8,
            "arg_end follows arg_start: {args:?}"
        );
        let layout = super::TaskLayout::load(2).unwrap();
        assert!(layout.cgroups.is_some_and(|c| c[0] == 2));
    }
}
