//! Resolve fields from this kernel only when process filtering is requested.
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
}

impl TaskLayout {
    pub fn load() -> Result<Self> {
        let bytes = std::fs::read("/sys/kernel/btf/vmlinux")
            .context("reading kernel BTF for filter_tgids")?;
        let btf = TypeInformation::new(&Bytes(bytes))
            .map_err(|err| anyhow!("parsing kernel BTF: {err:?}"))?;
        let task = btf
            .id_of("task_struct")
            .context("missing task_struct in BTF")?;
        let offset = |field: &str, size: usize| -> Result<u32> {
            let (ty, off) = btf
                .offset_of(task, field)
                .map_err(|err| anyhow!("task_struct.{field}: {err:?}"))?;
            let Offset::ByteOffset(bytes) = off else {
                bail!("task_struct.{field} is a bitfield")
            };
            ensure!(
                btf.size_of(ty).ok() == Some(size),
                "unexpected width for task_struct.{field}"
            );
            Ok(bytes)
        };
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
        Ok(Self {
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
