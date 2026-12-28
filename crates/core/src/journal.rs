//! The on-disk rolling journal (`[journal]`): the history window appended to
//! disk in small increments, so the last window survives a daemon crash, a
//! restart, or a reboot.
//!
//! Everything here is pure std and privilege-free: framing, CRC, segment
//! parsing, the disk budget and rebuilding a [`Dump`] from segment files.
//! The daemon's journal thread only copies increments out of the runtime and
//! calls [`JournalWriter::append`]; `blackbox recover` calls [`recover`].
//!
//! # Format
//!
//! A journal is a directory of segment files named `segment-<seq>.bbj`, seq
//! a zero-padded decimal that only grows. A segment is [`SEGMENT_MAGIC`] and
//! then frames:
//!
//! ```text
//! "BBJF" | len: u32 LE | crc32: u32 LE | kind: u8 | payload (len - 1 bytes)
//! ```
//!
//! The CRC (IEEE 802.3, the zlib one) covers `kind` and the payload. The
//! first frame is a [`SegmentHeader`] (JSON); every later one is a batch:
//! `meta_len: u32 LE | meta JSON | count: u32 LE | count switch records` of
//! [`SWITCH_BYTES`] each, little-endian. A crash leaves at most a torn final
//! frame, which fails its length or CRC check and is ignored; a corrupted
//! frame elsewhere is skipped by scanning for the next frame magic.
//!
//! Monotonic timestamps restart at every boot, so each header carries the
//! boot ID, and recovery never mixes two boots in one window.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::blockio::BlockIoEvent;
use crate::dump::{
    BlockDevice, CgroupName, Dump, DumpEvent, HostSnapshot, KernelStack, OverheadInfo, TriggerInfo,
};
use crate::event::{SchedSwitch, COMM_LEN};
use crate::ipc::JournalStatus;
use crate::irq::IrqSample;
use crate::lifecycle::LifecycleEvent;

/// Bumped when a reader of the previous version could misread a segment.
pub const FORMAT_VERSION: u32 = 1;
/// First bytes of every segment file.
pub const SEGMENT_MAGIC: &[u8; 8] = b"BBXJRNL1";
const FRAME_MAGIC: &[u8; 4] = b"BBJF";
/// Magic, length and CRC.
const FRAME_HEADER: usize = 12;
/// A length above this is corruption, not a frame.
pub const MAX_FRAME_BYTES: usize = 64 << 20;
const KIND_HEADER: u8 = 1;
const KIND_BATCH: u8 = 2;
/// One switch record on disk.
pub const SWITCH_BYTES: usize = 92;
/// Switches per batch frame, so one frame stays a few MiB and a corrupted
/// one costs little.
pub const MAX_SWITCHES_PER_FRAME: usize = 32_768;
/// Mode of segment files: they hold every process name on the host, and
/// with `[bpf].cmdlines` exec arguments.
pub const SEGMENT_MODE: u32 = 0o600;
/// Mode of a journal directory the daemon creates.
pub const DIR_MODE: u32 = 0o700;

const SEGMENT_PREFIX: &str = "segment-";
const SEGMENT_SUFFIX: &str = ".bbj";

// ---------------------------------------------------------------- CRC32

const CRC_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
};

/// Continue a CRC32 (IEEE) over `data`. Start from 0.
pub fn crc32_update(crc: u32, data: &[u8]) -> u32 {
    let mut c = !crc;
    for &b in data {
        c = CRC_TABLE[((c ^ u32::from(b)) & 0xff) as usize] ^ (c >> 8);
    }
    !c
}

pub fn crc32(data: &[u8]) -> u32 {
    crc32_update(0, data)
}

// ---------------------------------------------------------------- records

/// What every segment starts with: enough to rebuild a dump with no daemon.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct SegmentHeader {
    pub format: u32,
    pub seq: u64,
    /// One daemon run: `<start unix ns>-<pid>`.
    pub run_id: String,
    pub created_unix_ns: u64,
    /// Host identity, including the boot ID that scopes monotonic time.
    pub host: HostSnapshot,
    /// The configured history window.
    pub max_duration_ns: u64,
    #[serde(default)]
    pub filter_pids: Vec<u32>,
    #[serde(default)]
    pub filter_tgids: Vec<u32>,
    #[serde(default)]
    pub filter_cgroups: Vec<String>,
    #[serde(default)]
    pub cgroups_recorded: bool,
    #[serde(default)]
    pub stacks_recorded: bool,
}

impl SegmentHeader {
    /// True when events under both headers can share one dump: same boot
    /// (monotonic clock) and same recording scope.
    pub fn compatible(&self, other: &Self) -> bool {
        self.host.boot_id == other.host.boot_id
            && self.filter_pids == other.filter_pids
            && self.filter_tgids == other.filter_tgids
            && self.filter_cgroups == other.filter_cgroups
            && self.cgroups_recorded == other.cgroups_recorded
            && self.stacks_recorded == other.stacks_recorded
    }
}

/// Cumulative per-run totals, as of one batch.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Counters {
    pub kernel_drops: u64,
    pub lifecycle_kernel_drops: u64,
    pub block_io_kernel_drops: u64,
    /// Records evicted from memory before the journal copied them.
    pub events_missed: u64,
    pub lifecycle_missed: u64,
    pub block_io_missed: u64,
}

/// Everything in one flush except the switches.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct BatchMeta {
    /// Both clocks, read back to back when the increment was copied.
    pub unix_ns: u64,
    pub mono_ns: u64,
    /// Host uptime then (`CLOCK_BOOTTIME`), for the dump's host block.
    pub uptime_ns: u64,
    pub runq_measured: bool,
    pub block_io_recorded: bool,
    pub irq_recorded: bool,
    pub counters: Counters,
    pub lifecycle: Vec<LifecycleEvent>,
    pub block_io: Vec<BlockIoEvent>,
    pub irq: Vec<IrqSample>,
    /// Symbolised stacks the switches of this frame reference. IDs are
    /// local to the frame; recovery renumbers them.
    pub stacks: Vec<KernelStack>,
    /// Paths of the cgroup IDs the switches of this frame mention.
    pub cgroups: Vec<CgroupName>,
    /// Names of the devices `block_io` mentions.
    pub block_devices: Vec<BlockDevice>,
}

/// One flush: the records added since the previous one.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Batch {
    pub meta: BatchMeta,
    pub switches: Vec<SchedSwitch>,
}

impl Batch {
    pub fn records(&self) -> u64 {
        (self.switches.len()
            + self.meta.lifecycle.len()
            + self.meta.block_io.len()
            + self.meta.irq.len()) as u64
    }
}

fn encode_switch(e: &SchedSwitch, out: &mut Vec<u8>) {
    out.extend_from_slice(&e.ts_ns.to_le_bytes());
    out.extend_from_slice(&e.prev_state.to_le_bytes());
    out.extend_from_slice(&e.prev_pid.to_le_bytes());
    out.extend_from_slice(&e.next_pid.to_le_bytes());
    out.extend_from_slice(&e.cpu.to_le_bytes());
    out.extend_from_slice(&e.prev_comm);
    out.extend_from_slice(&e.next_comm);
    out.extend_from_slice(&e.runq_ns.to_le_bytes());
    out.extend_from_slice(&e.prev_tgid.to_le_bytes());
    out.extend_from_slice(&e.next_tgid.to_le_bytes());
    out.extend_from_slice(&e.prev_cgroup.to_le_bytes());
    out.extend_from_slice(&e.next_cgroup.to_le_bytes());
    out.extend_from_slice(&e.prev_stack.to_le_bytes());
}

fn decode_switch(b: &[u8]) -> SchedSwitch {
    let u64_at = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
    let u32_at = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
    let mut prev_comm = [0u8; COMM_LEN];
    prev_comm.copy_from_slice(&b[28..44]);
    let mut next_comm = [0u8; COMM_LEN];
    next_comm.copy_from_slice(&b[44..60]);
    SchedSwitch {
        ts_ns: u64_at(0),
        prev_state: u64_at(8) as i64,
        prev_pid: u32_at(16),
        next_pid: u32_at(20),
        cpu: u32_at(24),
        prev_comm,
        next_comm,
        runq_ns: u32_at(60),
        prev_tgid: u32_at(64),
        next_tgid: u32_at(68),
        prev_cgroup: u64_at(72),
        next_cgroup: u64_at(80),
        prev_stack: u32_at(88),
    }
}

fn push_frame(kind: u8, payload: &[u8], out: &mut Vec<u8>) {
    let len = u32::try_from(payload.len() + 1).expect("frames stay far below 4 GiB");
    let crc = crc32_update(crc32_update(0, &[kind]), payload);
    out.extend_from_slice(FRAME_MAGIC);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.push(kind);
    out.extend_from_slice(payload);
}

/// A segment's first bytes: the magic and its header frame.
pub fn encode_header(header: &SegmentHeader) -> Vec<u8> {
    let json = serde_json::to_vec(header).expect("headers always serialise");
    let mut out = Vec::with_capacity(SEGMENT_MAGIC.len() + FRAME_HEADER + 1 + json.len());
    out.extend_from_slice(SEGMENT_MAGIC);
    push_frame(KIND_HEADER, &json, &mut out);
    out
}

/// A batch as one or more frames, none larger than the reader accepts.
pub fn encode_batch(batch: &Batch) -> Vec<Vec<u8>> {
    encode_batch_within(batch, MAX_FRAME_BYTES).frames
}

/// Lifecycle, block I/O and interrupt records per frame to start from. An
/// exec with its arguments is under 2 KiB of JSON and a block request under
/// 200 bytes, so a frame starts at a few MiB at most; one interrupt sample
/// covers every CPU, so samples go a few at a time.
const LIFECYCLE_PER_FRAME: usize = 4096;
const BLOCK_IO_PER_FRAME: usize = 16_384;
const IRQ_SAMPLES_PER_FRAME: usize = 16;

/// A batch encoded for a writer with a frame size limit.
#[derive(Debug, Default)]
pub struct Encoded {
    pub frames: Vec<Vec<u8>>,
    /// Records left out because one alone encodes larger than the limit.
    pub skipped: u64,
}

/// Part of a batch: some of its switches and some of its other records.
#[derive(Clone, Copy)]
struct Piece<'a> {
    switches: &'a [SchedSwitch],
    lifecycle: &'a [LifecycleEvent],
    block_io: &'a [BlockIoEvent],
    irq: &'a [IrqSample],
}

impl<'a> Piece<'a> {
    fn extras(&self) -> usize {
        self.lifecycle.len() + self.block_io.len() + self.irq.len()
    }

    fn records(&self) -> usize {
        self.switches.len() + self.extras()
    }

    fn without_extras(self) -> Self {
        Self {
            lifecycle: &[],
            block_io: &[],
            irq: &[],
            ..self
        }
    }

    /// Two smaller pieces holding the same records, in order. Needs at
    /// least two records.
    fn halves(self) -> (Self, Self) {
        if self.switches.len() >= 2 {
            let (a, b) = self.switches.split_at(self.switches.len() / 2);
            let first = Self {
                switches: a,
                ..self
            };
            let second = Self {
                switches: b,
                ..self.without_extras()
            };
            return (first, second);
        }
        if !self.switches.is_empty() {
            let first = self.without_extras();
            return (
                first,
                Self {
                    switches: &[],
                    ..self
                },
            );
        }
        // No switches: the first half of the other records, taken in
        // lifecycle, block I/O, interrupt order.
        let mut left = self.extras() / 2;
        let mut take = |n: usize| {
            let k = n.min(left);
            left -= k;
            k
        };
        let (l, b, i) = (
            take(self.lifecycle.len()),
            take(self.block_io.len()),
            take(self.irq.len()),
        );
        let first = Self {
            switches: &[],
            lifecycle: &self.lifecycle[..l],
            block_io: &self.block_io[..b],
            irq: &self.irq[..i],
        };
        let second = Self {
            switches: &[],
            lifecycle: &self.lifecycle[l..],
            block_io: &self.block_io[b..],
            irq: &self.irq[i..],
        };
        (first, second)
    }
}

/// The pieces to start from: switches in chunks, the first chunk also
/// carrying the first share of the other records, the rest of those in
/// pieces of their own.
fn initial_pieces(batch: &Batch) -> Vec<Piece<'_>> {
    let m = &batch.meta;
    let chunk =
        |v_len: usize, per: usize, i: usize| (i * per).min(v_len)..((i + 1) * per).min(v_len);
    let extra_pieces = [
        m.lifecycle.len().div_ceil(LIFECYCLE_PER_FRAME),
        m.block_io.len().div_ceil(BLOCK_IO_PER_FRAME),
        m.irq.len().div_ceil(IRQ_SAMPLES_PER_FRAME),
    ]
    .into_iter()
    .max()
    .unwrap_or(0)
    .max(1);
    let extras = (0..extra_pieces).map(|i| Piece {
        switches: &[],
        lifecycle: &m.lifecycle[chunk(m.lifecycle.len(), LIFECYCLE_PER_FRAME, i)],
        block_io: &m.block_io[chunk(m.block_io.len(), BLOCK_IO_PER_FRAME, i)],
        irq: &m.irq[chunk(m.irq.len(), IRQ_SAMPLES_PER_FRAME, i)],
    });
    let mut switch_chunks = batch.switches.chunks(MAX_SWITCHES_PER_FRAME);
    let mut pieces: Vec<Piece> = extras.collect();
    pieces[0].switches = switch_chunks.next().unwrap_or(&[]);
    // Switch chunks after the first go before the remaining extras, so
    // frames stay in time order as far as switches go.
    let rest: Vec<Piece> = switch_chunks
        .map(|switches| Piece {
            switches,
            lifecycle: &[],
            block_io: &[],
            irq: &[],
        })
        .collect();
    pieces.splice(1..1, rest);
    pieces
}

/// One frame for `piece`. With `whole`, the piece is the entire batch and
/// carries all of its names; otherwise only the stacks and cgroups its
/// switches use and the devices its block requests use.
fn piece_frame(batch: &Batch, piece: Piece, whole: bool) -> Vec<u8> {
    let m = &batch.meta;
    let (stacks, cgroups, block_devices) = if whole {
        (m.stacks.clone(), m.cgroups.clone(), m.block_devices.clone())
    } else {
        let stack_ids: std::collections::HashSet<u32> =
            piece.switches.iter().map(|e| e.prev_stack).collect();
        let cgroup_ids: std::collections::HashSet<u64> = piece
            .switches
            .iter()
            .flat_map(|e| [e.prev_cgroup, e.next_cgroup])
            .collect();
        let devs: std::collections::HashSet<u32> = piece.block_io.iter().map(|e| e.dev).collect();
        (
            m.stacks
                .iter()
                .filter(|s| stack_ids.contains(&s.id))
                .cloned()
                .collect(),
            m.cgroups
                .iter()
                .filter(|c| cgroup_ids.contains(&c.id))
                .cloned()
                .collect(),
            m.block_devices
                .iter()
                .filter(|d| devs.contains(&d.dev))
                .cloned()
                .collect(),
        )
    };
    let meta = BatchMeta {
        unix_ns: m.unix_ns,
        mono_ns: m.mono_ns,
        uptime_ns: m.uptime_ns,
        runq_measured: m.runq_measured,
        block_io_recorded: m.block_io_recorded,
        irq_recorded: m.irq_recorded,
        counters: m.counters,
        lifecycle: piece.lifecycle.to_vec(),
        block_io: piece.block_io.to_vec(),
        irq: piece.irq.to_vec(),
        stacks,
        cgroups,
        block_devices,
    };
    batch_frame(&meta, piece.switches)
}

/// A batch as frames of at most `limit` bytes. A piece over the limit is
/// halved until it fits; a single record that does not fit alone is left
/// out and counted.
pub fn encode_batch_within(batch: &Batch, limit: usize) -> Encoded {
    let pieces = initial_pieces(batch);
    let whole = pieces.len() == 1;
    let mut out = Encoded::default();
    // Depth first, second halves pushed first, so frames stay in order.
    let mut todo: Vec<(Piece, bool)> = pieces.into_iter().rev().map(|p| (p, whole)).collect();
    while let Some((piece, whole)) = todo.pop() {
        let frame = piece_frame(batch, piece, whole);
        if frame.len() <= limit {
            out.frames.push(frame);
        } else if piece.records() <= 1 {
            out.skipped += piece.records() as u64;
        } else {
            let (a, b) = piece.halves();
            todo.push((b, false));
            todo.push((a, false));
        }
    }
    out
}

fn batch_frame(meta: &BatchMeta, switches: &[SchedSwitch]) -> Vec<u8> {
    let json = serde_json::to_vec(meta).expect("batch metadata always serialises");
    let mut payload = Vec::with_capacity(8 + json.len() + switches.len() * SWITCH_BYTES);
    payload.extend_from_slice(&(json.len() as u32).to_le_bytes());
    payload.extend_from_slice(&json);
    payload.extend_from_slice(&(switches.len() as u32).to_le_bytes());
    for e in switches {
        encode_switch(e, &mut payload);
    }
    let mut out = Vec::with_capacity(FRAME_HEADER + 1 + payload.len());
    push_frame(KIND_BATCH, &payload, &mut out);
    out
}

fn decode_batch(payload: &[u8]) -> Option<Batch> {
    let meta_len = u32::from_le_bytes(payload.get(..4)?.try_into().ok()?) as usize;
    let meta_end = 4usize.checked_add(meta_len)?;
    let meta: BatchMeta = serde_json::from_slice(payload.get(4..meta_end)?).ok()?;
    let count_end = meta_end.checked_add(4)?;
    let count = u32::from_le_bytes(payload.get(meta_end..count_end)?.try_into().ok()?) as usize;
    let body = payload.get(count_end..)?;
    if body.len() != count.checked_mul(SWITCH_BYTES)? {
        return None;
    }
    let switches = body.chunks_exact(SWITCH_BYTES).map(decode_switch).collect();
    Some(Batch { meta, switches })
}

/// A decoded segment file.
#[derive(Clone, Debug, Default)]
pub struct SegmentContents {
    /// `None` when the header frame is missing or corrupt: without its boot
    /// ID the segment cannot be placed and recovery skips it.
    pub header: Option<SegmentHeader>,
    pub batches: Vec<Batch>,
    /// Frames that failed their CRC or could not be decoded, skipped.
    pub corrupt_frames: u64,
    /// True when the file ends inside a frame: the write a crash cut short.
    pub torn_tail: bool,
}

fn find_magic(bytes: &[u8], from: usize) -> Option<usize> {
    bytes
        .get(from..)?
        .windows(FRAME_MAGIC.len())
        .position(|w| w == FRAME_MAGIC)
        .map(|p| p + from)
}

/// Decode a segment. Only a file that is not a segment at all (no magic) is
/// an error; damage inside one is counted and skipped.
pub fn decode_segment(bytes: &[u8]) -> Result<SegmentContents, String> {
    if bytes.len() < SEGMENT_MAGIC.len() || &bytes[..SEGMENT_MAGIC.len()] != SEGMENT_MAGIC {
        return Err("not a blackbox journal segment".into());
    }
    let mut out = SegmentContents::default();
    let mut pos = SEGMENT_MAGIC.len();
    let mut first = true;
    while pos < bytes.len() {
        let rest = &bytes[pos..];
        // Anything that does not check out: count it, then look for the next
        // frame. A truncated tail has no next frame, which ends the loop.
        let skip = |out: &mut SegmentContents, pos: &mut usize| -> bool {
            match find_magic(bytes, *pos + 1) {
                Some(next) => {
                    out.corrupt_frames += 1;
                    *pos = next;
                    true
                }
                None => {
                    out.torn_tail = true;
                    false
                }
            }
        };
        if rest.len() < FRAME_HEADER {
            out.torn_tail = true;
            break;
        }
        if rest[..4] != FRAME_MAGIC[..] {
            if !skip(&mut out, &mut pos) {
                break;
            }
            first = false;
            continue;
        }
        let len = u32::from_le_bytes(rest[4..8].try_into().unwrap()) as usize;
        let crc = u32::from_le_bytes(rest[8..12].try_into().unwrap());
        if len == 0 || len > MAX_FRAME_BYTES || FRAME_HEADER + len > rest.len() {
            if !skip(&mut out, &mut pos) {
                break;
            }
            first = false;
            continue;
        }
        let body = &rest[FRAME_HEADER..FRAME_HEADER + len];
        if crc32(body) != crc {
            if !skip(&mut out, &mut pos) {
                break;
            }
            first = false;
            continue;
        }
        match body[0] {
            KIND_HEADER if first => match serde_json::from_slice::<SegmentHeader>(&body[1..]) {
                Ok(h) if h.format <= FORMAT_VERSION => out.header = Some(h),
                _ => out.corrupt_frames += 1,
            },
            KIND_BATCH => match decode_batch(&body[1..]) {
                Some(batch) => out.batches.push(batch),
                None => out.corrupt_frames += 1,
            },
            // A later header, or a kind from a newer writer: not ours to read.
            _ => {}
        }
        first = false;
        pos += FRAME_HEADER + len;
    }
    Ok(out)
}

// ---------------------------------------------------------------- files

/// The sequence number in a segment file name, if it is one.
pub fn segment_seq(name: &str) -> Option<u64> {
    let digits = name
        .strip_prefix(SEGMENT_PREFIX)?
        .strip_suffix(SEGMENT_SUFFIX)?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

pub fn segment_name(seq: u64) -> String {
    format!("{SEGMENT_PREFIX}{seq:016}{SEGMENT_SUFFIX}")
}

/// The journal's own segment files in `dir`, by sequence: regular files
/// with a segment name. Symlinks and anything else are never listed, so
/// they are never read or deleted.
pub fn list_segments(dir: &Path) -> io::Result<Vec<(u64, PathBuf, u64)>> {
    let mut out = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let Some(seq) = entry.file_name().to_str().and_then(segment_seq) else {
            continue;
        };
        let path = entry.path();
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_file() => out.push((seq, path, meta.len())),
            _ => {}
        }
    }
    out.sort_by_key(|(seq, _, _)| *seq);
    Ok(out)
}

/// Read a segment without following a symlink swapped in after listing.
fn read_segment_file(path: &Path) -> io::Result<Vec<u8>> {
    let before = fs::symlink_metadata(path)?;
    if !before.file_type().is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    let mut file = File::open(path)?;
    let meta = file.metadata()?;
    if meta.dev() != before.dev() || meta.ino() != before.ino() {
        return Err(io::Error::other("file changed while opening"));
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// Read only the header frame of a segment.
fn read_header(path: &Path) -> Option<SegmentHeader> {
    let before = fs::symlink_metadata(path).ok()?;
    if !before.file_type().is_file() {
        return None;
    }
    let mut file = File::open(path).ok()?;
    let meta = file.metadata().ok()?;
    if meta.dev() != before.dev() || meta.ino() != before.ino() {
        return None;
    }
    let mut start = [0u8; SEGMENT_MAGIC.len() + FRAME_HEADER];
    file.read_exact(&mut start).ok()?;
    let len = u32::from_le_bytes(start[12..16].try_into().unwrap()) as usize;
    if len == 0 || len > 1 << 20 {
        return None;
    }
    let mut rest = vec![0u8; len];
    file.read_exact(&mut rest).ok()?;
    let mut bytes = start.to_vec();
    bytes.extend_from_slice(&rest);
    decode_segment(&bytes).ok()?.header
}

/// Is this the disk (or quota) being full?
pub fn is_no_space(err: &io::Error) -> bool {
    // ENOSPC and EDQUOT.
    matches!(err.raw_os_error(), Some(28) | Some(122)) || err.kind() == io::ErrorKind::StorageFull
}

/// Where segment bytes go: a file, or a fault-injecting stand-in in tests.
pub trait SegmentSink: Write + Send {
    /// Make what was written durable (`fdatasync` for a file).
    fn sync(&mut self) -> io::Result<()>;
}

impl SegmentSink for File {
    fn sync(&mut self) -> io::Result<()> {
        self.sync_data()
    }
}

/// Creates a new segment file. Must never open an existing one.
pub type Opener = Box<dyn FnMut(&Path) -> io::Result<Box<dyn SegmentSink>> + Send>;

/// The default [`Opener`]: `O_CREAT | O_EXCL`, which also refuses to follow
/// a symlink planted at the name, and mode `0600`.
pub fn create_segment_file(path: &Path) -> io::Result<Box<dyn SegmentSink>> {
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(SEGMENT_MODE)
        .open(path)?;
    Ok(Box::new(file))
}

/// Create `dir` (`0700`) if missing; refuse one that is a symlink, not a
/// directory, or writable by group or others, since the journal deletes
/// files in it.
pub fn prepare_dir(dir: &Path) -> io::Result<()> {
    prepare_dir_owned(dir, None)
}

/// [`prepare_dir`], also requiring, when `owner` (the daemon's effective
/// uid) is given, that the directory belong to it and that every existing
/// ancestor belong to root or to it. With or without, no ancestor may be
/// writable by group or others unless it is sticky (like `/tmp`).
///
/// Segment files are opened by path, so the path itself must be one no
/// other user can redirect: anyone who could rename an ancestor could swap
/// the directory between these checks and the writes.
pub fn prepare_dir_owned(dir: &Path, owner: Option<u32>) -> io::Result<()> {
    for ancestor in dir.ancestors().skip(1) {
        if ancestor.as_os_str().is_empty() {
            continue; // a relative path's end
        }
        let Ok(meta) = fs::symlink_metadata(ancestor) else {
            continue; // created below with normal permissions
        };
        let sticky = meta.mode() & 0o1000 != 0;
        if meta.mode() & 0o022 != 0 && !sticky {
            return Err(io::Error::other(format!(
                "{} is writable by group or others; refusing to keep the journal below it",
                ancestor.display()
            )));
        }
        if let Some(owner) = owner {
            if meta.uid() != 0 && meta.uid() != owner {
                return Err(io::Error::other(format!(
                    "{} belongs to uid {}, neither root nor this daemon (uid {owner}); \
                     refusing to keep the journal below it",
                    ancestor.display(),
                    meta.uid()
                )));
            }
        }
    }
    let checked = prepare_dir_unowned(dir)?;
    if let (Some(owner), Some(found)) = (owner, checked) {
        if found != owner {
            return Err(io::Error::other(format!(
                "{} belongs to uid {found}, not to this daemon (uid {owner}); \
                 refusing to use it as the journal directory",
                dir.display()
            )));
        }
    }
    Ok(())
}

/// The checks that need no owner; returns the existing directory's owner,
/// or `None` when it was just created by this process.
fn prepare_dir_unowned(dir: &Path) -> io::Result<Option<u32>> {
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.file_type().is_symlink() => Err(io::Error::other(format!(
            "{} is a symlink; refusing to use it as the journal directory",
            dir.display()
        ))),
        Ok(meta) if !meta.is_dir() => Err(io::Error::other(format!(
            "{} is not a directory",
            dir.display()
        ))),
        Ok(meta) if meta.mode() & 0o022 != 0 => Err(io::Error::other(format!(
            "{} is writable by group or others; refusing to keep the journal there \
             (chmod 700 it)",
            dir.display()
        ))),
        Ok(meta) => Ok(Some(meta.uid())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if let Some(parent) = dir.parent() {
                // Not group- or world-writable whatever the umask, or the
                // next check would refuse what was just made.
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o755)
                    .create(parent)?;
            }
            fs::DirBuilder::new().mode(DIR_MODE).create(dir)?;
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

fn sync_dir(dir: &Path) {
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
}

struct OpenSegment {
    seq: u64,
    sink: Box<dyn SegmentSink>,
    bytes: u64,
    header_bytes: u64,
}

/// What one [`JournalWriter::append`] did, for logging transitions once.
#[derive(Debug, PartialEq, Eq)]
pub enum Flush {
    Written,
    /// Written, except this many records that each encode larger than a
    /// frame may be (an interrupt sample of a very large machine against a
    /// small `segment_bytes`).
    Skipped(u64),
    /// Written again after failures; carries the last error.
    Recovered(String),
    /// Not written. `first` is true when the previous flush succeeded.
    Failed {
        error: String,
        first: bool,
    },
}

/// Appends batches to segment files under a disk budget.
///
/// Never panics on I/O: every failure is returned as [`Flush::Failed`] and
/// recorded in [`Self::status`], the half-written segment is abandoned (its
/// torn tail is ignored on recovery), and the next append starts afresh.
pub struct JournalWriter {
    dir: PathBuf,
    max_bytes: u64,
    segment_bytes: u64,
    header: SegmentHeader,
    /// Every segment on disk, oldest first, with its size; the open one last.
    segments: VecDeque<(u64, u64)>,
    current: Option<OpenSegment>,
    next_seq: u64,
    /// The directory was checked and scanned since the last failure.
    ready: bool,
    opener: Opener,
    status: JournalStatus,
    /// Required owner of the directory, see [`prepare_dir_owned`].
    owner: Option<u32>,
}

impl JournalWriter {
    /// No I/O until the first append. `header` is the template every new
    /// segment's header is made from.
    pub fn new(dir: PathBuf, max_bytes: u64, segment_bytes: u64, header: SegmentHeader) -> Self {
        let status = JournalStatus {
            dir: dir.display().to_string(),
            max_bytes,
            ..Default::default()
        };
        Self {
            dir,
            max_bytes,
            segment_bytes,
            header,
            segments: VecDeque::new(),
            current: None,
            next_seq: 1,
            ready: false,
            opener: Box::new(create_segment_file),
            status,
            owner: None,
        }
    }

    /// Require the directory to belong to `uid` (the daemon's effective uid).
    pub fn with_owner(mut self, uid: u32) -> Self {
        self.owner = Some(uid);
        self
    }

    /// Replace how segment files are created (fault injection in tests).
    pub fn with_opener(mut self, opener: Opener) -> Self {
        self.opener = opener;
        self
    }

    pub fn status(&self) -> &JournalStatus {
        &self.status
    }

    /// Note records the in-memory window lost before they could be copied.
    pub fn note_missed(&mut self, total: u64) {
        self.status.records_missed = total;
    }

    /// Largest frame to write: what the reader accepts, and no more than a
    /// segment (so rotation, not deleting history, makes room for it).
    fn frame_limit(&self) -> usize {
        let limit = self.segment_bytes.min(self.max_bytes / 2);
        usize::try_from(limit)
            .unwrap_or(usize::MAX)
            .min(MAX_FRAME_BYTES)
    }

    fn total_bytes(&self) -> u64 {
        self.segments.iter().map(|(_, b)| b).sum()
    }

    fn refresh_status(&mut self) {
        self.status.bytes = self.total_bytes();
        self.status.segments = self.segments.len() as u64;
    }

    fn path(&self, seq: u64) -> PathBuf {
        self.dir.join(segment_name(seq))
    }

    fn ensure_ready(&mut self) -> io::Result<()> {
        if self.ready {
            return Ok(());
        }
        prepare_dir_owned(&self.dir, self.owner)?;
        let found = list_segments(&self.dir)?;
        self.next_seq = self
            .next_seq
            .max(found.last().map_or(1, |(seq, _, _)| seq + 1));
        self.segments = found.into_iter().map(|(seq, _, len)| (seq, len)).collect();
        self.ready = true;
        Ok(())
    }

    /// Delete one closed segment, oldest first. Only a regular file with a
    /// segment name, in this directory, is ever removed.
    fn delete_oldest(&mut self) -> bool {
        let open = self.current.as_ref().map(|c| c.seq);
        let Some(i) = self.segments.iter().position(|(seq, _)| Some(*seq) != open) else {
            return false;
        };
        let (seq, _) = self.segments[i];
        let path = self.path(seq);
        let is_file = fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_file());
        if is_file {
            if let Err(e) = fs::remove_file(&path) {
                if e.kind() != io::ErrorKind::NotFound {
                    return false;
                }
            }
        }
        self.segments.remove(i);
        true
    }

    fn open_segment(&mut self) -> io::Result<()> {
        let seq = self.next_seq;
        self.next_seq += 1;
        let path = self.path(seq);
        let header = SegmentHeader {
            format: FORMAT_VERSION,
            seq,
            created_unix_ns: unix_now_ns(),
            ..self.header.clone()
        };
        let bytes = encode_header(&header);
        // Room for the header first, so a full budget never blocks a new
        // segment.
        while self.total_bytes() + bytes.len() as u64 > self.max_bytes && self.delete_oldest() {}
        let mut sink = (self.opener)(&path)?;
        let written = sink.write_all(&bytes).and_then(|()| sink.sync());
        if let Err(e) = written {
            // A headerless file is useless; do not leave one per retry.
            let _ = fs::remove_file(&path);
            return Err(e);
        }
        sync_dir(&self.dir);
        self.segments.push_back((seq, bytes.len() as u64));
        self.current = Some(OpenSegment {
            seq,
            sink,
            bytes: bytes.len() as u64,
            header_bytes: bytes.len() as u64,
        });
        Ok(())
    }

    fn write_frames(&mut self, frames: &[Vec<u8>]) -> io::Result<()> {
        self.ensure_ready()?;
        for frame in frames {
            let n = frame.len() as u64;
            if self
                .current
                .as_ref()
                .is_some_and(|c| c.bytes > c.header_bytes && c.bytes + n > self.segment_bytes)
            {
                self.current = None;
            }
            if self.current.is_none() {
                self.open_segment()?;
            }
            while self.total_bytes() + n > self.max_bytes && self.delete_oldest() {}
            let cur = self.current.as_mut().expect("opened above");
            cur.sink.write_all(frame)?;
            cur.bytes += n;
            let seq = cur.seq;
            if let Some(entry) = self.segments.iter_mut().rev().find(|(s, _)| *s == seq) {
                entry.1 += n;
            }
        }
        if let Some(cur) = self.current.as_mut() {
            cur.sink.sync()?;
        }
        Ok(())
    }

    /// Abandon the open segment after a failed write: account for what
    /// actually reached the file, and start a new segment next time.
    fn abandon_current(&mut self) {
        if let Some(cur) = self.current.take() {
            let path = self.path(cur.seq);
            let len = fs::symlink_metadata(&path).map(|m| m.len()).ok();
            if let Some(entry) = self.segments.iter_mut().find(|(s, _)| *s == cur.seq) {
                match len {
                    Some(len) => entry.1 = len,
                    None => entry.1 = 0,
                }
            }
        }
    }

    /// Append one batch and make it durable. Never fails the caller.
    ///
    /// On a full disk the oldest closed segment is deleted and the budget
    /// lowered to what was on disk when it filled (for the rest of the run),
    /// so a journal on a disk smaller than its budget shrinks to what fits
    /// and keeps the newest history instead of stopping; the newest segment
    /// is never the one deleted.
    pub fn append(&mut self, batch: &Batch) -> Flush {
        let encoded = encode_batch_within(batch, self.frame_limit());
        if encoded.skipped > 0 {
            self.status.records_skipped += encoded.skipped;
        }
        let result = self.write_frames(&encoded.frames);
        let outcome = match result {
            Ok(()) => {
                // When the batch was copied: everything recorded up to then
                // is on disk now.
                let copied = batch.meta.unix_ns;
                self.status.last_flush_unix_ns =
                    Some(if copied != 0 { copied } else { unix_now_ns() });
                self.status.records_written += batch.records() - encoded.skipped;
                match self.status.error.take() {
                    Some(previous) => Flush::Recovered(previous),
                    None if encoded.skipped > 0 => Flush::Skipped(encoded.skipped),
                    None => Flush::Written,
                }
            }
            Err(err) => {
                self.abandon_current();
                let mut note = String::new();
                if is_no_space(&err) {
                    // What was on disk when it filled is about what fits:
                    // keep below that from now on, so rotation frees space before
                    // the next write instead of failing every segment.
                    // Less a sixteenth: file systems allocate in blocks
                    // and need room for metadata.
                    let used = self.total_bytes();
                    let fits = (used - used / 16).max(self.segment_bytes);
                    // Never the newest: it may be all the history there is.
                    if self.segments.len() > 1 {
                        self.delete_oldest();
                    }
                    if fits < self.max_bytes {
                        self.max_bytes = fits;
                        self.status.max_bytes = fits;
                        note = format!("; budget lowered to {fits} bytes to fit the disk");
                    }
                }
                // Rescan next time: the directory may have been removed or
                // replaced underneath us.
                self.ready = false;
                self.status.flushes_failed += 1;
                let first = self.status.error.is_none();
                let error = format!("writing to {}: {err}{note}", self.dir.display());
                self.status.error = Some(error.clone());
                Flush::Failed { error, first }
            }
        };
        self.refresh_status();
        outcome
    }
}

fn unix_now_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64
}

// ---------------------------------------------------------------- recovery

/// Which part of a journal to rebuild.
#[derive(Clone, Debug, Default)]
pub struct RecoverOptions {
    /// Boot to recover; the newest segment's boot when `None`.
    pub boot_id: Option<String>,
    /// One daemon run only (implies its boot).
    pub run_id: Option<String>,
    /// Everything on disk for that boot, not just the configured window.
    pub all: bool,
}

/// One segment, as `blackbox recover --list` shows it.
#[derive(Clone, Debug)]
pub struct SegmentSummary {
    pub seq: u64,
    pub path: PathBuf,
    pub bytes: u64,
    pub header: Option<SegmentHeader>,
    pub batches: usize,
    pub records: u64,
    pub corrupt_frames: u64,
    pub torn_tail: bool,
    /// Wall-clock time of the last batch.
    pub last_unix_ns: Option<u64>,
    pub error: Option<String>,
}

/// Decode every segment in `dir`, for listing.
pub fn summarize(dir: &Path) -> io::Result<Vec<SegmentSummary>> {
    let mut out = Vec::new();
    for (seq, path, bytes) in list_segments(dir)? {
        let mut summary = SegmentSummary {
            seq,
            path: path.clone(),
            bytes,
            header: None,
            batches: 0,
            records: 0,
            corrupt_frames: 0,
            torn_tail: false,
            last_unix_ns: None,
            error: None,
        };
        match read_segment_file(&path)
            .map_err(|e| e.to_string())
            .and_then(|b| decode_segment(&b))
        {
            Ok(seg) => {
                summary.batches = seg.batches.len();
                summary.records = seg.batches.iter().map(Batch::records).sum();
                summary.last_unix_ns = seg.batches.last().map(|b| b.meta.unix_ns);
                summary.header = seg.header;
                summary.corrupt_frames = seg.corrupt_frames;
                summary.torn_tail = seg.torn_tail;
            }
            Err(e) => summary.error = Some(e),
        }
        out.push(summary);
    }
    Ok(out)
}

/// A rebuilt dump and how it was put together.
#[derive(Clone, Debug)]
pub struct Recovered {
    pub dump: Dump,
    pub boot_id: String,
    pub segments_used: usize,
    /// Segments of other boots, runs or recording scopes, or unreadable.
    pub segments_skipped: usize,
    pub corrupt_frames: u64,
    pub torn_tails: u64,
}

/// Rebuild a dump from the segment files in `dir` alone: no daemon, no
/// `/proc`, no clock. Selects one boot (and with it one monotonic clock),
/// then the newest run of segments recorded with the same scope as the
/// newest one, and by default the configured window ending at the newest
/// record. The dump's trigger reason is `recovered`.
pub fn recover(dir: &Path, opts: &RecoverOptions) -> Result<Recovered, String> {
    let listed = list_segments(dir).map_err(|e| format!("reading {}: {e}", dir.display()))?;
    if listed.is_empty() {
        return Err(format!("no journal segments in {}", dir.display()));
    }
    let headers: Vec<(PathBuf, Option<SegmentHeader>)> = listed
        .into_iter()
        .map(|(_, path, _)| {
            let header = read_header(&path);
            (path, header)
        })
        .collect();
    let total = headers.len();

    let matches_selection = |h: &SegmentHeader| {
        opts.run_id.as_ref().is_none_or(|r| &h.run_id == r)
            && opts.boot_id.as_ref().is_none_or(|b| &h.host.boot_id == b)
    };
    let Some(newest) = headers
        .iter()
        .rev()
        .filter_map(|(_, h)| h.as_ref())
        .find(|h| matches_selection(h))
        .cloned()
    else {
        return Err(match (&opts.run_id, &opts.boot_id) {
            (Some(run), _) => format!("no readable segment of run {run} in {}", dir.display()),
            (None, Some(boot)) => {
                format!("no readable segment of boot {boot} in {}", dir.display())
            }
            _ => format!("no segment in {} has a readable header", dir.display()),
        });
    };

    // The newest compatible run backwards, stopping at the first segment
    // recorded under another boot or scope. Headerless segments in between
    // (a crash while creating one) are skipped, not a stop.
    let mut selected: Vec<&PathBuf> = Vec::new();
    for (path, header) in headers.iter().rev() {
        let Some(h) = header else { continue };
        if h.seq > newest.seq {
            continue;
        }
        if !newest.compatible(h) || !matches_selection(h) {
            if opts.run_id.is_some() {
                continue;
            }
            break;
        }
        selected.push(path);
    }
    selected.reverse();

    let mut segments_used = 0;
    let mut corrupt_frames = 0;
    let mut torn_tails = 0;
    let mut runs: BTreeMap<String, Counters> = BTreeMap::new();
    let mut batches: Vec<Batch> = Vec::new();
    for path in &selected {
        let bytes = match read_segment_file(path) {
            Ok(b) => b,
            Err(_) => continue,
        };
        let Ok(seg) = decode_segment(&bytes) else {
            continue;
        };
        let Some(header) = seg.header else { continue };
        segments_used += 1;
        corrupt_frames += seg.corrupt_frames;
        torn_tails += u64::from(seg.torn_tail);
        if let Some(last) = seg.batches.last() {
            runs.insert(header.run_id.clone(), last.meta.counters);
        }
        batches.extend(seg.batches);
    }
    if batches.is_empty() {
        return Err(format!(
            "the journal in {} holds no records for boot {}",
            dir.display(),
            newest.host.boot_id
        ));
    }
    let detail = format!(
        "rebuilt from {segments_used} journal segment(s) in {} (boot {}, run {})",
        dir.display(),
        newest.host.boot_id,
        newest.run_id
    );
    let dump = rebuild(&newest, batches, &runs, opts.all, detail)?;
    Ok(Recovered {
        dump,
        boot_id: newest.host.boot_id.clone(),
        segments_used,
        segments_skipped: total - segments_used,
        corrupt_frames,
        torn_tails,
    })
}

/// Assemble a dump from batches of one boot and scope, oldest first.
pub fn rebuild(
    header: &SegmentHeader,
    batches: Vec<Batch>,
    runs: &BTreeMap<String, Counters>,
    all: bool,
    detail: String,
) -> Result<Dump, String> {
    let last = batches.last().map(|b| b.meta.clone()).unwrap_or_default();
    let mut events: Vec<SchedSwitch> = Vec::new();
    let mut lifecycle: Vec<LifecycleEvent> = Vec::new();
    let mut block_io: Vec<BlockIoEvent> = Vec::new();
    let mut irq: Vec<IrqSample> = Vec::new();
    // Stack IDs are per frame; give each distinct stack one global ID.
    let mut stack_ids: HashMap<Vec<String>, u32> = HashMap::new();
    let mut stacks: Vec<KernelStack> = Vec::new();
    let mut cgroup_paths: HashMap<u64, Option<String>> = HashMap::new();
    let mut devices: BTreeMap<u32, Option<String>> = BTreeMap::new();
    let mut irq_recorded = false;
    let mut block_io_recorded = false;
    for batch in batches {
        let meta = batch.meta;
        irq_recorded |= meta.irq_recorded || !meta.irq.is_empty();
        block_io_recorded |= meta.block_io_recorded || !meta.block_io.is_empty();
        let local: HashMap<u32, u32> = meta
            .stacks
            .into_iter()
            .filter(|s| s.id != 0)
            .map(|s| {
                let next = stack_ids.len() as u32 + 1;
                let id = *stack_ids.entry(s.frames.clone()).or_insert_with(|| {
                    stacks.push(KernelStack {
                        id: next,
                        frames: s.frames,
                    });
                    next
                });
                (s.id, id)
            })
            .collect();
        for c in meta.cgroups {
            let known = cgroup_paths.entry(c.id).or_insert(None);
            if c.path.is_some() {
                *known = c.path;
            }
        }
        for d in meta.block_devices {
            let known = devices.entry(d.dev).or_insert(None);
            if d.name.is_some() {
                *known = d.name;
            }
        }
        events.extend(batch.switches.into_iter().map(|mut e| {
            e.prev_stack = local.get(&e.prev_stack).copied().unwrap_or(0);
            e
        }));
        lifecycle.extend(meta.lifecycle);
        block_io.extend(meta.block_io);
        irq.extend(meta.irq);
    }
    events.sort_by_key(|e| e.ts_ns);
    lifecycle.sort_by_key(|e| e.ts_ns);
    block_io.sort_by_key(|e| e.ts_ns);
    irq.sort_by_key(|s| s.ts_ns);

    let end_mono = events
        .last()
        .map(|e| e.ts_ns)
        .into_iter()
        .chain(lifecycle.last().map(|e| e.ts_ns))
        .max()
        .unwrap_or(0);
    let cutoff = if all {
        0
    } else {
        end_mono.saturating_sub(header.max_duration_ns)
    };
    let skipped = events.partition_point(|e| e.ts_ns < cutoff);
    events.drain(..skipped);
    let skipped_life = lifecycle.partition_point(|e| e.ts_ns < cutoff);
    lifecycle.drain(..skipped_life);
    let skipped_io = block_io.partition_point(|e| e.ts_ns < cutoff);
    block_io.drain(..skipped_io);
    irq.retain(|s| s.ts_ns >= cutoff);
    let start_mono = events
        .first()
        .map(|e| e.ts_ns)
        .into_iter()
        .chain(lifecycle.first().map(|e| e.ts_ns))
        .min()
        .unwrap_or(0);

    let sum = |f: fn(&Counters) -> u64| runs.values().map(f).sum::<u64>();
    let overhead = OverheadInfo {
        events_recorded: events.len() as u64,
        events_evicted: skipped as u64 + sum(|c| c.events_missed),
        events_dropped_kernel: sum(|c| c.kernel_drops),
        lifecycle_recorded: lifecycle.len() as u64,
        lifecycle_evicted: skipped_life as u64 + sum(|c| c.lifecycle_missed),
        lifecycle_dropped_kernel: sum(|c| c.lifecycle_kernel_drops),
        block_io_recorded: block_io.len() as u64,
        block_io_evicted: skipped_io as u64 + sum(|c| c.block_io_missed),
        block_io_dropped_kernel: sum(|c| c.block_io_kernel_drops),
    };
    let mut host = header.host.clone();
    if last.uptime_ns != 0 {
        host.uptime_ns = last.uptime_ns;
    }
    // Both clocks come from the file: clamp rather than overflow.
    let clock_offset_ns = (i128::from(last.unix_ns) - i128::from(last.mono_ns))
        .clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64;
    let dump_events: Vec<DumpEvent> = events.iter().map(DumpEvent::from).collect();
    let mut dump = Dump::new(
        TriggerInfo {
            reason: "recovered".into(),
            detail,
        },
        start_mono,
        end_mono,
        dump_events,
        lifecycle,
        overhead,
        host,
        last.unix_ns,
        clock_offset_ns,
        // Records older than the window are the window sliding. Records the
        // count cap pushed out before a flush copied them are holes the
        // journal cannot place in time, so they mark the dump.
        sum(|c| c.events_missed) > 0 || sum(|c| c.lifecycle_missed) > 0,
    );
    dump.runq_measured = last.runq_measured;
    if irq_recorded {
        dump.irq_recorded = true;
        dump.irq = irq;
    }
    if block_io_recorded {
        dump.block_io_recorded = true;
        let used: std::collections::BTreeSet<u32> = block_io.iter().map(|e| e.dev).collect();
        dump.block_devices = used
            .into_iter()
            .map(|dev| BlockDevice {
                dev,
                name: devices.get(&dev).cloned().flatten(),
            })
            .collect();
        dump.block_io = block_io;
    }
    if header.stacks_recorded {
        dump.stacks_recorded = true;
        let used: std::collections::BTreeSet<u32> = dump
            .events
            .iter()
            .map(|e| e.prev_stack)
            .filter(|&id| id != 0)
            .collect();
        dump.stacks = stacks
            .into_iter()
            .filter(|s| used.contains(&s.id))
            .collect();
        dump.stacks.sort_by_key(|s| s.id);
    } else {
        for e in &mut dump.events {
            e.prev_stack = 0;
        }
    }
    dump.cgroups_recorded = header.cgroups_recorded;
    if dump.cgroups_recorded {
        dump.cgroups = dump
            .cgroup_ids()
            .into_iter()
            .map(|id| CgroupName {
                id,
                path: cgroup_paths.get(&id).cloned().flatten(),
            })
            .collect();
    }
    dump.filter_pids.clone_from(&header.filter_pids);
    if !header.filter_tgids.is_empty() {
        dump.schema_version = crate::dump::PROCESS_SCHEMA_VERSION;
        dump.filter_tgids.clone_from(&header.filter_tgids);
    }
    if !header.filter_cgroups.is_empty() {
        dump.schema_version = crate::dump::CGROUP_SCHEMA_VERSION;
        dump.filter_cgroups.clone_from(&header.filter_cgroups);
    }
    dump.validate()
        .map_err(|e| format!("the rebuilt dump is not valid: {e}"))?;
    Ok(dump)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lifecycle::{Argv, LifecycleKind};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;

    fn tmpdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "blackbox-journal-{tag}-{}-{}",
            std::process::id(),
            unix_now_ns()
        ));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    fn header(boot: &str) -> SegmentHeader {
        SegmentHeader {
            format: FORMAT_VERSION,
            run_id: "1-1".into(),
            host: HostSnapshot {
                hostname: "h".into(),
                kernel: "k".into(),
                boot_id: boot.into(),
                uptime_ns: 1,
            },
            max_duration_ns: 30_000_000_000,
            ..Default::default()
        }
    }

    fn switch(ts: u64) -> SchedSwitch {
        SchedSwitch::new(ts, (ts % 4) as u32, 10, 11, 0x100, b"one", b"two").with_runq(7)
    }

    fn batch(from: u64, n: u64) -> Batch {
        Batch {
            meta: BatchMeta {
                unix_ns: 1_700_000_000_000_000_000 + from,
                mono_ns: from + n,
                lifecycle: vec![LifecycleEvent {
                    ts_ns: from,
                    kind: LifecycleKind::Exec,
                    tgid: 0,
                    pid: 10,
                    peer_pid: 10,
                    value: 0,
                    comm: "one".into(),
                    name: "/bin/true".into(),
                    argv: Argv::default(),
                    argv_truncated: false,
                }],
                ..Default::default()
            },
            switches: (from..from + n).map(switch).collect(),
        }
    }

    fn segment(boot: &str, batches: &[Batch]) -> Vec<u8> {
        let mut bytes = encode_header(&header(boot));
        for b in batches {
            for f in encode_batch(b) {
                bytes.extend(f);
            }
        }
        bytes
    }

    #[test]
    fn crc32_matches_the_standard_check_value() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
        assert_eq!(crc32_update(crc32(b"1234"), b"56789"), 0xCBF4_3926);
    }

    /// Found by fuzzing: clocks from a hostile segment overflowed the
    /// clock offset subtraction.
    #[test]
    fn rebuild_clamps_a_hostile_clock_offset() {
        let mut b = batch(10, 2);
        b.meta.unix_ns = 0;
        b.meta.mono_ns = u64::MAX;
        let dump = rebuild(&header("b"), vec![b], &BTreeMap::new(), true, "x".into()).unwrap();
        assert_eq!(dump.clock_offset_ns, i64::MIN);
        let mut b = batch(10, 2);
        b.meta.unix_ns = u64::MAX;
        b.meta.mono_ns = 0;
        let dump = rebuild(&header("b"), vec![b], &BTreeMap::new(), true, "x".into()).unwrap();
        assert_eq!(dump.clock_offset_ns, i64::MAX);
        // These two used to overflow `i64` subtraction and panic.
        let mut b = batch(10, 2);
        b.meta.unix_ns = i64::MAX as u64;
        b.meta.mono_ns = 1 << 63;
        let dump = rebuild(&header("b"), vec![b], &BTreeMap::new(), true, "x".into()).unwrap();
        assert_eq!(dump.clock_offset_ns, -1);
        let mut b = batch(10, 2);
        b.meta.unix_ns = 1 << 63;
        b.meta.mono_ns = i64::MAX as u64;
        let dump = rebuild(&header("b"), vec![b], &BTreeMap::new(), true, "x".into()).unwrap();
        assert_eq!(dump.clock_offset_ns, 1);
    }

    #[test]
    fn switches_and_batches_round_trip() {
        let mut e = switch(42)
            .with_tgids(3, 4)
            .with_cgroups(u64::MAX, 9)
            .with_stack(5);
        e.prev_state = -1;
        let mut out = Vec::new();
        encode_switch(&e, &mut out);
        assert_eq!(out.len(), SWITCH_BYTES);
        assert_eq!(decode_switch(&out), e);

        let b = batch(100, 10);
        let seg = decode_segment(&segment("boot", std::slice::from_ref(&b))).unwrap();
        assert_eq!(seg.header.unwrap().host.boot_id, "boot");
        assert_eq!(seg.batches, vec![b]);
        assert_eq!(seg.corrupt_frames, 0);
        assert!(!seg.torn_tail);
    }

    #[test]
    fn large_batches_split_and_keep_their_stacks() {
        let mut b = batch(0, MAX_SWITCHES_PER_FRAME as u64 + 3);
        let last = b.switches.len() - 1;
        b.switches[last].prev_stack = 9;
        b.meta.stacks = vec![KernelStack {
            id: 9,
            frames: vec!["schedule+0x1".into()],
        }];
        let frames = encode_batch(&b);
        assert_eq!(frames.len(), 2);
        let mut bytes = encode_header(&header("b"));
        frames.iter().for_each(|f| bytes.extend(f));
        let seg = decode_segment(&bytes).unwrap();
        assert_eq!(seg.batches.len(), 2);
        assert!(seg.batches[0].meta.stacks.is_empty());
        assert_eq!(seg.batches[0].meta.lifecycle.len(), 1);
        assert_eq!(seg.batches[1].meta.stacks.len(), 1);
        assert!(seg.batches[1].meta.lifecycle.is_empty());
    }

    #[test]
    fn a_torn_tail_keeps_everything_before_it() {
        let bytes = segment("b", &[batch(0, 5), batch(5, 5), batch(10, 5)]);
        let whole = decode_segment(&bytes).unwrap();
        assert_eq!(whole.batches.len(), 3);
        let third = encode_batch(&batch(10, 5))[0].len();
        // Every cut inside the last frame loses only that frame.
        for cut in 1..third {
            let seg = decode_segment(&bytes[..bytes.len() - cut]).unwrap();
            assert_eq!(seg.batches.len(), 2, "cut {cut}");
            assert!(seg.torn_tail, "cut {cut}");
            assert_eq!(seg.corrupt_frames, 0, "cut {cut}");
        }
    }

    #[test]
    fn a_corrupted_frame_is_skipped_and_later_ones_kept() {
        let mut bytes = segment("b", &[batch(0, 5), batch(5, 5), batch(10, 5)]);
        let header_len = encode_header(&header("b")).len();
        let first = encode_batch(&batch(0, 5))[0].len();
        // Flip a byte in the second batch's payload.
        bytes[header_len + first + 40] ^= 0xff;
        let seg = decode_segment(&bytes).unwrap();
        assert_eq!(seg.corrupt_frames, 1);
        assert_eq!(seg.batches.len(), 2);
        assert_eq!(seg.batches[0].switches[0].ts_ns, 0);
        assert_eq!(seg.batches[1].switches[0].ts_ns, 10);
        // A corrupted length is resynchronised on the next frame magic too.
        let mut bytes = segment("b", &[batch(0, 5), batch(5, 5), batch(10, 5)]);
        bytes[header_len + first + 4] = 0xff;
        bytes[header_len + first + 7] = 0x7f;
        let seg = decode_segment(&bytes).unwrap();
        assert_eq!(seg.batches.len(), 2);
        assert!(seg.corrupt_frames >= 1);
    }

    #[test]
    fn a_corrupt_header_makes_the_segment_unplaceable_not_fatal() {
        let mut bytes = segment("b", &[batch(0, 5)]);
        bytes[SEGMENT_MAGIC.len() + FRAME_HEADER + 3] ^= 1;
        let seg = decode_segment(&bytes).unwrap();
        assert!(seg.header.is_none());
        assert!(decode_segment(b"garbage!garbage").is_err());
    }

    fn writer(dir: &Path, max: u64, seg: u64) -> JournalWriter {
        JournalWriter::new(dir.to_path_buf(), max, seg, header("boot-a"))
    }

    #[test]
    fn writer_creates_a_private_directory_and_files() {
        let dir = tmpdir("modes");
        let mut w = writer(&dir, 1 << 20, 64 << 10);
        assert_eq!(w.append(&batch(0, 10)), Flush::Written);
        assert_eq!(fs::metadata(&dir).unwrap().mode() & 0o777, DIR_MODE);
        let segs = list_segments(&dir).unwrap();
        assert_eq!(segs.len(), 1);
        assert_eq!(
            fs::metadata(&segs[0].1).unwrap().mode() & 0o777,
            SEGMENT_MODE
        );
        assert_eq!(w.status().records_written, 11);
        assert_eq!(w.status().bytes, segs[0].2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn budget_deletes_the_oldest_segments() {
        let dir = tmpdir("budget");
        let seg_bytes = 64 << 10;
        let max = 3 * seg_bytes;
        let mut w = writer(&dir, max, seg_bytes);
        // ~9 KiB per batch: many segments' worth.
        for i in 0..200 {
            assert_eq!(w.append(&batch(i * 100, 100)), Flush::Written);
            let total: u64 = list_segments(&dir).unwrap().iter().map(|s| s.2).sum();
            assert!(total <= max, "{total} > {max} after batch {i}");
        }
        let segs = list_segments(&dir).unwrap();
        assert!(
            segs.len() >= 2 && segs.len() <= 4,
            "{} segments",
            segs.len()
        );
        assert!(segs[0].0 > 1, "oldest segments were deleted");
        // The newest data survives.
        let rec = recover(
            &dir,
            &RecoverOptions {
                all: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(rec.dump.events.last().unwrap().ts_ns, 199 * 100 + 99);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_restarted_writer_continues_the_sequence_and_budget() {
        let dir = tmpdir("restart");
        let mut w = writer(&dir, 1 << 20, 64 << 10);
        w.append(&batch(0, 10));
        drop(w);
        let mut w = writer(&dir, 1 << 20, 64 << 10);
        w.append(&batch(10, 10));
        let segs = list_segments(&dir).unwrap();
        assert_eq!(segs.iter().map(|s| s.0).collect::<Vec<_>>(), vec![1, 2]);
        assert_eq!(w.status().segments, 2);
        let rec = recover(&dir, &RecoverOptions::default()).unwrap();
        assert_eq!(rec.dump.events.len(), 20);
        assert_eq!(rec.segments_used, 2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_write_interrupted_by_a_crash_loses_only_that_flush() {
        let dir = tmpdir("interrupted");
        let mut w = writer(&dir, 1 << 20, 64 << 10);
        for i in 0..3 {
            w.append(&batch(i * 10, 10));
        }
        drop(w);
        // The process died halfway through appending a fourth flush.
        let (_, path, len) = list_segments(&dir).unwrap().pop().unwrap();
        let fourth = encode_batch(&batch(30, 10)).concat();
        let mut file = OpenOptions::new().append(true).open(&path).unwrap();
        file.write_all(&fourth[..fourth.len() / 2]).unwrap();
        drop(file);
        assert!(fs::metadata(&path).unwrap().len() > len);
        let rec = recover(&dir, &RecoverOptions::default()).unwrap();
        assert_eq!(rec.torn_tails, 1);
        assert_eq!(rec.dump.events.len(), 30);
        // The next daemon starts a fresh segment; both recover together.
        let mut w = writer(&dir, 1 << 20, 64 << 10);
        assert_eq!(w.append(&batch(40, 10)), Flush::Written);
        let rec = recover(&dir, &RecoverOptions::default()).unwrap();
        assert_eq!(rec.dump.events.len(), 40);
        assert_eq!(rec.segments_used, 2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn symlinks_in_the_directory_are_never_followed_or_deleted() {
        let dir = tmpdir("symlink");
        let outside = tmpdir("symlink-target");
        fs::create_dir_all(&outside).unwrap();
        let victim = outside.join("victim");
        fs::write(&victim, b"keep me").unwrap();
        prepare_dir(&dir).unwrap();
        // A link with a segment name, older than anything the writer makes.
        std::os::unix::fs::symlink(&victim, dir.join(segment_name(0))).unwrap();
        // And one at the name the writer will create next.
        std::os::unix::fs::symlink(&victim, dir.join(segment_name(1))).unwrap();
        let mut w = writer(&dir, 192 << 10, 64 << 10);
        // The first segment name is taken by a link: O_EXCL refuses it.
        assert!(matches!(w.append(&batch(0, 10)), Flush::Failed { .. }));
        for i in 1..100 {
            w.append(&batch(i * 100, 100));
        }
        assert_eq!(fs::read(&victim).unwrap(), b"keep me");
        assert!(fs::symlink_metadata(dir.join(segment_name(0))).is_ok());
        assert!(fs::symlink_metadata(dir.join(segment_name(1))).is_ok());
        assert!(list_segments(&dir).unwrap().iter().all(|s| s.0 > 1));
        // Recovery does not read through them either.
        let rec = recover(&dir, &RecoverOptions::default()).unwrap();
        assert!(!rec.dump.events.is_empty());
        // A symlinked journal directory is refused outright.
        let link = tmpdir("symlink-dir");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        let mut w = writer(&link, 1 << 20, 64 << 10);
        assert!(matches!(w.append(&batch(0, 1)), Flush::Failed { .. }));
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 1);
        let _ = fs::remove_file(&link);
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn many_lifecycle_and_irq_records_spread_over_bounded_frames() {
        let mut b = batch(0, 10);
        let one = b.meta.lifecycle[0].clone();
        b.meta.lifecycle = vec![one; LIFECYCLE_PER_FRAME * 2 + 1];
        b.meta.irq = vec![IrqSample::default(); IRQ_SAMPLES_PER_FRAME + 1];
        let frames = encode_batch(&b);
        assert_eq!(frames.len(), 3, "switches + first chunk, then two more");
        let seg = decode_segment(&segment("boot-a", &[b])).unwrap();
        let lifecycle: usize = seg.batches.iter().map(|b| b.meta.lifecycle.len()).sum();
        let irq: usize = seg.batches.iter().map(|b| b.meta.irq.len()).sum();
        let switches: usize = seg.batches.iter().map(|b| b.switches.len()).sum();
        assert_eq!(
            (lifecycle, irq, switches),
            (LIFECYCLE_PER_FRAME * 2 + 1, IRQ_SAMPLES_PER_FRAME + 1, 10)
        );
        assert!(seg
            .batches
            .iter()
            .all(|b| b.meta.lifecycle.len() <= LIFECYCLE_PER_FRAME));
    }

    #[test]
    fn a_batch_larger_than_a_segment_is_split_not_skipped() {
        let dir = tmpdir("oversized");
        let mut w = writer(&dir, 256 << 10, 64 << 10);
        // About 184 KiB of switches: three segments' worth in one flush.
        let big = batch(100, 2_000);
        assert_eq!(w.append(&big), Flush::Written);
        assert_eq!(w.status().records_skipped, 0);
        assert_eq!(w.status().records_written, big.records());
        assert!(w.status().bytes <= 256 << 10);
        for (_, path, len) in list_segments(&dir).unwrap() {
            assert!(len <= 64 << 10, "{} is {len} bytes", path.display());
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn oversized_pieces_are_halved_until_they_fit() {
        let mut b = batch(0, 300);
        let one = b.meta.lifecycle[0].clone();
        b.meta.lifecycle = vec![one; 40];
        let encoded = encode_batch_within(&b, 4 << 10);
        assert_eq!(encoded.skipped, 0);
        assert!(encoded.frames.iter().all(|f| f.len() <= 4 << 10));
        let mut bytes = encode_header(&header("boot-a"));
        encoded.frames.into_iter().for_each(|f| bytes.extend(f));
        let seg = decode_segment(&bytes).unwrap();
        let ts: Vec<u64> = seg
            .batches
            .iter()
            .flat_map(|b| b.switches.iter().map(|e| e.ts_ns))
            .collect();
        assert_eq!(ts, (0..300).collect::<Vec<_>>(), "every switch, in order");
        let lifecycle: usize = seg.batches.iter().map(|b| b.meta.lifecycle.len()).sum();
        assert_eq!(lifecycle, 40);
    }

    #[test]
    fn a_record_too_large_for_any_frame_is_counted_not_reported_written() {
        let b = batch(0, 10);
        let encoded = encode_batch_within(&b, 64);
        assert!(encoded.frames.is_empty());
        assert_eq!(encoded.skipped, b.records());
    }

    #[test]
    fn the_directory_must_belong_to_the_daemon_and_sit_below_safe_parents() {
        let dir = tmpdir("owner");
        prepare_dir_owned(&dir, None).unwrap();
        // Created by this process, so it carries our uid.
        let mine = fs::metadata(&dir).unwrap().uid();
        prepare_dir_owned(&dir, Some(mine)).unwrap();
        assert!(prepare_dir_owned(&dir, Some(mine.wrapping_add(1))).is_err());
        // A parent anyone can write to, without the sticky bit.
        let open = tmpdir("open-parent");
        fs::create_dir_all(&open).unwrap();
        fs::set_permissions(&open, std::os::unix::fs::PermissionsExt::from_mode(0o777)).unwrap();
        assert!(prepare_dir_owned(&open.join("journal"), None).is_err());
        fs::set_permissions(&open, std::os::unix::fs::PermissionsExt::from_mode(0o1777)).unwrap();
        prepare_dir_owned(&open.join("journal"), Some(mine)).unwrap();
        // Group-writable is as bad as world-writable.
        fs::set_permissions(&open, std::os::unix::fs::PermissionsExt::from_mode(0o775)).unwrap();
        assert!(prepare_dir_owned(&open.join("journal"), Some(mine)).is_err());
        // An ancestor of another user (neither root nor the daemon).
        fs::set_permissions(&open, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        let err = prepare_dir_owned(&open.join("journal"), Some(mine.wrapping_add(1))).unwrap_err();
        assert!(err.to_string().contains("neither root nor"), "{err}");
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&open);
    }

    #[test]
    fn a_shared_writable_directory_is_refused() {
        let dir = tmpdir("shared");
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o777)).unwrap();
        assert!(prepare_dir(&dir).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    /// A segment on a disk of `capacity` bytes shared by every file in the
    /// directory: a write that does not fit is cut short, then fails ENOSPC.
    struct Filling {
        file: File,
        dir: PathBuf,
        capacity: Arc<AtomicU64>,
    }

    impl Write for Filling {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let used: u64 = list_segments(&self.dir)?.iter().map(|s| s.2).sum();
            let left = self.capacity.load(Ordering::SeqCst).saturating_sub(used);
            if left == 0 {
                return Err(io::Error::from_raw_os_error(28));
            }
            self.file.write(&buf[..buf.len().min(left as usize)])
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl SegmentSink for Filling {
        fn sync(&mut self) -> io::Result<()> {
            self.file.sync_data()
        }
    }

    fn filling(dir: &Path, capacity: &Arc<AtomicU64>) -> Opener {
        let capacity = capacity.clone();
        let dir = dir.to_path_buf();
        Box::new(move |path: &Path| {
            let file = create_segment_file_for_test(path)?;
            Ok(Box::new(Filling {
                file,
                dir: dir.clone(),
                capacity: capacity.clone(),
            }) as Box<dyn SegmentSink>)
        })
    }

    fn create_segment_file_for_test(path: &Path) -> io::Result<File> {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(SEGMENT_MODE)
            .open(path)
    }

    fn used(dir: &Path) -> u64 {
        list_segments(dir).unwrap().iter().map(|s| s.2).sum()
    }

    #[test]
    fn a_full_disk_degrades_then_recovers_keeping_the_newest_data() {
        let dir = tmpdir("full");
        let capacity = Arc::new(AtomicU64::new(u64::MAX));
        let mut w = writer(&dir, 1 << 20, 64 << 10).with_opener(filling(&dir, &capacity));
        for i in 0..20 {
            assert_eq!(w.append(&batch(i * 100, 100)), Flush::Written);
        }
        // The disk fills mid-write.
        capacity.store(used(&dir) + 500, Ordering::SeqCst);
        let first = w.append(&batch(2000, 100));
        assert!(
            matches!(&first, Flush::Failed { first: true, error }
                if error.contains("No space") && error.contains("budget lowered")),
            "{first:?}"
        );
        assert!(w.status().error.is_some());
        assert_eq!(w.status().flushes_failed, 1);
        let lowered = w.status().max_bytes;
        assert!(lowered < 1 << 20, "budget lowered to what fit: {lowered}");
        // Something else takes the rest: fails again, logged as a repeat.
        capacity.store(0, Ordering::SeqCst);
        let again = w.append(&batch(2100, 100));
        assert!(
            matches!(again, Flush::Failed { first: false, .. }),
            "{again:?}"
        );
        // Space comes back: a new segment, and status clears.
        capacity.store(lowered, Ordering::SeqCst);
        assert!(matches!(w.append(&batch(2200, 100)), Flush::Recovered(_)));
        assert!(w.status().error.is_none());
        // From now on rotation stays under what fit, with no more failures.
        let budget = w.status().max_bytes;
        for i in 23..200 {
            assert_eq!(w.append(&batch(i * 100, 100)), Flush::Written, "batch {i}");
            assert!(used(&dir) <= budget);
        }
        // The newest history recovers; the torn tail of the failed write is
        // ignored.
        let rec = recover(
            &dir,
            &RecoverOptions {
                all: true,
                ..Default::default()
            },
        )
        .unwrap();
        let ts: Vec<u64> = rec.dump.events.iter().map(|e| e.ts_ns).collect();
        assert!(ts.contains(&19999));
        assert!(!ts.contains(&2050));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_unwritable_directory_degrades_and_retries() {
        let dir = tmpdir("gone");
        let mut w = writer(&dir, 1 << 20, 64 << 10);
        assert_eq!(w.append(&batch(0, 10)), Flush::Written);
        fs::remove_dir_all(&dir).unwrap();
        // The open segment was unlinked; the write still succeeds into it,
        // but the next segment cannot be created once the parent is a file.
        fs::write(&dir, b"not a dir").unwrap();
        let mut w2 = writer(&dir, 1 << 20, 64 << 10);
        assert!(matches!(
            w2.append(&batch(0, 1)),
            Flush::Failed { first: true, .. }
        ));
        fs::remove_file(&dir).unwrap();
        assert!(matches!(w2.append(&batch(1, 1)), Flush::Recovered(_)));
        drop(w);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn recovery_never_mixes_boots_and_needs_only_the_files() {
        let dir = tmpdir("boots");
        prepare_dir(&dir).unwrap();
        // Boot A ran to monotonic 9 s; boot B restarted the clock at 0.
        let mut a = header("boot-a");
        a.seq = 1;
        let mut bytes = encode_header(&a);
        encode_batch(&batch(9_000_000_000, 50))
            .iter()
            .for_each(|f| bytes.extend(f));
        fs::write(dir.join(segment_name(1)), &bytes).unwrap();
        let mut b = header("boot-b");
        b.seq = 2;
        b.run_id = "2-2".into();
        let mut bytes = encode_header(&b);
        encode_batch(&batch(1_000, 20))
            .iter()
            .for_each(|f| bytes.extend(f));
        fs::write(dir.join(segment_name(2)), &bytes).unwrap();

        let rec = recover(&dir, &RecoverOptions::default()).unwrap();
        assert_eq!(rec.boot_id, "boot-b");
        assert_eq!(rec.dump.host.boot_id, "boot-b");
        assert_eq!(rec.dump.events.len(), 20);
        assert_eq!(rec.segments_skipped, 1);
        assert_eq!(rec.dump.trigger.reason, "recovered");
        assert!(rec.dump.validate().is_ok());
        // Wall-clock dates come from the journal, not this machine's clock.
        assert_eq!(
            rec.dump.clock_offset_ns,
            (1_700_000_000_000_000_000u64 + 1_000) as i64 - 1_020
        );
        let rec = recover(
            &dir,
            &RecoverOptions {
                boot_id: Some("boot-a".into()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(rec.dump.events.len(), 50);
        assert!(rec.dump.events.iter().all(|e| e.ts_ns >= 9_000_000_000));
        assert!(recover(
            &dir,
            &RecoverOptions {
                boot_id: Some("nope".into()),
                ..Default::default()
            }
        )
        .is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn recovery_keeps_the_configured_window_unless_asked_for_all() {
        let dir = tmpdir("window");
        let mut h = header("b");
        h.max_duration_ns = 1_000;
        let mut w = JournalWriter::new(dir.clone(), 1 << 20, 64 << 10, h);
        w.append(&batch(0, 100));
        w.append(&batch(5_000, 100));
        let rec = recover(&dir, &RecoverOptions::default()).unwrap();
        assert!(rec.dump.events.iter().all(|e| e.ts_ns >= 5_099 - 1_000));
        // Older records fell outside the window; nothing inside it is missing.
        assert!(!rec.dump.window.truncated);
        let rec = recover(
            &dir,
            &RecoverOptions {
                all: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(rec.dump.events.len(), 200);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn records_missed_before_a_flush_mark_the_recovered_window() {
        let dir = tmpdir("missed");
        let mut w = JournalWriter::new(dir.clone(), 1 << 20, 64 << 10, header("b"));
        let mut b = batch(0, 100);
        b.meta.counters.events_missed = 3;
        w.append(&b);
        let rec = recover(&dir, &RecoverOptions::default()).unwrap();
        assert!(rec.dump.window.truncated);
        assert_eq!(rec.dump.overhead.events_evicted, 3);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn recovered_stacks_are_renumbered_across_batches() {
        let dir = tmpdir("stacks");
        let mut h = header("b");
        h.stacks_recorded = true;
        let mut w = JournalWriter::new(dir.clone(), 1 << 20, 64 << 10, h);
        // The daemon reused ID 1 for a different stack after compaction.
        for (from, frames) in [(0, "a+0x1"), (10, "b+0x2"), (20, "a+0x1")] {
            let mut b = batch(from, 2);
            b.switches[0].prev_stack = 1;
            b.meta.stacks = vec![KernelStack {
                id: 1,
                frames: vec![frames.into()],
            }];
            w.append(&b);
        }
        let dump = recover(&dir, &RecoverOptions::default()).unwrap().dump;
        assert_eq!(dump.stacks.len(), 2);
        let names: Vec<&str> = dump
            .events
            .iter()
            .filter(|e| e.prev_stack != 0)
            .map(|e| dump.stack(e.prev_stack).unwrap()[0].as_str())
            .collect();
        assert_eq!(names, vec!["a+0x1", "b+0x2", "a+0x1"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn segment_names_are_strict() {
        assert_eq!(segment_seq(&segment_name(42)), Some(42));
        for bad in [
            "segment-.bbj",
            "segment-12a.bbj",
            "segment-1.bbj.tmp",
            "blackbox.json",
        ] {
            assert_eq!(segment_seq(bad), None, "{bad}");
        }
    }
}
