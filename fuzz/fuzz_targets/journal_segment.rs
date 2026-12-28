//! `blackbox recover`: a journal segment file, decoded and rebuilt into a
//! dump. Frames carry a CRC, so random bytes rarely get past it; half the
//! inputs are therefore assembled from frames with correct CRCs.
#![no_main]

use std::collections::BTreeMap;

use arbitrary::{Arbitrary, Unstructured};
use blackbox_core::journal::{crc32, decode_segment, rebuild, SEGMENT_MAGIC, SWITCH_BYTES};
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
enum Frame<'a> {
    /// A header frame: kind 1, JSON body.
    Header(&'a [u8]),
    /// A batch frame: kind 2, metadata JSON, a switch count and records.
    Batch {
        meta: &'a [u8],
        count: u32,
        switches: &'a [u8],
        exact: bool,
    },
    /// Any kind and body, with a correct CRC.
    Other(u8, &'a [u8]),
    /// Bytes outside any frame: damage between frames.
    Garbage(&'a [u8]),
}

fn push_frame(out: &mut Vec<u8>, kind: u8, payload: &[u8]) {
    let mut body = vec![kind];
    body.extend_from_slice(payload);
    out.extend_from_slice(b"BBJF");
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&crc32(&body).to_le_bytes());
    out.extend_from_slice(&body);
}

fn assemble(frames: Vec<Frame>) -> Vec<u8> {
    let mut out = SEGMENT_MAGIC.to_vec();
    for frame in frames {
        match frame {
            Frame::Header(json) => push_frame(&mut out, 1, json),
            Frame::Batch {
                meta,
                count,
                switches,
                exact,
            } => {
                let mut payload = (meta.len() as u32).to_le_bytes().to_vec();
                payload.extend_from_slice(meta);
                let (count, body) = if exact {
                    let n = switches.len() / SWITCH_BYTES;
                    (n as u32, &switches[..n * SWITCH_BYTES])
                } else {
                    (count, switches)
                };
                payload.extend_from_slice(&count.to_le_bytes());
                payload.extend_from_slice(body);
                push_frame(&mut out, 2, &payload);
            }
            Frame::Other(kind, body) => push_frame(&mut out, kind, body),
            Frame::Garbage(bytes) => out.extend_from_slice(bytes),
        }
    }
    out
}

fn check(bytes: &[u8], all: bool) {
    let Ok(seg) = decode_segment(bytes) else {
        return;
    };
    let Some(header) = seg.header else { return };
    if seg.batches.is_empty() {
        return;
    }
    let mut runs = BTreeMap::new();
    if let Some(last) = seg.batches.last() {
        runs.insert(header.run_id.clone(), last.meta.counters);
    }
    let Ok(dump) = rebuild(&header, seg.batches, &runs, all, "fuzz".into()) else {
        return;
    };
    // A recovered dump is written out and later read by `blackbox report`.
    let json = serde_json::to_vec(&dump).expect("recovered dump serialises");
    blackbox_fuzz::report_bytes(&json);
    if dump.validate().is_ok() {
        blackbox_fuzz::render_all(&dump);
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let all = mode & 2 != 0;
    if mode & 1 == 0 {
        check(rest, all);
    } else if let Ok(frames) = Vec::<Frame>::arbitrary_take_rest(Unstructured::new(rest)) {
        check(&assemble(frames), all);
    }
});
