//! `blackbox report <file>`: arbitrary bytes as a dump file.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| blackbox_fuzz::report_bytes(data));
