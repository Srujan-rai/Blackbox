//! The renderers fed dumps that pass `validate`. Random JSON rarely gets
//! that far, so this target builds the dump from structured input: every
//! numeric field is arbitrary, the orderings `validate` requires are imposed,
//! and what is left is exactly what a hand-edited or hostile file can carry.
#![no_main]

use arbitrary::{Arbitrary, Unstructured};
use blackbox_fuzz::{build, Input};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(input) = Input::arbitrary_take_rest(Unstructured::new(data)) else {
        return;
    };
    let dump = build(input);
    if dump.validate().is_ok() {
        blackbox_fuzz::render_all(&dump);
        // The same dump through the file path.
        let json = serde_json::to_vec(&dump).expect("dump serialises");
        blackbox_fuzz::report_bytes(&json);
    }
});
