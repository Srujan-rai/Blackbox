//! `blackbox diff <baseline> <incident>`: two structured dumps that pass
//! `validate`, compared both ways.
#![no_main]

use arbitrary::{Arbitrary, Unstructured};
use blackbox_fuzz::{build, diff_both, Input};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut u = Unstructured::new(data);
    let Ok(a) = Input::arbitrary(&mut u) else {
        return;
    };
    let Ok(b) = Input::arbitrary_take_rest(u) else {
        return;
    };
    let (a, b) = (build(a), build(b));
    if a.validate().is_ok() && b.validate().is_ok() {
        diff_both(&a, &b);
    }
});
