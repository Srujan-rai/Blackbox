//! The control socket: the daemon's request parser and the CLI's response
//! parser.
#![no_main]

use blackbox_core::ipc::{Request, Response};
use libfuzzer_sys::fuzz_target;

/// The daemon's limit (`MAX_REQUEST_BYTES` in blackboxd).
const MAX_REQUEST_BYTES: usize = 8 * 1024;

fuzz_target!(|data: &[u8]| {
    // Daemon side: one line, at most MAX_REQUEST_BYTES, UTF-8, then JSON.
    let line = match data.iter().position(|&b| b == b'\n') {
        Some(nl) => &data[..nl],
        None => data,
    };
    if line.len() < MAX_REQUEST_BYTES {
        if let Ok(text) = std::str::from_utf8(line) {
            if let Ok(req) = serde_json::from_str::<Request>(text) {
                let wire = serde_json::to_string(&req).expect("request serialises");
                assert!(!wire.contains('\n'), "a request must stay one line");
                let back: Request = serde_json::from_str(&wire).expect("request reparses");
                assert_eq!(back, req);
            }
        }
    }

    // CLI side: the whole reply, as `send_request` reads it.
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(resp) = serde_json::from_str::<Response>(text) {
            let wire = serde_json::to_string(&resp).expect("response serialises");
            let back: Response = serde_json::from_str(&wire).expect("response reparses");
            assert_eq!(back, resp);
        }
    }
});
