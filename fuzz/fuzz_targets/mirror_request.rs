// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A request path and a Range or traceparent header, from a runtime or a peer, must never panic, a range must lie in
//! the body, and a traceparent read writes back as it came.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| speculaire_fuzz::mirror_request(data));
