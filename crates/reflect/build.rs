// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Generates the reflector API's messages from `proto/` (D2, D105), and those of the latest release from
//! `tests/fixtures/` into `$OUT_DIR/previous/`, for the tests that read this version's messages with them (D219, D263).

use std::io;
use std::path::PathBuf;

fn main() -> io::Result<()> {
    prost_build::compile_protos(&["proto/speculaire/reflect/v1/reflect.proto"], &["proto"])?;
    let out = std::env::var_os("OUT_DIR").ok_or_else(|| io::Error::other("cargo sets OUT_DIR"))?;
    let previous = PathBuf::from(out).join("previous");
    std::fs::create_dir_all(&previous)?;
    prost_build::Config::new()
        .out_dir(previous)
        .compile_protos(&["tests/fixtures/previous.proto"], &["tests/fixtures"])
}
