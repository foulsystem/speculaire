// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Generates NRI's and ttrpc's messages from `proto/` (D9, D166).

fn main() -> std::io::Result<()> {
    prost_build::compile_protos(
        &[
            "proto/nri/pkg/api/v1alpha1/api.proto",
            "proto/ttrpc/request.proto",
        ],
        &["proto"],
    )
}
