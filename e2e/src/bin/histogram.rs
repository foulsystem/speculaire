// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A percentile of a native histogram over a bench set, for `bench/bench.sh` (D35, D178).
//!
//! `histogram <name> <percent> <before> <after> [<before> <after>]...` reads each pair of files, two readings of one
//! agent's `/metrics` in the protobuf exposition taken around the set, and prints `<samples> <seconds>`: the samples of
//! the histogram `name` recorded between the two readings, summed over the pairs and every series, and the upper bound
//! of the bucket of their `percent`th percentile.

use std::process::ExitCode;

use speculaire_load::exposition::Buckets;

fn main() -> ExitCode {
    match run(&std::env::args().skip(1).collect::<Vec<_>>()) {
        Ok((samples, seconds)) => {
            println!("{samples} {seconds}");
            ExitCode::SUCCESS
        }
        Err(failure) => {
            eprintln!("histogram: {failure}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> Result<(u64, f64), String> {
    let [name, percent, readings @ ..] = args else {
        return Err(
            "usage: histogram <name> <percent> <before> <after> [<before> <after>]...".to_owned(),
        );
    };
    let quantile = percent
        .parse::<u8>()
        .ok()
        .filter(|percent| *percent <= 100)
        .map(|percent| f64::from(percent) / 100.0)
        .ok_or_else(|| format!("percent {percent}: not an integer from 0 to 100"))?;
    let (pairs, []) = readings.as_chunks::<2>() else {
        return Err("readings come in pairs, a before and an after".to_owned());
    };
    if pairs.is_empty() {
        return Err("no readings".to_owned());
    }
    let read = |path: &String| {
        let bytes = std::fs::read(path).map_err(|err| format!("{path}: {err}"))?;
        Buckets::parse(&bytes, name, None).map_err(|err| format!("{path}: {err:#}"))
    };
    let mut set = Buckets::default();
    for [before, after] in pairs {
        let since = read(after)?
            .since(&read(before)?)
            .map_err(|err| format!("{before} to {after}: {err:#}"))?;
        set.merge(&since).map_err(|err| format!("{err:#}"))?;
    }
    let seconds = set.quantile(quantile).unwrap_or_default();
    Ok((set.count(), seconds.as_secs_f64()))
}
