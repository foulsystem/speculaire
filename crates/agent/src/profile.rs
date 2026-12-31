// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The CPU profile of `/debug/pprof/profile`, in the gzipped protobuf that `go tool pprof`, Parca and Pyroscope read
//! (D237).

use std::collections::HashMap;
use std::io::Write as _;
use std::time::{Duration, SystemTime};

use pprof::{ProfilerGuardBuilder, Report};
use prost::Message as _;

/// Samples per second of CPU time, the rate Go's profiler and `pprof`'s default take.
const FREQUENCY: i32 = 99;
/// The nanoseconds of CPU time one sample stands for.
const PERIOD: i64 = 1_000_000_000 / FREQUENCY as i64;
/// How long a profile lasts without `seconds`, as Go's handler.
const DEFAULT: Duration = Duration::from_secs(30);
/// The longest profile, so that a request cannot hold the profiler for hours.
pub const MAX_SECONDS: u64 = 120;

/// Why no profile was taken.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Another profile is running; the process has one profiling timer.
    #[error("another profile is running")]
    Busy,
    /// The profiler failed, for example without a writable temporary directory.
    #[error("profiling: {0}")]
    Profiler(pprof::Error),
    /// The profile's task panicked.
    #[error("profiling: {0}")]
    Task(#[from] tokio::task::JoinError),
    /// The profile could not be compressed.
    #[error("compressing the profile: {0}")]
    Gzip(#[from] std::io::Error),
}

impl From<pprof::Error> for Error {
    fn from(err: pprof::Error) -> Self {
        match err {
            pprof::Error::Running => Self::Busy,
            other => Self::Profiler(other),
        }
    }
}

/// How long the profile a query asks for lasts: its `seconds`, from 1 to [`MAX_SECONDS`], or 30 without it. Other
/// parameters are ignored, as Go's handler does; `None` when `seconds` is not such a number.
#[must_use]
pub fn duration(query: Option<&str>) -> Option<Duration> {
    let seconds = query
        .into_iter()
        .flat_map(|q| q.split('&'))
        .find_map(|pair| pair.strip_prefix("seconds="));
    match seconds {
        None => Some(DEFAULT),
        Some(text) => text
            .parse()
            .ok()
            .filter(|s| (1..=MAX_SECONDS).contains(s))
            .map(Duration::from_secs),
    }
}

/// Samples the whole process for `duration`, then returns the profile gzipped. The signal handler and the timer exist
/// only while it runs; dropping the future ends the profile.
pub(crate) async fn cpu(duration: Duration) -> Result<Vec<u8>, Error> {
    // The first profile allocates the profiler's table and reads the symbol table: off the runtime's threads.
    let guard = tokio::task::spawn_blocking(|| {
        ProfilerGuardBuilder::default().frequency(FREQUENCY).build()
    })
    .await??;
    tokio::time::sleep(duration).await;
    tokio::task::spawn_blocking(move || {
        let report = guard.report().build()?;
        drop(guard);
        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gzip.write_all(&encode(&report).encode_to_vec())?;
        Ok(gzip.finish()?)
    })
    .await?
}

/// The report as a `perftools.profiles.Profile`: one location per function, leaf first, valued in samples and in CPU
/// nanoseconds.
fn encode(report: &Report) -> Profile {
    let mut strings = Strings::default();
    let mut functions: HashMap<String, u64> = HashMap::new();
    let mut profile = Profile {
        sample_type: vec![
            strings.value_type("samples", "count"),
            strings.value_type("cpu", "nanoseconds"),
        ],
        period_type: Some(strings.value_type("cpu", "nanoseconds")),
        period: PERIOD,
        time_nanos: nanos(
            report
                .timing
                .start_time
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap_or_default(),
        ),
        duration_nanos: nanos(report.timing.duration),
        ..Profile::default()
    };
    for (frames, &count) in &report.data {
        let mut location_id = Vec::new();
        for symbol in frames.frames.iter().flatten() {
            let name = symbol.name();
            let id = if let Some(&id) = functions.get(&name) {
                id
            } else {
                let id = u64::try_from(functions.len() + 1).unwrap_or(u64::MAX);
                profile.function.push(Function {
                    id,
                    name: strings.index(&name),
                });
                profile.location.push(Location {
                    id,
                    line: vec![Line { function_id: id }],
                });
                functions.insert(name, id);
                id
            };
            location_id.push(id);
        }
        let count = i64::try_from(count).unwrap_or(i64::MAX);
        profile.sample.push(Sample {
            location_id,
            value: vec![count, count.saturating_mul(PERIOD)],
        });
    }
    profile.string_table = strings.table;
    profile
}

fn nanos(duration: Duration) -> i64 {
    i64::try_from(duration.as_nanos()).unwrap_or(i64::MAX)
}

/// The string table, whose first entry is `""`, and each string's index in it.
struct Strings {
    table: Vec<String>,
    indices: HashMap<String, i64>,
}

impl Default for Strings {
    fn default() -> Self {
        Self {
            table: vec![String::new()],
            indices: HashMap::from([(String::new(), 0)]),
        }
    }
}

impl Strings {
    fn index(&mut self, text: &str) -> i64 {
        if let Some(&index) = self.indices.get(text) {
            return index;
        }
        let index = i64::try_from(self.table.len()).unwrap_or(i64::MAX);
        self.table.push(text.to_owned());
        self.indices.insert(text.to_owned(), index);
        index
    }

    fn value_type(&mut self, kind: &str, unit: &str) -> ValueType {
        ValueType {
            kind: self.index(kind),
            unit: self.index(unit),
        }
    }
}

/// `perftools.profiles.Profile` (github.com/google/pprof `proto/profile.proto`), with only the fields the agent writes.
#[derive(Clone, PartialEq, prost::Message)]
struct Profile {
    #[prost(message, repeated, tag = "1")]
    sample_type: Vec<ValueType>,
    #[prost(message, repeated, tag = "2")]
    sample: Vec<Sample>,
    #[prost(message, repeated, tag = "4")]
    location: Vec<Location>,
    #[prost(message, repeated, tag = "5")]
    function: Vec<Function>,
    #[prost(string, repeated, tag = "6")]
    string_table: Vec<String>,
    #[prost(int64, tag = "9")]
    time_nanos: i64,
    #[prost(int64, tag = "10")]
    duration_nanos: i64,
    #[prost(message, optional, tag = "11")]
    period_type: Option<ValueType>,
    #[prost(int64, tag = "12")]
    period: i64,
}

/// `ValueType`: indices in the string table.
#[derive(Clone, PartialEq, prost::Message)]
struct ValueType {
    #[prost(int64, tag = "1")]
    kind: i64,
    #[prost(int64, tag = "2")]
    unit: i64,
}

/// `Sample`: a stack, leaf first, and its values in the order of `sample_type`.
#[derive(Clone, PartialEq, prost::Message)]
struct Sample {
    #[prost(uint64, repeated, tag = "1")]
    location_id: Vec<u64>,
    #[prost(int64, repeated, tag = "2")]
    value: Vec<i64>,
}

/// `Location`, without an address: the agent symbolizes its own stacks.
#[derive(Clone, PartialEq, prost::Message)]
struct Location {
    #[prost(uint64, tag = "1")]
    id: u64,
    #[prost(message, repeated, tag = "4")]
    line: Vec<Line>,
}

/// `Line`.
#[derive(Clone, PartialEq, prost::Message)]
struct Line {
    #[prost(uint64, tag = "1")]
    function_id: u64,
}

/// `Function`: its name's index in the string table.
#[derive(Clone, PartialEq, prost::Message)]
struct Function {
    #[prost(uint64, tag = "1")]
    id: u64,
    #[prost(int64, tag = "2")]
    name: i64,
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::io::Read as _;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use axum::response::Response;
    use metrics_exporter_prometheus::PrometheusBuilder;
    use prost::Message as _;
    use tower::ServiceExt as _;

    use super::{Profile, duration};
    use crate::config::Debugging;
    use crate::status::{Status, router};

    #[test]
    fn seconds_default_to_30_and_run_from_1_to_120() {
        let secs = |s| Some(Duration::from_secs(s));
        assert_eq!(duration(None), secs(30));
        assert_eq!(duration(Some("debug=1")), secs(30));
        assert_eq!(duration(Some("seconds=1")), secs(1));
        assert_eq!(duration(Some("gc=1&seconds=120")), secs(120));
        for bad in [
            "seconds=0",
            "seconds=121",
            "seconds=",
            "seconds=-1",
            "seconds=1.5",
            "seconds=x",
        ] {
            assert_eq!(duration(Some(bad)), None, "{bad}");
        }
    }

    /// The stack walk starts at the interrupted function's caller, so the test looks for `spin`, which calls `burn`.
    #[inline(never)]
    fn spin(stop: &AtomicBool) -> u64 {
        let mut n = 0_u64;
        while !stop.load(Ordering::Relaxed) {
            n = burn(n);
        }
        n
    }

    #[inline(never)]
    fn burn(mut n: u64) -> u64 {
        for _ in 0..1_000_000 {
            n = std::hint::black_box(n.wrapping_add(1));
        }
        n
    }

    async fn get(status: &Arc<Status>, path: &str) -> Response {
        let request = Request::get(path).body(Body::empty()).unwrap();
        router(Arc::clone(status)).oneshot(request).await.unwrap()
    }

    /// One test, as the process has one profiler: the endpoint is 404 until `debug.pprof`, then serves a profile that
    /// names the function that burned the CPU, and refuses a second profile while one runs: of two asked at once, one
    /// is served and the other refused, whichever starts first.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_endpoint_serves_a_profile_naming_the_busy_function_one_at_a_time() {
        let status = Arc::new(Status::new(
            PrometheusBuilder::new().build_recorder().handle(),
            false,
        ));
        let path = "/debug/pprof/profile?seconds=1";
        assert_eq!(get(&status, path).await.status(), StatusCode::NOT_FOUND);
        status.apply(&Debugging { pprof: true });
        assert_eq!(
            get(&status, "/debug/pprof/profile?seconds=0")
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );

        let stop = Arc::new(AtomicBool::new(false));
        let spinner = std::thread::spawn({
            let stop = Arc::clone(&stop);
            move || spin(&stop)
        });
        let (one, other) = tokio::join!(get(&status, path), get(&status, path));
        stop.store(true, Ordering::Relaxed);
        spinner.join().unwrap();
        let (response, refused) = if one.status() == StatusCode::OK {
            (one, other)
        } else {
            (other, one)
        };
        assert_eq!(refused.status(), StatusCode::CONFLICT);
        assert_eq!(response.status(), StatusCode::OK);
        let gzipped = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();

        let mut bytes = Vec::new();
        flate2::read::GzDecoder::new(gzipped.as_ref())
            .read_to_end(&mut bytes)
            .unwrap();
        let profile = Profile::decode(bytes.as_slice()).unwrap();
        let table = &profile.string_table;
        let text = |i: i64| table[usize::try_from(i).unwrap()].as_str();
        assert_eq!(table[0], "");
        assert_eq!(table.iter().collect::<HashSet<_>>().len(), table.len());
        let types: Vec<_> = profile
            .sample_type
            .iter()
            .map(|t| (text(t.kind), text(t.unit)))
            .collect();
        assert_eq!(types, [("samples", "count"), ("cpu", "nanoseconds")]);
        let period = profile.period_type.as_ref().unwrap();
        assert_eq!(
            (text(period.kind), text(period.unit)),
            ("cpu", "nanoseconds")
        );
        assert_eq!(profile.period, 10_101_010);
        assert!(profile.time_nanos > 1_700_000_000_000_000_000);
        assert!(profile.duration_nanos >= 1_000_000_000);

        // pprof's IDs are not zero.
        assert!(profile.function.iter().all(|f| f.id > 0));
        let name = |id: u64| {
            let location = profile.location.iter().find(|l| l.id == id).unwrap();
            let function = profile
                .function
                .iter()
                .find(|f| f.id == location.line[0].function_id)
                .unwrap();
            text(function.name)
        };
        let mut names = HashSet::new();
        for sample in &profile.sample {
            assert!(sample.value[0] > 0);
            assert_eq!(sample.value[1], sample.value[0] * profile.period);
            names.extend(sample.location_id.iter().map(|&id| name(id)));
        }
        assert_eq!(names.len(), profile.function.len());
        assert!(
            names.iter().any(|n| n.contains("profile::tests::spin")),
            "{names:?}"
        );
    }
}
