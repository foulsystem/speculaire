// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The panic hook (D296): a panic in any thread of the agent, such as in one of its tasks, is logged and counted
//! before the default hook prints it, so that a task that died shows in the logs and in `speculaire_panics_total`.

use std::panic::PanicHookInfo;

use tracing::error;

use crate::telemetry;

/// Logs and counts each panic, then runs the hook it replaces, which prints the panic and, as `RUST_BACKTRACE` asks,
/// its backtrace.
pub(crate) fn install() {
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        report(info);
        default(info);
    }));
}

/// Logs `info` at error and counts it.
fn report(info: &PanicHookInfo<'_>) {
    metrics::counter!(telemetry::PANICS).increment(1);
    let thread = std::thread::current();
    error!(
        thread = thread.name().unwrap_or("unnamed"),
        location = info.location().map(tracing::field::display),
        panic = info.payload_as_str().unwrap_or("not a string"),
        "a thread panicked: the task it ran is gone"
    );
}

#[cfg(test)]
mod tests {
    use metrics_exporter_prometheus::PrometheusBuilder;

    use crate::capture::Capture;
    use crate::telemetry;

    #[test]
    fn a_panic_is_logged_with_its_message_location_and_thread_and_counted() {
        let recorder = PrometheusBuilder::new().build_recorder();
        let _local = metrics::set_default_local_recorder(&recorder);
        let capture = Capture::default();
        let _guard = capture.install();
        super::install();
        let line = line!() + 1;
        let panicked = std::panic::catch_unwind(|| panic!("the test's panic"));
        assert!(panicked.is_err());
        let errors = capture.at("ERROR");
        let [event] = errors.as_slice() else {
            panic!("one error, not {errors:?}");
        };
        assert_eq!(
            event["message"].as_str(),
            Some("a thread panicked: the task it ran is gone")
        );
        assert_eq!(event["panic"].as_str(), Some("the test's panic"));
        let location = event["location"].as_str().unwrap();
        assert!(
            location.starts_with(&format!("{}:{line}:", file!())),
            "{location}"
        );
        assert_eq!(event["thread"].as_str(), std::thread::current().name());
        let rendered = recorder.handle().render();
        assert!(
            rendered
                .lines()
                .any(|l| l == format!("{} 1", telemetry::PANICS)),
            "{rendered}"
        );
    }
}
