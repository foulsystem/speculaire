// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The metered body, the `zone` label, and the series before any request, alone.

use http_body_util::{BodyExt as _, Full};
use hyper::body::Body as _;
use metrics_exporter_prometheus::PrometheusBuilder;

use super::*;

#[tokio::test]
async fn a_metered_body_tells_its_size_and_its_end_as_the_body_it_wraps() {
    let response = Response::new(
        Full::new(Bytes::from_static(b"abc")).map_err(|never| -> io::Error { match never {} }),
    );
    let mut body = Metered::wrap(
        response,
        Counter::noop(),
        Histogram::noop(),
        (Instant::now(), Span::none()),
        |metered| metered,
    )
    .into_body();
    assert_eq!(body.size_hint().exact(), Some(3));
    assert!(!body.is_end_stream());
    body.frame().await.unwrap().unwrap();
    assert!(body.is_end_stream());
}

#[test]
fn a_peer_is_in_the_same_zone_only_when_both_have_that_zone() {
    let (a, b): (Zone, Zone) = ("a".parse().unwrap(), "b".parse().unwrap());
    let cases = [
        (Some(&a), Some(&a), Proximity::Same),
        (Some(&a), Some(&b), Proximity::Other),
        (Some(&a), None, Proximity::Unzoned),
        (None, Some(&a), Proximity::Unzoned),
        (None, None, Proximity::Unzoned),
    ];
    for (here, there, expected) in cases {
        assert_eq!(
            Proximity::between(here, there),
            expected,
            "{here:?} {there:?}"
        );
    }
}

#[test]
fn each_label_is_at_its_own_index() {
    for (i, kind) in Kind::ALL.into_iter().enumerate() {
        assert_eq!(kind as usize, i, "{kind:?}");
    }
    for (i, source) in Source::ALL.into_iter().enumerate() {
        assert_eq!(source as usize, i, "{source:?}");
    }
    for (i, zone) in Proximity::ALL.into_iter().enumerate() {
        assert_eq!(zone as usize, i, "{zone:?}");
    }
    for (i, result) in Fetched::ALL.into_iter().enumerate() {
        assert_eq!(result as usize, i, "{result:?}");
    }
}

#[test]
fn a_result_no_request_had_yet_is_exported_at_zero() {
    let recorder = PrometheusBuilder::new().build_recorder();
    let _series = ::metrics::with_local_recorder(&recorder, PullSeries::new);
    let text = recorder.handle().render();
    let series = r#"speculaire_mirror_requests_total{kind="referrers",result="error"} 0"#;
    assert!(text.lines().any(|line| line == series), "{text}");
}
