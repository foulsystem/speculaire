// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What falls through on containerd after a body failed.

use super::*;

fn digest(n: u8) -> Digest {
    Digest::parse(&format!("sha256:{}", format!("{n:02x}").repeat(32))).unwrap()
}

#[tokio::test(start_paused = true)]
async fn a_blob_whose_body_failed_falls_through_for_a_minute() {
    let broken = Broken::default();
    assert!(!broken.holds(&digest(1)));
    broken.mark(digest(1));
    assert!(broken.holds(&digest(1)));
    assert!(!broken.holds(&digest(2)));
    let tick = Duration::from_millis(1);
    tokio::time::advance(BROKEN_FOR.checked_sub(tick).unwrap()).await;
    assert!(broken.holds(&digest(1)));
    tokio::time::advance(tick).await;
    assert!(!broken.holds(&digest(1)));
    // Forgotten at the next mark once over, not only ignored.
    broken.mark(digest(2));
    assert!(!broken.0.lock().unwrap().contains_key(&digest(1)));
}

#[test]
fn a_body_dropped_before_it_is_sent_marks_its_blob_broken() {
    let broken = Broken::default();
    let sent = Unsent {
        digest: digest(1),
        broken: broken.clone(),
        sent: true,
    };
    drop(sent);
    assert!(broken.0.lock().unwrap().is_empty());
    drop(Unsent {
        digest: digest(2),
        broken: broken.clone(),
        sent: false,
    });
    assert!(broken.0.lock().unwrap().contains_key(&digest(2)));
}

#[tokio::test]
async fn a_body_whose_last_byte_went_out_is_sent_though_dropped_before_its_end() {
    let broken = Broken::default();
    let unsent = |n| Unsent {
        digest: digest(n),
        broken: broken.clone(),
        sent: false,
    };
    let chunks = || {
        futures_util::stream::iter([Ok(Bytes::from_static(b"ab")), Ok(Bytes::from_static(b"c"))])
    };
    let mut whole = Box::pin(streamed(chunks(), 3, unsent(1)));
    assert_eq!(whole.next().await.unwrap().unwrap(), "ab");
    assert_eq!(whole.next().await.unwrap().unwrap(), "c");
    drop(whole);
    let mut short = Box::pin(streamed(chunks(), 4, unsent(2)));
    assert_eq!(short.next().await.unwrap().unwrap(), "ab");
    assert_eq!(short.next().await.unwrap().unwrap(), "c");
    drop(short);
    let failed = streamed(
        futures_util::stream::iter([Err(io::Error::other("wrong"))]),
        1,
        unsent(3),
    );
    assert!(failed.collect::<Vec<_>>().await[0].is_err());
    let broken = broken.0.lock().unwrap();
    assert!(!broken.contains_key(&digest(1)));
    assert!(broken.contains_key(&digest(2)));
    assert!(broken.contains_key(&digest(3)));
}
