// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What the load and the e2e suites read of a `/metrics`: gauges from the text format, and native histograms from the
//! protobuf format (D34), whose quantiles the text format does not carry.

use std::collections::BTreeMap;
use std::time::Duration;

use anyhow::{Context as _, ensure};
use prost::Message as _;

/// The `Accept` header that asks the exporter for the protobuf exposition.
pub const PROTOBUF: &str =
    "application/vnd.google.protobuf; proto=io.prometheus.client.MetricFamily; encoding=delimited";

/// The value of the gauge `name`, without labels, in a text exposition.
#[must_use]
pub fn gauge(text: &str, name: &str) -> Option<f64> {
    text.lines().find_map(|line| {
        line.strip_prefix(name)?
            .strip_prefix(' ')?
            .trim()
            .parse()
            .ok()
    })
}

/// The names of the metric families in a protobuf exposition.
///
/// # Errors
///
/// When `exposition` does not parse.
pub fn families(mut exposition: &[u8]) -> anyhow::Result<Vec<String>> {
    let mut names = Vec::new();
    while !exposition.is_empty() {
        let family = Family::decode_length_delimited(&mut exposition)
            .context("the protobuf exposition does not parse")?;
        names.push(family.name);
    }
    Ok(names)
}

/// A native histogram's counts: its samples and buckets at one scrape (Prometheus' `metrics.proto`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Buckets {
    /// Every bucket's upper bound is `2^(key × 2^-schema)`.
    schema: i32,
    /// Samples at or under the zero threshold, which the exporter keeps under a microsecond.
    zero: u64,
    /// The count of each positive bucket, by key.
    positive: BTreeMap<i32, u64>,
}

impl Buckets {
    /// The series of the histogram `name` in a protobuf exposition, summed: those whose labels include `label`, or all
    /// of them without one. Empty when it has none, or no sample yet.
    ///
    /// # Errors
    ///
    /// When `exposition` does not parse, or a series is not a native histogram.
    pub fn parse(
        mut exposition: &[u8],
        name: &str,
        label: Option<(&str, &str)>,
    ) -> anyhow::Result<Self> {
        let mut sum = Self::default();
        while !exposition.is_empty() {
            let family = Family::decode_length_delimited(&mut exposition)
                .context("the protobuf exposition does not parse")?;
            if family.name != name {
                continue;
            }
            for series in family.metric {
                let labelled = label.is_none_or(|label| {
                    series
                        .label
                        .iter()
                        .any(|pair| (pair.name.as_str(), pair.value.as_str()) == label)
                });
                if let Some(histogram) = series.histogram.filter(|_| labelled) {
                    sum.merge(&Self::from_histogram(histogram)?)?;
                }
            }
        }
        Ok(sum)
    }

    fn from_histogram(histogram: Histogram) -> anyhow::Result<Self> {
        let mut positive = BTreeMap::new();
        let mut deltas = histogram.positive_delta.into_iter();
        let mut key = 0_i32;
        let mut count = 0_i64;
        for span in histogram.positive_span {
            key = key
                .checked_add(span.offset)
                .context("a bucket key overflows")?;
            for _ in 0..span.length {
                count += deltas.next().context("a span is longer than its deltas")?;
                ensure!(count >= 0, "a bucket count is negative");
                positive.insert(key, count.unsigned_abs());
                key = key.checked_add(1).context("a bucket key overflows")?;
            }
            // The next span's offset counts from the bucket after this one's last.
        }
        let buckets = Self {
            schema: histogram.schema,
            zero: histogram.zero_count,
            positive,
        };
        ensure!(
            buckets.count() == histogram.sample_count,
            "the buckets hold {} samples, the histogram {}: not a native histogram",
            buckets.count(),
            histogram.sample_count
        );
        Ok(buckets)
    }

    /// The samples recorded after `before`, an earlier scrape of the same histogram, at the coarser schema of the two.
    ///
    /// # Errors
    ///
    /// When a bucket holds fewer samples than in `before`, as when the process restarted in between and its histograms
    /// started empty.
    pub fn since(&self, before: &Self) -> anyhow::Result<Self> {
        let schema = self.common(before);
        let (mut after, before) = (self.at(schema)?, before.at(schema)?);
        for (key, count) in before.positive {
            let bucket = after.positive.entry(key).or_default();
            *bucket = bucket
                .checked_sub(count)
                .context("a bucket count went down: the process restarted between the scrapes")?;
        }
        after.positive.retain(|_, count| *count > 0);
        after.zero = after
            .zero
            .checked_sub(before.zero)
            .context("the zero bucket went down: the process restarted between the scrapes")?;
        Ok(after)
    }

    /// Adds the samples of `other`, at the coarser schema of the two.
    ///
    /// # Errors
    ///
    /// When the two schemas are too far apart to rescale.
    pub fn merge(&mut self, other: &Self) -> anyhow::Result<()> {
        let schema = self.common(other);
        let other = other.at(schema)?;
        *self = self.at(schema)?;
        for (key, count) in other.positive {
            *self.positive.entry(key).or_default() += count;
        }
        self.zero += other.zero;
        Ok(())
    }

    /// The schema both fit: the coarser of the two, but a histogram without positive buckets fits any.
    fn common(&self, other: &Self) -> i32 {
        match (self.positive.is_empty(), other.positive.is_empty()) {
            (true, _) => other.schema,
            (false, true) => self.schema,
            (false, false) => self.schema.min(other.schema),
        }
    }

    /// The same counts in buckets of `schema`, no finer than this one's: a bucket `k` goes to `⌈k / 2^shift⌉`.
    fn at(&self, schema: i32) -> anyhow::Result<Self> {
        let shift = self.schema - schema;
        ensure!(
            self.positive.is_empty() || (0..31).contains(&shift),
            "cannot rescale schema {} to {schema}",
            self.schema
        );
        let mut positive = BTreeMap::new();
        for (&key, &count) in &self.positive {
            let coarse = (i64::from(key) + (1 << shift) - 1) >> shift;
            *positive
                .entry(i32::try_from(coarse).context("a bucket key overflows")?)
                .or_default() += count;
        }
        Ok(Self {
            schema,
            zero: self.zero,
            positive,
        })
    }

    /// How many samples.
    #[must_use]
    pub fn count(&self) -> u64 {
        self.zero + self.positive.values().sum::<u64>()
    }

    /// The upper bound of the bucket that holds the `q` quantile, in seconds: a value the quantile does not exceed.
    /// `None` without samples.
    #[must_use]
    pub fn quantile(&self, q: f64) -> Option<Duration> {
        let total = self.count();
        if total == 0 {
            return None;
        }
        // The rank of the quantile's sample, from 1; float to integer by `ceil` on purpose, below 2^53.
        #[expect(
            clippy::cast_precision_loss,
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "sample counts stay far below 2^53, and q is in [0, 1]"
        )]
        let rank = ((q * total as f64).ceil() as u64).max(1);
        if rank <= self.zero {
            return Some(Duration::ZERO);
        }
        let mut seen = self.zero;
        for (&key, &count) in &self.positive {
            seen += count;
            if seen >= rank {
                let exponent = f64::from(key) * (-f64::from(self.schema)).exp2();
                return Some(Duration::from_secs_f64(exponent.exp2()));
            }
        }
        None
    }
}

/// What [`families`] and [`Buckets::parse`] read of a `MetricFamily`.
#[derive(Clone, PartialEq, prost::Message)]
struct Family {
    #[prost(string, tag = "1")]
    name: String,
    #[prost(message, repeated, tag = "4")]
    metric: Vec<Series>,
}

/// A `Metric`: its labels and its histogram.
#[derive(Clone, PartialEq, prost::Message)]
struct Series {
    #[prost(message, repeated, tag = "1")]
    label: Vec<LabelPair>,
    #[prost(message, optional, tag = "7")]
    histogram: Option<Histogram>,
}

/// A `LabelPair`.
#[derive(Clone, PartialEq, prost::Message)]
struct LabelPair {
    #[prost(string, tag = "1")]
    name: String,
    #[prost(string, tag = "2")]
    value: String,
}

/// A native `Histogram`'s count, schema, zero bucket and positive buckets; no duration is negative.
#[derive(Clone, PartialEq, prost::Message)]
struct Histogram {
    #[prost(uint64, tag = "1")]
    sample_count: u64,
    #[prost(sint32, tag = "5")]
    schema: i32,
    #[prost(uint64, tag = "7")]
    zero_count: u64,
    #[prost(message, repeated, tag = "12")]
    positive_span: Vec<Span>,
    #[prost(sint64, repeated, tag = "13")]
    positive_delta: Vec<i64>,
}

/// A `BucketSpan`: `length` buckets in a row, `offset` keys after the previous span, or after 0 for the first.
#[derive(Clone, PartialEq, prost::Message)]
struct Span {
    #[prost(sint32, tag = "1")]
    offset: i32,
    #[prost(uint32, tag = "2")]
    length: u32,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exposition(name: &str, histogram: Histogram) -> Vec<u8> {
        labelled(name, vec![("", histogram)])
    }

    /// An exposition with a family `other`, then the family `name` of one series per `(path, histogram)`, labelled
    /// `path` when it is not empty.
    fn labelled(name: &str, series: Vec<(&str, Histogram)>) -> Vec<u8> {
        let mut bytes = Vec::new();
        Family {
            name: "other".into(),
            metric: vec![Series::default()],
        }
        .encode_length_delimited(&mut bytes)
        .unwrap();
        Family {
            name: name.into(),
            metric: series
                .into_iter()
                .map(|(path, histogram)| Series {
                    label: Vec::from_iter((!path.is_empty()).then(|| LabelPair {
                        name: "path".into(),
                        value: path.into(),
                    })),
                    histogram: Some(histogram),
                })
                .collect(),
        }
        .encode_length_delimited(&mut bytes)
        .unwrap();
        bytes
    }

    /// A histogram of schema 0 with `count` samples in bucket `key`.
    fn one_bucket(key: i32, count: u64) -> Histogram {
        Histogram {
            sample_count: count,
            positive_span: vec![Span {
                offset: key,
                length: 1,
            }],
            positive_delta: vec![i64::try_from(count).unwrap()],
            ..Histogram::default()
        }
    }

    fn buckets(schema: i32, zero: u64, positive: &[(i32, u64)]) -> Buckets {
        Buckets {
            schema,
            zero,
            positive: positive.iter().copied().collect(),
        }
    }

    #[test]
    fn gauges_are_read_by_exact_name() {
        let text = "# HELP a_total x\na_total_more 9\na_total 20000000\nb{x=\"y\"} 3\n";
        assert_eq!(gauge(text, "a_total"), Some(20_000_000.0));
        assert_eq!(gauge(text, "b"), None);
        assert_eq!(gauge(text, "c"), None);
    }

    #[test]
    fn spans_and_deltas_become_bucket_counts() {
        let bytes = exposition(
            "h",
            Histogram {
                sample_count: 15,
                schema: 3,
                zero_count: 2,
                // Keys -5 and -4, then 0: the second span's offset counts from -3.
                positive_span: vec![
                    Span {
                        offset: -5,
                        length: 2,
                    },
                    Span {
                        offset: 3,
                        length: 1,
                    },
                ],
                positive_delta: vec![4, -1, 3],
            },
        );
        assert_eq!(
            Buckets::parse(&bytes, "h", None).unwrap(),
            buckets(3, 2, &[(-5, 4), (-4, 3), (0, 6)])
        );
        assert_eq!(
            Buckets::parse(&bytes, "absent", None).unwrap(),
            Buckets::default()
        );
        assert!(Buckets::parse(&[0xff], "h", None).is_err());
        assert_eq!(families(&bytes).unwrap(), ["other", "h"]);
        assert!(families(&[0xff]).is_err());
    }

    #[test]
    fn the_series_with_the_label_are_summed() {
        let bytes = labelled(
            "h",
            vec![
                ("nri", one_bucket(-3, 2)),
                ("image_id", one_bucket(-1, 1)),
                ("nri", one_bucket(-1, 4)),
            ],
        );
        assert_eq!(
            Buckets::parse(&bytes, "h", Some(("path", "nri"))).unwrap(),
            buckets(0, 0, &[(-3, 2), (-1, 4)])
        );
        assert_eq!(
            Buckets::parse(&bytes, "h", None).unwrap(),
            buckets(0, 0, &[(-3, 2), (-1, 5)])
        );
        assert_eq!(
            Buckets::parse(&bytes, "h", Some(("path", "none"))).unwrap(),
            Buckets::default()
        );
    }

    #[test]
    fn a_classic_histogram_is_refused() {
        let classic = Histogram {
            sample_count: 3,
            ..Histogram::default()
        };
        assert!(Buckets::parse(&exposition("h", classic), "h", None).is_err());
    }

    #[test]
    fn deltas_shorter_than_spans_or_negative_counts_are_refused() {
        let short = Histogram {
            positive_span: vec![Span {
                offset: 0,
                length: 2,
            }],
            positive_delta: vec![1],
            ..Histogram::default()
        };
        assert!(Buckets::parse(&exposition("h", short), "h", None).is_err());
        let negative = Histogram {
            positive_span: vec![Span {
                offset: 0,
                length: 1,
            }],
            positive_delta: vec![-1],
            ..Histogram::default()
        };
        assert!(Buckets::parse(&exposition("h", negative), "h", None).is_err());
    }

    #[test]
    fn a_later_scrape_less_an_earlier_one_is_what_came_between() {
        let before = buckets(3, 1, &[(1, 5), (2, 1)]);
        let after = buckets(3, 3, &[(1, 5), (2, 4), (7, 2)]);
        assert_eq!(
            after.since(&before).unwrap(),
            buckets(3, 2, &[(2, 3), (7, 2)])
        );
        assert!(before.since(&after).is_err());
        assert!(buckets(3, 1, &[]).since(&buckets(3, 3, &[])).is_err());
        // A bucket of the earlier scrape that the later one lacks: the process restarted.
        assert!(
            buckets(3, 0, &[(2, 1)])
                .since(&buckets(3, 0, &[(1, 1)]))
                .is_err()
        );
        // An empty earlier scrape, of any schema, takes nothing away.
        assert_eq!(after.since(&Buckets::default()).unwrap(), after);
    }

    #[test]
    fn merged_histograms_add_up_at_the_coarser_schema() {
        let mut sum = Buckets::default();
        sum.merge(&buckets(3, 1, &[(1, 1), (2, 1)])).unwrap();
        assert_eq!(sum, buckets(3, 1, &[(1, 1), (2, 1)]));
        sum.merge(&buckets(2, 2, &[(1, 3)])).unwrap();
        assert_eq!(sum, buckets(2, 3, &[(1, 5)]));
        assert!(sum.merge(&buckets(40, 0, &[(1, 1)])).is_err());
    }

    #[test]
    fn a_coarser_later_schema_merges_buckets_by_their_ceiling() {
        // At schema 3, keys -3 and -2 are in key -1 of schema 2, and keys 1 and 2 in key 1.
        let before = buckets(3, 0, &[(-3, 1), (-2, 1), (1, 1), (2, 1)]);
        let after = buckets(2, 0, &[(-1, 3), (1, 2), (2, 1)]);
        assert_eq!(
            after.since(&before).unwrap(),
            buckets(2, 0, &[(-1, 1), (2, 1)])
        );
        assert!(
            buckets(3, 0, &[(1, 1)])
                .since(&buckets(40, 0, &[(1, 1)]))
                .is_err()
        );
    }

    #[test]
    fn the_quantile_is_its_bucket_upper_bound() {
        assert_eq!(Buckets::default().quantile(0.99), None);
        // Schema 0: key k's bucket ends at 2^k seconds.
        let latencies = buckets(0, 1, &[(-10, 97), (-9, 1), (-3, 1)]);
        assert_eq!(latencies.count(), 100);
        assert_eq!(latencies.quantile(0.01), Some(Duration::ZERO));
        assert_eq!(
            latencies.quantile(0.5),
            Some(Duration::from_secs_f64(2f64.powi(-10)))
        );
        assert_eq!(
            latencies.quantile(0.99),
            Some(Duration::from_secs_f64(2f64.powi(-9)))
        );
        assert_eq!(latencies.quantile(1.0), Some(Duration::from_millis(125)));
        // Schema 1: key 3 ends at 2^1.5 seconds.
        let fine = buckets(1, 0, &[(3, 1)]);
        assert_eq!(
            fine.quantile(0.99),
            Some(Duration::from_secs_f64(2f64.powf(1.5)))
        );
    }
}
