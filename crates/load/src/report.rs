// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The outcome of a load run: what was measured, against D33's targets.

use std::fmt::Write as _;
use std::time::Duration;

use crate::{Scenario, Targets, Wave};

/// What a run measured. A `None` was not measured: the run never got that far, or the value never came.
#[derive(Clone, Debug, Default)]
pub struct Measured {
    /// The reflectors' largest peak resident set, `VmHWM` of `/proc/<pid>/status` before each stop, in bytes.
    pub peak_rss: Option<u64>,
    /// The largest resident set at the end of the steady phase, `VmRSS`, in bytes.
    pub steady_rss: Option<u64>,
    /// The largest p99 of `speculaire_reflector_lookup_seconds` over the steady phase: its bucket's upper bound.
    pub lookup_p99: Option<Duration>,
    /// The lookups the reflectors answered per second over the steady phase.
    pub lookups_per_second: Option<f64>,
    /// The deltas the agents sent per second over the steady phase.
    pub deltas_per_second: Option<f64>,
    /// Lookups that failed over the steady phase, at the agents.
    pub failed_lookups: Option<u64>,
    /// Answers out of zone order over the whole run: a holder of another zone before one of the asker's, or under
    /// `zones = "only"` at all (D221).
    pub misordered: Option<u64>,
    /// From the first agent's start to the reflectors holding every agent's digests.
    pub first_fill: Option<Duration>,
    /// From each restart of the reflector to it holding every agent's digests again, `None` when it never did; a
    /// second restart when the first missed its target (D274). With one reflector only.
    pub resync: Vec<Option<Duration>>,
    /// What the prewarm wave did, with [`Scenario::prewarm`].
    pub wave: Option<Wave>,
}

/// A run's scenario, targets and measures; the targets missed are what fails it.
#[derive(Clone, Debug)]
pub struct Report {
    /// The load applied.
    pub scenario: Scenario,
    /// What it must meet.
    pub targets: Targets,
    /// What came out.
    pub measured: Measured,
    /// The CPUs this machine has, which the reflectors and the agents share.
    pub cpus: usize,
}

/// How a measure fares against its target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict {
    Met,
    Missed,
    /// Missed once, then met on a second try: a warning, not a failure (D274).
    Retried,
    /// A goal, reported and never failing (D33).
    Goal(bool),
}

/// The share of the scenario's rates the run must reach for its other measures to hold.
const RATE_FLOOR: f64 = 0.95;

impl Report {
    /// Whether every target was met; goals do not count.
    #[must_use]
    pub fn passed(&self) -> bool {
        self.rows().iter().all(|row| row.verdict != Verdict::Missed)
    }

    fn rows(&self) -> Vec<Row> {
        let (scenario, targets, measured) = (&self.scenario, &self.targets, &self.measured);
        let mib = |bytes: Option<u64>| bytes.map(|b| format!("{} MiB", b >> 20));
        let duration = |d: Option<Duration>| d.map(|d| format!("{d:.1?}"));
        let rate = |r: Option<f64>| r.map(|r| format!("{r:.0}/s"));
        let at_most = |value: Option<Duration>, target: Duration| {
            verdict(value.is_some_and(|value| value <= target))
        };
        let floor = |value: Option<f64>, target: u32| {
            verdict(value.is_some_and(|value| value >= f64::from(target) * RATE_FLOOR))
        };
        let mut rows = vec![
            Row {
                measure: "Reflector peak RSS",
                value: mib(measured.peak_rss),
                target: format!("≤ {} MiB", targets.rss >> 20),
                verdict: verdict(measured.peak_rss.is_some_and(|rss| rss <= targets.rss)),
            },
            Row {
                measure: "Reflector peak RSS, goal",
                value: mib(measured.peak_rss),
                target: format!("≤ {} MiB", targets.rss_goal >> 20),
                verdict: Verdict::Goal(
                    measured.peak_rss.is_some_and(|rss| rss <= targets.rss_goal),
                ),
            },
            Row {
                measure: "Lookup p99, server side",
                value: duration(measured.lookup_p99),
                target: format!("≤ {:?}", targets.lookup_p99),
                verdict: at_most(measured.lookup_p99, targets.lookup_p99),
            },
            Row {
                measure: "Lookups answered",
                value: rate(measured.lookups_per_second),
                target: format!("≥ {:.0}/s", f64::from(scenario.lookups) * RATE_FLOOR),
                verdict: floor(measured.lookups_per_second, scenario.lookups),
            },
            Row {
                measure: "Deltas sent",
                value: rate(measured.deltas_per_second),
                target: format!("≥ {:.0}/s", f64::from(scenario.deltas) * RATE_FLOOR),
                verdict: floor(measured.deltas_per_second, scenario.deltas),
            },
            Row {
                measure: "Lookup answers out of zone order",
                value: measured.misordered.map(|n| n.to_string()),
                target: "0".to_owned(),
                verdict: verdict(measured.misordered == Some(0)),
            },
        ];
        if scenario.prewarm {
            rows.extend(wave_rows(measured.wave.as_ref()));
        } else {
            let resyncs = measured
                .resync
                .iter()
                .map(|&r| duration(r).unwrap_or_else(|| "not resynced".to_owned()));
            rows.push(Row {
                measure: "Resync after a reflector restart",
                value: (!measured.resync.is_empty())
                    .then(|| resyncs.collect::<Vec<_>>().join(", then ")),
                target: format!("≤ {:?}", targets.resync),
                verdict: resynced(&measured.resync, targets.resync),
            });
        }
        rows
    }

    /// The report as Markdown, for a terminal or a workflow's job summary.
    #[must_use]
    pub fn markdown(&self) -> String {
        let s = &self.scenario;
        let title = if s.prewarm {
            "two reflectors and a prewarm wave (D33, D193)"
        } else {
            "one reflector (D33)"
        };
        let mut out = format!(
            "## Load: {title}\n\n{} agents × {} blobs from {} digests, {} lookups/s and {} deltas/s for \
             {:?} after {:?} of warm-up, on {} CPUs. Agents in {} zones, lookups `{:?}`.\n\n\
             | Measure | Value | Target | Result |\n|---|---|---|---|\n",
            s.agents,
            s.blobs,
            s.pool,
            s.lookups,
            s.deltas,
            s.steady,
            s.warmup,
            self.cpus,
            s.zones,
            s.lookup_zones
        );
        for row in self.rows() {
            let result = match row.verdict {
                Verdict::Met => "met",
                Verdict::Missed => "**missed**",
                Verdict::Retried => "**warning**: met on a second restart",
                Verdict::Goal(true) => "goal met",
                Verdict::Goal(false) => "goal missed (reported only)",
            };
            let value = row.value.as_deref().unwrap_or("not measured");
            let _ = writeln!(
                out,
                "| {} | {value} | {} | {result} |",
                row.measure, row.target
            );
        }
        let m = &self.measured;
        let _ = write!(
            out,
            "\nAlso: RSS {} at the end of the steady phase; {} lookups failed at the agents; the first fill took {}.{}\n\n{}\n",
            m.steady_rss
                .map_or("not measured".into(), |b| format!("{} MiB", b >> 20)),
            m.failed_lookups
                .map_or("not measured".into(), |n| n.to_string()),
            m.first_fill
                .map_or("not measured".into(), |d| format!("{d:.1?}")),
            m.wave.as_ref().map_or(String::new(), |wave| format!(
                " The wave took {:.1?}, in rounds of {:?} by reflector and zone.",
                wave.took, wave.rounds
            )),
            if self.passed() {
                "**Every target met.**"
            } else {
                "**A target was missed.**"
            }
        );
        out
    }
}

/// One line of the report's table.
struct Row {
    measure: &'static str,
    value: Option<String>,
    target: String,
    verdict: Verdict,
}

/// The rows of a prewarm wave: D185's rules, from what the agents received.
fn wave_rows(wave: Option<&Wave>) -> [Row; 3] {
    [
        Row {
            measure: "Prewarm seeds, the same on each reflector",
            value: wave.map(|w| if w.seeds_agree { "yes" } else { "no" }.to_owned()),
            target: "D181's 2 by rank".to_owned(),
            verdict: verdict(wave.is_some_and(|w| w.seeds_agree)),
        },
        Row {
            measure: "Agents sent one Prewarm by each reflector",
            value: wave.map(|w| w.once_each.to_string()),
            target: wave.map_or("every agent".to_owned(), |w| w.agents.to_string()),
            verdict: verdict(wave.is_some_and(|w| w.once_each == w.agents)),
        },
        Row {
            measure: "Largest round per agent sent before",
            value: wave.map(|w| {
                w.fanout
                    .map_or("no round after the seeds".to_owned(), |f| format!("{f:.2}"))
            }),
            target: "≤ 4".to_owned(),
            verdict: verdict(wave.is_some_and(|w| w.fanout.is_none_or(|f| f <= 4.0))),
        },
    ]
}

/// How the resyncs fare against `target`: met by the first, or by the second after a miss, which only warns (D274).
fn resynced(resyncs: &[Option<Duration>], target: Duration) -> Verdict {
    let met = |resync: &Option<Duration>| resync.is_some_and(|r| r <= target);
    match resyncs {
        [first, ..] if met(first) => Verdict::Met,
        [_, second] if met(second) => Verdict::Retried,
        _ => Verdict::Missed,
    }
}

/// Whether the reflector restarts again after `resyncs`: until one meets `target`, twice at most (D274).
pub(crate) fn again(resyncs: &[Option<Duration>], target: Duration) -> bool {
    resyncs.len() < 2 && resynced(resyncs, target) == Verdict::Missed
}

fn verdict(met: bool) -> Verdict {
    if met { Verdict::Met } else { Verdict::Missed }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(measured: Measured) -> Report {
        Report {
            scenario: Scenario::D33,
            targets: Targets::D33,
            measured,
            cpus: 4,
        }
    }

    fn meeting() -> Measured {
        Measured {
            peak_rss: Some(512 << 20),
            steady_rss: Some(500 << 20),
            lookup_p99: Some(Duration::from_micros(500)),
            lookups_per_second: Some(4750.0),
            deltas_per_second: Some(950.0),
            failed_lookups: Some(0),
            misordered: Some(0),
            first_fill: Some(Duration::from_secs(12)),
            resync: vec![Some(Duration::from_secs(60))],
            wave: None,
        }
    }

    #[test]
    fn targets_met_at_their_bounds_pass_and_goals_never_fail() {
        let report = report(meeting());
        assert!(report.passed());
        let markdown = report.markdown();
        assert!(
            markdown.contains("| Reflector peak RSS | 512 MiB | ≤ 1024 MiB | met |"),
            "{markdown}"
        );
        assert!(
            markdown.contains("goal missed (reported only)"),
            "{markdown}"
        );
        assert!(markdown.contains("**Every target met.**"), "{markdown}");
        assert!(
            markdown.contains("on 4 CPUs. Agents in 0 zones, lookups `Prefer`."),
            "{markdown}"
        );
    }

    #[test]
    fn each_target_missed_fails_the_run() {
        let misses: [fn(&mut Measured); 9] = [
            |m| m.misordered = Some(1),
            |m| m.misordered = None,
            |m| m.peak_rss = Some((1 << 30) + 1),
            |m| m.lookup_p99 = Some(Duration::from_micros(501)),
            |m| m.resync = vec![],
            |m| m.resync = vec![Some(Duration::from_millis(60_001))],
            |m| m.resync = vec![Some(Duration::from_millis(60_001)), None],
            |m| m.lookups_per_second = Some(4749.0),
            |m| m.deltas_per_second = None,
        ];
        for miss in misses {
            let mut measured = meeting();
            miss(&mut measured);
            let report = report(measured);
            assert!(!report.passed(), "{measured:?}", measured = report.measured);
            let markdown = report.markdown();
            assert!(markdown.contains("**missed**"), "{markdown}");
            assert!(markdown.contains("**A target was missed.**"), "{markdown}");
        }
    }

    #[test]
    fn a_missed_resync_restarts_once_more_and_fails_only_when_both_miss() {
        let target = Duration::from_mins(1);
        let (met, missed) = (Some(target), Some(target + Duration::from_millis(1)));
        let cases = [
            (vec![], Verdict::Missed, true),
            (vec![met], Verdict::Met, false),
            (vec![missed], Verdict::Missed, true),
            (vec![None], Verdict::Missed, true),
            (vec![missed, met], Verdict::Retried, false),
            (vec![None, met], Verdict::Retried, false),
            (vec![missed, missed], Verdict::Missed, false),
            (vec![missed, None], Verdict::Missed, false),
        ];
        for (resyncs, verdict, again) in cases {
            assert_eq!(resynced(&resyncs, target), verdict, "{resyncs:?}");
            assert_eq!(super::again(&resyncs, target), again, "{resyncs:?}");
        }
    }

    #[test]
    fn a_resync_met_on_the_second_restart_passes_with_a_warning() {
        let mut measured = meeting();
        measured.resync = vec![
            Some(Duration::from_millis(63_400)),
            Some(Duration::from_millis(45_700)),
        ];
        let retried = report(measured);
        assert!(retried.passed());
        let markdown = retried.markdown();
        assert!(
            markdown.contains(
                "| Resync after a reflector restart | 63.4s, then 45.7s | ≤ 60s | **warning**: met on a second restart |"
            ),
            "{markdown}"
        );
        measured = meeting();
        measured.resync = vec![Some(Duration::from_millis(64_700)), None];
        let markdown = report(measured).markdown();
        assert!(
            markdown.contains("| 64.7s, then not resynced | ≤ 60s | **missed** |"),
            "{markdown}"
        );
    }

    #[test]
    fn the_goal_is_reported_when_met() {
        let mut measured = meeting();
        measured.peak_rss = Some(384 << 20);
        assert!(report(measured).markdown().contains("| goal met |"));
        let empty = report(Measured::default()).markdown();
        assert!(
            empty.contains("| Resync after a reflector restart | not measured |"),
            "{empty}"
        );
        assert!(empty.contains("RSS not measured"), "{empty}");
    }
}
