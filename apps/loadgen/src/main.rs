// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `speculaire-loadgen`: D33's load scenario against one reflector or two with a prewarm wave (D193), and D116's pulls from a peer, through
//! `speculaire-load` (D62, D104).

// D46, D217: on musl, plain mimalloc replaces musl's allocator.
#[cfg(target_env = "musl")]
#[global_allocator]
static ALLOC: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::ffi::OsString;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Args, Parser, Subcommand};
use speculaire_load::{Pulls, Scenario, Settings, Targets};
use speculaire_reflect::Zones;

/// Run D33's load against one reflector, or two with `--prewarm`, print the report as Markdown, and exit 1 when a target is missed. Every
/// option defaults to D33's value; Linux only.
#[derive(Parser)]
#[command(
    version,
    args_conflicts_with_subcommands = true,
    subcommand_negates_reqs = true
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
    #[command(flatten)]
    load: Load,
}

#[derive(Subcommand)]
enum Command {
    /// Pull a random blob from a peer through a second agent's mirror, again and again, and print the times to the
    /// first and the last byte as Markdown: the run `just profile peer` profiles (D116). Linux only.
    Peer {
        /// The blob's size, in MiB.
        #[arg(long, default_value_t = 64)]
        size_mib: usize,
        /// How many times it is pulled.
        #[arg(long, default_value_t = 20)]
        pulls: usize,
        /// Each agent's command, `agent --config <file>` appended: the `speculaire` binary, or a wrapper and it.
        #[arg(last = true, required = true)]
        agent: Vec<OsString>,
    },
}

#[derive(Args)]
struct Load {
    /// Simulated agents.
    #[arg(long)]
    agents: Option<usize>,
    /// Digests each agent announces.
    #[arg(long)]
    blobs: Option<usize>,
    /// Digests the agents draw theirs from.
    #[arg(long)]
    pool: Option<usize>,
    /// Lookups a second.
    #[arg(long)]
    lookups: Option<u32>,
    /// Deltas a second, each a digest added or removed.
    #[arg(long)]
    deltas: Option<u32>,
    /// Time over which the agents connect, in seconds (D138).
    #[arg(long, value_parser = speculaire_time::duration::parse)]
    join: Option<Duration>,
    /// Load before the measures, in seconds.
    #[arg(long, value_parser = speculaire_time::duration::parse)]
    warmup: Option<Duration>,
    /// Load over which the measures are taken, in seconds.
    #[arg(long, value_parser = speculaire_time::duration::parse)]
    steady: Option<Duration>,
    /// Seed of every random choice.
    #[arg(long)]
    seed: Option<u64>,
    /// Run two reflectors, and a prewarm wave of one image over the steady phase (D193).
    #[arg(long)]
    prewarm: bool,
    /// Zones the agents sit in, agent `i` in zone `i mod N`; 0: none (D196).
    #[arg(long)]
    zones: Option<u16>,
    /// Have the reflectors answer holders of the asker's zone alone, `[peer]` `zones = "only"` (D221).
    #[arg(long)]
    zones_only: bool,
    /// Target of the reflector's peak RSS, in MiB.
    #[arg(long)]
    rss_mib: Option<u64>,
    /// Target of the server-side lookup p99, in seconds.
    #[arg(long, value_parser = speculaire_time::duration::parse)]
    lookup_p99: Option<Duration>,
    /// Target of the resync after a reflector restart, in seconds.
    #[arg(long, value_parser = speculaire_time::duration::parse)]
    resync: Option<Duration>,
    /// Report the measures, and exit 0 even when a target is missed: for runs under Valgrind.
    #[arg(long)]
    measure_only: bool,
    /// The reflector's command, `agent --config <file>` appended: the `speculaire` binary, or a wrapper and it.
    #[arg(last = true, required = true)]
    reflector: Vec<OsString>,
}

#[tokio::main]
async fn main() -> anyhow::Result<ExitCode> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "warn,speculaire_load=info".into()),
        )
        .init();
    let cli = Cli::parse();
    if let Some(Command::Peer {
        size_mib,
        pulls,
        agent,
    }) = cli.command
    {
        let pulls = Pulls {
            size: size_mib << 20,
            count: pulls,
            agent,
        };
        print!("{}", speculaire_load::pull(&pulls).await?.markdown());
        return Ok(ExitCode::SUCCESS);
    }
    let cli = cli.load;
    let (d33, targets) = (Scenario::D33, Targets::D33);
    let settings = Settings {
        scenario: Scenario {
            agents: cli.agents.unwrap_or(d33.agents),
            blobs: cli.blobs.unwrap_or(d33.blobs),
            pool: cli.pool.unwrap_or(d33.pool),
            lookups: cli.lookups.unwrap_or(d33.lookups),
            deltas: cli.deltas.unwrap_or(d33.deltas),
            join: cli.join.unwrap_or(d33.join),
            warmup: cli.warmup.unwrap_or(d33.warmup),
            steady: cli.steady.unwrap_or(d33.steady),
            seed: cli.seed.unwrap_or(d33.seed),
            prewarm: cli.prewarm,
            zones: cli.zones.unwrap_or(d33.zones),
            lookup_zones: if cli.zones_only {
                Zones::Only
            } else {
                d33.lookup_zones
            },
        },
        targets: Targets {
            rss: cli.rss_mib.map_or(targets.rss, |mib| mib << 20),
            lookup_p99: cli.lookup_p99.unwrap_or(targets.lookup_p99),
            resync: cli.resync.unwrap_or(targets.resync),
            ..targets
        },
        reflector: cli.reflector,
    };
    let report = speculaire_load::run(&settings).await?;
    print!("{}", report.markdown());
    Ok(if report.passed() || cli.measure_only {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}
