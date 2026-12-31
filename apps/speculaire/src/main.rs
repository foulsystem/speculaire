// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `speculaire`: the agent and its admin commands (ARCHITECTURE.md § Layout).

// D46, D217: on musl, plain mimalloc replaces musl's allocator.
#[cfg(target_env = "musl")]
#[global_allocator]
static ALLOC: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::SystemTime;

use anyhow::Context as _;
use clap::{Parser, Subcommand, ValueEnum};
use speculaire_agent::node::Node;
use speculaire_agent::{config, trust};
use speculaire_runtime::detect::{self, Runtime, Sockets};
use speculaire_runtime::wiring::{Problem, Report};
use speculaire_verify::Policies;

/// P2P image mirror and supply-chain gate for containerd and CRI-O.
#[derive(Parser)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the agent until SIGTERM; SIGHUP reloads the config.
    Agent {
        /// The config file.
        #[arg(long, default_value = config::DEFAULT_PATH)]
        config: PathBuf,
    },
    /// Print the version and the platform this binary was built for.
    Version,
    /// Check a config file and this node's runtime config, without starting the agent: exit 0 when all is as
    /// `configure` leaves it, 1 otherwise, naming each file.
    ///
    /// It checks the file itself, the policy file and the pinned trust root it names, and that the runtime goes through
    /// the mirror: containerd's `hosts.toml` files, or CRI-O's drop-in.
    CheckConfig {
        /// The config file.
        #[arg(default_value = config::DEFAULT_PATH)]
        path: PathBuf,
        /// Check the files alone, not this node: for CI, a chart's tests or a repository of manifests.
        #[arg(long, conflicts_with = "runtime")]
        no_node: bool,
        #[command(flatten)]
        runtime: RuntimeArg,
    },
    /// Make the runtime pull through the mirror: create the mirror's certificates and edit the runtime's registry
    /// config. Running it again changes nothing.
    Configure {
        /// The config file.
        #[arg(long, default_value = config::DEFAULT_PATH)]
        config: PathBuf,
        #[command(flatten)]
        runtime: RuntimeArg,
    },
    /// Take the mirror out of the runtime's registry config, then delete the certificates.
    ///
    /// It stops while the runtime's NRI config requires the speculaire plugin, which would block every container
    /// once the agent is gone.
    Unconfigure {
        /// The config file.
        #[arg(long, default_value = config::DEFAULT_PATH)]
        config: PathBuf,
        #[command(flatten)]
        runtime: RuntimeArg,
        /// Go on although the runtime requires the plugin.
        #[arg(long)]
        force: bool,
    },
    /// Verify one image as the agent would, asking upstream for its artifacts, and print the verdict, then each
    /// policy, authority, attestation and SBOM check with its result and reason: exit 0 when the image is allowed, 1
    /// when not, 2 when it cannot be verified as asked (D156).
    Verify {
        /// The config file.
        #[arg(long, default_value = config::DEFAULT_PATH)]
        config: PathBuf,
        #[command(flatten)]
        runtime: RuntimeArg,
        /// Print the same content as one JSON object.
        #[arg(long)]
        json: bool,
        /// The image, by digest: `<name>@sha256:<hex>`.
        image: String,
    },
    /// Do nothing until SIGTERM: the main container of the chart's uninstall hook, whose init container runs
    /// `unconfigure` (D212).
    #[command(hide = true)]
    Sleep,
    /// Wait until every pod of each `DaemonSet` named, in this pod's namespace, is ready, as the pod's service account;
    /// exit 1 at the first init container failed, naming its node and message, or at the timeout (D212).
    #[command(hide = true)]
    WaitDaemonset {
        /// The `DaemonSet`s.
        #[arg(required = true)]
        names: Vec<String>,
        /// Seconds to wait.
        #[arg(long, default_value_t = 240)]
        timeout: u64,
    },
}

/// Which runtime the node runs, when the command may not ask its sockets.
#[derive(clap::Args)]
struct RuntimeArg {
    /// The runtime, instead of the one whose socket accepts a connection (for image builds).
    #[arg(long, value_enum)]
    runtime: Option<RuntimeName>,
}

#[derive(Clone, Copy, ValueEnum)]
enum RuntimeName {
    Containerd,
    #[value(name = "cri-o")]
    CriO,
}

impl RuntimeArg {
    /// The runtime named, or the one whose socket answers (D64).
    fn resolve(&self, sockets: &Sockets) -> anyhow::Result<Runtime> {
        match self.runtime {
            Some(RuntimeName::Containerd) => Ok(Runtime::Containerd),
            Some(RuntimeName::CriO) => Ok(Runtime::CriO),
            None => Ok(detect::detect(sockets)?),
        }
    }
}

fn main() -> ExitCode {
    #[cfg(target_os = "linux")]
    huge_pages_off();
    let command = Cli::parse().command;
    // `verify` exits 1 on an image not allowed, so it cannot on its own errors.
    let failure = if matches!(command, Command::Verify { .. }) {
        ExitCode::from(2)
    } else {
        ExitCode::FAILURE
    };
    match run(command) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err:#}");
            failure
        }
    }
}

/// D203, D311: no transparent huge pages under the heap, unless `MIMALLOC_ALLOW_THP` is set, in any case, as mimalloc reads
/// it: then mimalloc, which read it before `main`, does as it says. `PR_SET_THP_DISABLE` is the process's, and holds for
/// the later faults of what was mapped before it; a kernel without it (before 3.15) keeps them.
#[cfg(target_os = "linux")]
fn huge_pages_off() {
    let set = std::env::vars_os().any(|(name, _)| name.eq_ignore_ascii_case("MIMALLOC_ALLOW_THP"));
    if !set {
        let _ = rustix::thread::disable_transparent_huge_pages(true);
    }
}

fn run(command: Command) -> anyhow::Result<ExitCode> {
    match command {
        Command::Agent { config } => speculaire_agent::run(&config)?,
        Command::Version => writeln!(std::io::stdout().lock(), "{}", version())?,
        Command::CheckConfig {
            path,
            no_node,
            runtime,
        } => check_config(&path, no_node, &runtime)?,
        Command::Configure { config, runtime } => {
            let node = node(&config)?;
            let runtime = runtime.resolve(&node.sockets)?;
            let report = node
                .on(runtime)
                .wiring()
                .configure(&node.target, SystemTime::now())?;
            print_report(
                &mut std::io::stdout().lock(),
                &mut std::io::stderr().lock(),
                &report,
            )?;
        }
        Command::Unconfigure {
            config,
            runtime,
            force,
        } => {
            let node = node(&config)?;
            let runtime = runtime.resolve(&node.sockets)?;
            let on = node.on(runtime);
            let report = on.unconfigure(&node.target, force)?;
            print_report(
                &mut std::io::stdout().lock(),
                &mut std::io::stderr().lock(),
                &report,
            )?;
        }
        Command::Sleep => speculaire_agent::hook::sleep()?,
        Command::WaitDaemonset { names, timeout } => speculaire_agent::hook::wait_daemonset(
            &names,
            std::time::Duration::from_secs(timeout),
            &mut std::io::stdout().lock(),
        )?,
        Command::Verify {
            config,
            runtime,
            json,
            image,
        } => {
            let (config, _) = config::load(&config)?;
            let node = Node::new(&config);
            let runtime = runtime.resolve(&node.sockets)?;
            let report = speculaire_agent::verify::verify(&config, &node.on(runtime), &image)?;
            let mut out = std::io::stdout().lock();
            if json {
                serde_json::to_writer(&mut out, &report)?;
                writeln!(out)?;
            } else {
                write!(out, "{report}")?;
            }
            if !report.allowed() {
                return Ok(ExitCode::FAILURE);
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// The node the agent's config file names.
fn node(path: &std::path::Path) -> anyhow::Result<Node> {
    Ok(Node::new(&config::load(path)?.0))
}

/// What a run changed on `out`, one file or image per line, and what it left alone on `err`.
fn print_report(
    out: &mut impl Write,
    err: &mut impl Write,
    report: &Report,
) -> std::io::Result<()> {
    for image in &report.unpinned {
        writeln!(out, "unpinned {image}")?;
    }
    for change in &report.changes {
        writeln!(out, "{change}")?;
    }
    for note in &report.notes {
        writeln!(err, "note: {note}")?;
    }
    Ok(())
}

/// Each problem on `err`, and an error that counts them when there are any.
fn verdict(err: &mut impl Write, problems: &[Problem]) -> anyhow::Result<()> {
    for problem in problems {
        writeln!(err, "{problem}")?;
    }
    match problems.len() {
        0 => Ok(()),
        1 => anyhow::bail!("1 problem with the runtime, its config or the mirror's certificates"),
        n => {
            anyhow::bail!("{n} problems with the runtime, its config or the mirror's certificates")
        }
    }
}

/// Exits non-zero, naming each file or socket, when the config, the policy or a pinned trust root is invalid, the config
/// holds a key the agent would ignore (D241), the agent would refuse to start on this node (D86), or the runtime's config
/// is not as `configure` leaves it. Prints how the runtime reads its registry config again (D201). With `no_node`, it
/// stops after the files (D248).
fn check_config(path: &std::path::Path, no_node: bool, runtime: &RuntimeArg) -> anyhow::Result<()> {
    let (config, unknown) = config::load(path)?;
    anyhow::ensure!(
        unknown.is_empty(),
        "invalid config {}: unknown keys: {}",
        path.display(),
        unknown.join(", ")
    );
    Policies::load(config.verify.policy.get())?;
    trust::Source::read(&config.verify)?;
    if no_node {
        return Ok(());
    }
    let node = Node::new(&config);
    let runtime = runtime.resolve(&node.sockets)?;
    let on = node.on(runtime);
    let problems = on
        .check_all(&node.target, config.gate.wait.get(), SystemTime::now())
        .context("cannot check the runtime's config")?;
    // A config that cannot be read is among the problems already: preflight reads it too.
    if let Ok(reload) = on.wiring().reload() {
        writeln!(std::io::stdout().lock(), "reload: {reload}")?;
    }
    verdict(&mut std::io::stderr().lock(), &problems)
}

/// The line `speculaire version` prints: name, version, architecture and OS, then `-musl` for a static build.
fn version() -> String {
    let musl = if cfg!(target_env = "musl") {
        "-musl"
    } else {
        ""
    };
    format!(
        "speculaire {} {}-{}{musl}",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::ARCH,
        std::env::consts::OS,
    )
}

#[cfg(test)]
mod tests {
    use clap::{CommandFactory, Parser as _};
    use speculaire_runtime::detect::{Runtime, Sockets};

    use super::{Cli, Command, node, version};

    #[test]
    fn cli_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn the_runtime_flag_names_the_runtime_without_asking_the_sockets() {
        for (flag, want) in [
            ("containerd", Runtime::Containerd),
            ("cri-o", Runtime::CriO),
        ] {
            let cli = Cli::try_parse_from(["speculaire", "configure", "--runtime", flag]).unwrap();
            let Command::Configure { runtime, .. } = cli.command else {
                panic!("not configure");
            };
            assert_eq!(runtime.resolve(&Sockets::system()).unwrap(), want);
        }
        let cli = Cli::try_parse_from(["speculaire", "unconfigure", "--force"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Unconfigure { force: true, .. }
        ));
        assert!(Cli::try_parse_from(["speculaire", "configure", "--runtime", "docker"]).is_err());
    }

    #[test]
    fn the_node_is_the_one_the_config_file_names_and_a_bad_file_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "[mirror]\naddress = \"127.0.0.2:7490\"\n").unwrap();
        assert_eq!(
            node(&path).unwrap().target.address,
            "127.0.0.2:7490".parse().unwrap()
        );
        std::fs::write(&path, "[mirror]\naddress = \"10.0.0.1:7480\"\n").unwrap();
        assert!(node(&path).is_err());
        assert!(node(&dir.path().join("missing.toml")).is_err());
    }

    #[test]
    fn a_report_prints_unpins_and_changes_on_stdout_and_notes_on_stderr() {
        use speculaire_oci::reference::Reference;
        use speculaire_runtime::files::Change;
        use speculaire_runtime::wiring::Report;
        let report = Report {
            changes: vec![Change::Created("/a".into()), Change::Removed("/b".into())],
            unpinned: vec![Reference::parse_docker_ref("app:1").unwrap()],
            notes: vec!["left /c alone".to_owned()],
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        super::print_report(&mut out, &mut err, &report).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "unpinned docker.io/library/app:1\ncreated /a\nremoved /b\n"
        );
        assert_eq!(String::from_utf8(err).unwrap(), "note: left /c alone\n");
    }

    #[test]
    fn problems_are_printed_and_counted() {
        use speculaire_runtime::wiring::Problem;
        let problem = |path: &str| Problem {
            path: path.into(),
            message: "is wrong".to_owned(),
        };
        let mut err = Vec::new();
        super::verdict(&mut err, &[]).unwrap();
        assert_eq!(err, b"");
        let one = super::verdict(&mut err, &[problem("/x")]).unwrap_err();
        assert!(one.to_string().starts_with("1 problem "), "{one}");
        let two = super::verdict(&mut err, &[problem("/y"), problem("/z")]).unwrap_err();
        assert!(two.to_string().starts_with("2 problems "), "{two}");
        assert_eq!(
            String::from_utf8(err).unwrap(),
            "/x: is wrong\n/y: is wrong\n/z: is wrong\n"
        );
    }

    #[test]
    fn version_names_the_package_and_the_platform() {
        let line = version();
        let prefix = format!(
            "speculaire {} {}-{}",
            env!("CARGO_PKG_VERSION"),
            std::env::consts::ARCH,
            std::env::consts::OS,
        );
        assert!(line.starts_with(&prefix), "{line}");
        assert_eq!(line.ends_with("-musl"), cfg!(target_env = "musl"), "{line}");
    }
}
