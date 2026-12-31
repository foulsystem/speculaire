// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The verdict engine over the recorded fixtures of step 01, offline, with discovery scripted (D20, D151).

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use metrics_exporter_prometheus::PrometheusBuilder;
use speculaire_artifacts::discover::{Error, Reason};
use speculaire_artifacts::follow::{Found, Roots, roots};
use speculaire_artifacts::testing::{FIXTURES, Fixture};
use speculaire_artifacts::{Artifact, Kind, Store};
use speculaire_oci::reference::Digest;
use speculaire_runtime::identity::Identified;
use speculaire_runtime::images::{Image, List, RepoDigest, Update};
use speculaire_verify::engine::{Asked, Asking, Discover, RETRY_FIRST, RETRY_MAX};
use speculaire_verify::{
    Absent, Engine, Held, Key, Lookup, MatchHash, Policies, Signatures, TrustRoot, Verdict,
    Verdicts,
};
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::time::Instant;

/// The workflow that signed every keyless case.
const SAN: &str =
    "https://github.com/spnngl/speculaire/.github/workflows/fixtures.yml@refs/heads/main";
const ISSUER: &str = "https://token.actions.githubusercontent.com";
/// `sbom.max_size`'s default (D12).
const MAX_SIZE: u64 = 64 << 20;

/// A discovery whose answers the test sets, noting when it is asked.
struct Scripted {
    store: Arc<Store>,
    /// Whether a discovery finds the artifacts.
    finds: bool,
    discovered: Mutex<Vec<Instant>>,
    /// A discovery answers once it gets the permit, which a test may hold.
    sources: Semaphore,
    again: Mutex<Vec<Instant>>,
    /// Upstream answers once the test adds a permit.
    upstream: Semaphore,
    /// How many times verification read the store.
    reads: AtomicUsize,
    /// The roots upstream was asked of once more, in order.
    asked_again: Mutex<Vec<Digest>>,
    /// The names each was asked under.
    names_again: Mutex<Vec<String>>,
    /// What the repository of a name gives, recorded in place of what was once it is asked.
    serves: Mutex<HashMap<String, Vec<Artifact>>>,
    /// The names whose repository fails.
    fails: Mutex<HashSet<String>>,
    /// When the pause of each repository that is rate limited ends.
    paused: Mutex<HashMap<String, Instant>>,
    /// The names whose repository does not serve the root.
    absent: Mutex<HashSet<String>>,
    /// The roots the runtime's containers run.
    running: Mutex<HashSet<Digest>>,
    /// The config digest the node holds for every root, none until the test sets one.
    config: Mutex<Option<Digest>>,
    /// How many times the engine read a config digest.
    config_reads: AtomicUsize,
}

impl Scripted {
    fn answer(&self, asked: &Mutex<Vec<Instant>>) -> Result<(), Error> {
        asked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Instant::now());
        if self.finds {
            Ok(())
        } else {
            Err(unreachable())
        }
    }
}

impl Discover for Scripted {
    fn store(&self) -> &Store {
        self.reads.fetch_add(1, Ordering::Relaxed);
        &self.store
    }

    fn discover(&self, _: &Digest, _: &[String]) -> impl Future<Output = Result<(), Error>> + Send {
        let answer = self.answer(&self.discovered);
        async move {
            let _answers = self.sources.acquire().await;
            answer
        }
    }

    fn again(&self, root: &Digest, name: &str) -> impl Future<Output = Result<bool, Error>> + Send {
        self.names_again
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(name.to_owned());
        self.asked_again
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(root.clone());
        let mut answer = self.answer(&self.again);
        if self
            .fails
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(name)
        {
            let paused = self
                .paused
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(name)
                .copied();
            answer = Err(
                paused.map_or_else(unreachable, |retry_at| Error::Unverifiable {
                    reason: Reason::RateLimited {
                        host: "reg.test".to_owned(),
                    },
                    retry_at,
                }),
            );
        }
        let served = self
            .serves
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(name)
            .cloned();
        let holds = !self
            .absent
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(name);
        let root = root.clone();
        async move {
            let _answers = self.upstream.acquire().await;
            if let Some(served) = served {
                self.store.record(&root, &served).await?;
            }
            answer.map(|()| holds)
        }
    }

    fn config(&self, _: &Digest) -> impl Future<Output = Option<Digest>> + Send {
        self.config_reads.fetch_add(1, Ordering::Relaxed);
        std::future::ready(
            self.config
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
        )
    }
}

fn unreachable() -> Error {
    Error::Unverifiable {
        reason: Reason::Unreachable,
        retry_at: Instant::now() + Duration::from_mins(10),
    }
}

/// A running engine.
struct Run {
    found: mpsc::UnboundedSender<Found>,
    verdicts: Arc<Verdicts>,
    signatures: Arc<Signatures>,
    discovery: Arc<Scripted>,
    policies: watch::Sender<Arc<Policies>>,
    trust: watch::Sender<Held>,
    asker: mpsc::UnboundedSender<Asked>,
}

impl Run {
    fn start(store: &Arc<Store>, policies: Policies, finds: bool, trust: Held) -> Self {
        Self::start_as(store, policies, finds, trust, |engine| engine)
    }

    /// [`Self::start`], with the engine `set` makes of the default one.
    fn start_as(
        store: &Arc<Store>,
        policies: Policies,
        finds: bool,
        trust: Held,
        set: impl FnOnce(Engine<Scripted>) -> Engine<Scripted>,
    ) -> Self {
        let discovery = Arc::new(Scripted {
            store: Arc::clone(store),
            finds,
            discovered: Mutex::default(),
            sources: Semaphore::new(1),
            again: Mutex::default(),
            upstream: Semaphore::new(0),
            reads: AtomicUsize::new(0),
            asked_again: Mutex::default(),
            names_again: Mutex::default(),
            serves: Mutex::default(),
            fails: Mutex::default(),
            paused: Mutex::default(),
            absent: Mutex::default(),
            running: Mutex::default(),
            config: Mutex::default(),
            config_reads: AtomicUsize::new(0),
        });
        let (policies, policy_feed) = watch::channel(Arc::new(policies));
        let (trust, held) = watch::channel(trust);
        let runtime = Arc::clone(&discovery);
        let engine = set(Engine::new(
            Arc::clone(&discovery),
            policy_feed,
            Signatures::new(MAX_SIZE),
            held,
            Box::new(move || {
                let running = runtime
                    .running
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone();
                Box::pin(std::future::ready(running))
            }),
        ));
        let verdicts = Arc::clone(engine.verdicts());
        let signatures = Arc::clone(engine.signatures());
        let asker = engine.asker();
        let (found, told) = mpsc::unbounded_channel();
        tokio::spawn(engine.run(told));
        Self {
            found,
            verdicts,
            signatures,
            discovery,
            policies,
            trust,
            asker,
        }
    }

    /// Lists `list`, and tells that the discovery of `root` ended as `discovered` says.
    fn listed(&self, list: &List, root: &Digest, discovered: Result<(), Error>) {
        self.found
            .send(Found::Roots {
                listed: roots(list),
                fetched: Roots::new(),
            })
            .expect("the engine runs");
        let root = root.clone();
        self.found
            .send(Found::Ended { root, discovered })
            .expect("the engine runs");
    }

    /// The verdict of `key` once it is no longer pending, waiting 10 s at most.
    async fn verdict(&self, key: Key<'_>) -> Verdict {
        for _ in 0..200 {
            let verdict = self.verdicts.get(key).verdict;
            if verdict != Verdict::Pending {
                return verdict;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        Verdict::Pending
    }
}

/// One policy per `(name, image glob, subject)`, each a keyless authority from GitHub Actions.
fn policies(policies: &[(&str, &str, &str)]) -> Policies {
    let text = policies
        .iter()
        .map(|(name, glob, subject)| {
            format!(
                "apiVersion: policy.sigstore.dev/v1beta1\nkind: ClusterImagePolicy\nmetadata:\n  name: {name}\nspec:\n  \
                 images:\n  - glob: \"{glob}\"\n  authorities:\n  - keyless:\n      identities:\n      - issuer: \
                 {ISSUER}\n        subject: {subject}\n"
            )
        })
        .collect::<Vec<_>>()
        .join("---\n");
    Policies::parse(&text).expect("the test policies parse")
}

fn hash(policies: &Policies, names: &[&str]) -> MatchHash {
    MatchHash::of(
        policies
            .iter()
            .filter(|policy| names.contains(&policy.name())),
    )
}

fn pinned() -> Arc<TrustRoot> {
    let root = TrustRoot::load(&Path::new(FIXTURES).join("trusted_root.json"))
        .expect("the recorded trusted root parses");
    Arc::new(root)
}

/// The image list of `images`, each an ID and its `(repository, manifest digest)` pairs.
fn list(images: &[(&Digest, &[(&str, &Digest)])]) -> List {
    let images = images
        .iter()
        .map(|(id, repo_digests)| Image {
            id: (*id).clone(),
            repo_digests: repo_digests
                .iter()
                .map(|(repository, digest)| RepoDigest {
                    repository: (*repository).to_owned(),
                    digest: (*digest).clone(),
                })
                .collect(),
            tags: Vec::new(),
        })
        .collect();
    let mut list = List::default();
    list.apply(Update::Listing(images));
    list
}

fn digest(byte: u8) -> Digest {
    Digest::parse(&format!("sha256:{}", format!("{byte:02x}").repeat(32)))
        .expect("a test digest parses")
}

#[tokio::test]
async fn a_digest_under_two_names_has_a_verdict_per_hash_of_the_policies_each_name_matches() {
    let fixture = Fixture::load("keyless").await;
    let root = &fixture.root;
    let policies = policies(&[("a", "reg.test/a", SAN), ("b", "reg.test/b", SAN)]);
    // containerd lists an image per name, CRI-O one image with a repository digest per name (D65).
    let (a, b) = (digest(1), digest(2));
    let containerd = list(&[(&a, &[("reg.test/a", root)]), (&b, &[("reg.test/b", root)])]);
    let crio = list(&[(&a, &[("reg.test/a", root), ("reg.test/b", root)])]);

    for list in [containerd, crio] {
        let run = Run::start(&fixture.store, policies.clone(), true, Ok(pinned()));
        run.listed(&list, root, Ok(()));

        for names in [["a"], ["b"]] {
            let key = Key {
                image: root,
                policies: hash(&policies, &names),
                root: Some(pinned().hash()),
            };
            assert_eq!(run.verdict(key).await, Verdict::Allow, "{names:?}");
        }
        let both = Key {
            image: root,
            policies: hash(&policies, &["a", "b"]),
            root: Some(pinned().hash()),
        };
        assert_eq!(run.verdicts.get(both).verdict, Verdict::Pending);
    }
}

#[tokio::test]
async fn a_rejection_asks_upstream_once_and_stays_when_upstream_adds_nothing() {
    let fixture = Fixture::load("keyless").await;
    let root = &fixture.root;
    let policies = policies(&[("a", "reg.test/a", "https://example.test/another")]);
    let list = list(&[(&digest(1), &[("reg.test/a", root)])]);
    let run = Run::start(&fixture.store, policies.clone(), true, Ok(pinned()));
    let key = Key {
        image: root,
        policies: hash(&policies, &["a"]),
        root: Some(pinned().hash()),
    };

    run.listed(&list, root, Ok(()));
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        run.verdicts.get(key).verdict,
        Verdict::Pending,
        "while upstream is asked"
    );
    run.discovery.upstream.add_permits(1);
    let rejected = run.verdict(key).await;
    run.found
        .send(Found::Ended {
            root: root.clone(),
            discovered: Ok(()),
        })
        .expect("the engine runs");
    tokio::time::sleep(Duration::from_millis(200)).await;

    let Verdict::Rejected { reason } = rejected else {
        panic!("{rejected:?} is no rejection");
    };
    assert_eq!(
        &*reason,
        "identity mismatch: signed by https://github.com/spnngl/speculaire/.github/workflows/fixtures.yml@refs/heads/main (issuer https://token.actions.githubusercontent.com)"
    );
    assert_eq!(run.verdicts.get(key).verdict, Verdict::Rejected { reason });
    assert_eq!(
        run.discovery
            .again
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len(),
        1
    );
}

/// Upstream failing when asked once more has not answered: nothing is rejected on it, and each try asks it (D382).
#[tokio::test(start_paused = true)]
async fn a_rejection_waits_unverifiable_while_upstream_asked_once_more_fails() {
    let fixture = Fixture::load("keyless").await;
    let root = &fixture.root;
    let policies = policies(&[("a", "reg.test/a", "https://example.test/another")]);
    let list = list(&[(&digest(1), &[("reg.test/a", root)])]);
    let run = Run::start(&fixture.store, policies.clone(), false, Ok(pinned()));
    let key = Key {
        image: root,
        policies: hash(&policies, &["a"]),
        root: Some(pinned().hash()),
    };
    let start = Instant::now();

    run.discovery.upstream.add_permits(1);
    run.listed(&list, root, Ok(()));
    tokio::time::sleep(Duration::from_secs(65)).await;

    let asked: Vec<u64> = run
        .discovery
        .again
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .map(|at| at.duration_since(start).as_secs())
        .collect();
    assert_eq!(asked, [0, 10, 30]);
    let verdict = run.verdicts.get(key).verdict;
    let Verdict::Unverifiable { reason, retry_at } = verdict else {
        panic!("{verdict:?} is not unverifiable");
    };
    assert_eq!(&*reason, "artifacts unreachable");
    assert_eq!(retry_at, start + Duration::from_secs(70));
}

/// A name gained while upstream is asked once more leaves the key pending until upstream answers (D126, D151).
#[tokio::test]
async fn a_root_renamed_while_upstream_is_asked_is_rejected_only_once_upstream_answers() {
    let fixture = Fixture::load("keyless").await;
    let root = &fixture.root;
    let policies = policies(&[("a", "reg.test/*", "https://example.test/another")]);
    let image = digest(1);
    let run = Run::start(&fixture.store, policies.clone(), true, Ok(pinned()));
    let key = Key {
        image: root,
        policies: hash(&policies, &["a"]),
        root: Some(pinned().hash()),
    };

    run.listed(&list(&[(&image, &[("reg.test/a", root)])]), root, Ok(()));
    tokio::time::sleep(Duration::from_millis(200)).await;
    let renamed = list(&[(&image, &[("reg.test/a", root), ("reg.test/b", root)])]);
    run.found
        .send(Found::Roots {
            listed: roots(&renamed),
            fetched: Roots::new(),
        })
        .expect("the engine runs");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(run.verdicts.get(key).verdict, Verdict::Pending);

    run.discovery.upstream.add_permits(1);
    assert!(matches!(run.verdict(key).await, Verdict::Rejected { .. }));
}

/// The repository that holds the signature may be listed after a copy without it, or once the copy is rejected.
#[tokio::test]
async fn a_rejection_asks_the_repositories_whose_policy_fails_first_and_again_once_a_name_is_new() {
    let fixture = Fixture::load("keyless").await;
    let root = &fixture.root;
    let policies = policies(&[("a", "reg.test/a/**", "https://example.test/another")]);
    let run = Run::start(&fixture.store, policies.clone(), true, Ok(pinned()));
    run.discovery.upstream.add_permits(1);
    let key = Key {
        image: root,
        policies: hash(&policies, &["a"]),
        root: Some(pinned().hash()),
    };
    let copy = ("copy.test/a", root);
    run.listed(
        &list(&[(&digest(1), &[copy, ("reg.test/a/one", root)])]),
        root,
        Ok(()),
    );
    assert!(matches!(run.verdict(key).await, Verdict::Rejected { .. }));

    let named = [copy, ("reg.test/a/one", root), ("reg.test/a/two", root)];
    run.listed(&list(&[(&digest(1), &named)]), root, Ok(()));
    let asked = || {
        run.discovery
            .names_again
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    };
    for _ in 0..200 {
        if asked().len() == 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    assert_eq!(
        asked(),
        ["reg.test/a/one", "copy.test/a", "reg.test/a/two",]
    );
}

/// Each repository's artifacts are verified before the next one's may push them out, and none is asked once a policy
/// passes.
#[tokio::test]
async fn a_repository_that_holds_the_signature_is_verified_before_the_next_is_asked() {
    let fixture = Fixture::load("keyless").await;
    let root = &fixture.root;
    let signed = fixture
        .store
        .recorded(root)
        .expect("the fixture is recorded");
    fixture
        .store
        .record(root, &[])
        .await
        .expect("the store writes");
    let policies = policies(&[("a", "reg.test/a/**", SAN)]);
    let run = Run::start(&fixture.store, policies.clone(), true, Ok(pinned()));
    run.discovery
        .serves
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .extend([
            ("reg.test/a/1".to_owned(), Vec::new()),
            ("reg.test/a/2".to_owned(), signed),
            ("reg.test/a/3".to_owned(), Vec::new()),
        ]);
    run.discovery.upstream.add_permits(1);
    let key = Key {
        image: root,
        policies: hash(&policies, &["a"]),
        root: Some(pinned().hash()),
    };
    let named = ["reg.test/a/1", "reg.test/a/2", "reg.test/a/3"].map(|name| (name, root));

    run.listed(&list(&[(&digest(1), &named)]), root, Ok(()));

    assert_eq!(run.verdict(key).await, Verdict::Allow);
    let asked = run
        .discovery
        .names_again
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    assert_eq!(asked, ["reg.test/a/1", "reg.test/a/2"]);
}

/// Upstream asked once more under each name: only the one that failed is asked again, and nothing is rejected before
/// it answers (D382).
#[tokio::test(start_paused = true)]
async fn only_the_repository_that_failed_is_asked_at_the_next_try() {
    let fixture = Fixture::load("keyless").await;
    let root = &fixture.root;
    fixture
        .store
        .record(root, &[])
        .await
        .expect("the store writes");
    let policies = policies(&[("a", "reg.test/a/**", SAN)]);
    let run = Run::start(&fixture.store, policies.clone(), true, Ok(pinned()));
    run.discovery
        .fails
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert("reg.test/a/1".to_owned());
    run.discovery.upstream.add_permits(1);
    let key = Key {
        image: root,
        policies: hash(&policies, &["a"]),
        root: Some(pinned().hash()),
    };
    let named = ["reg.test/a/1", "reg.test/a/2"].map(|name| (name, root));

    run.listed(&list(&[(&digest(1), &named)]), root, Ok(()));

    assert!(matches!(
        run.verdict(key).await,
        Verdict::Unverifiable { .. }
    ));
    run.discovery
        .fails
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clear();
    let lookup = lookup_until(&run.verdicts, key, |lookup| {
        matches!(lookup.verdict, Verdict::Rejected { .. })
    })
    .await;
    assert!(
        matches!(lookup.verdict, Verdict::Rejected { .. }),
        "{lookup:?}"
    );
    let asked = run
        .discovery
        .names_again
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    assert_eq!(asked, ["reg.test/a/1", "reg.test/a/2", "reg.test/a/1"]);
}

/// A repository that is rate limited says when it is asked again.
#[tokio::test(start_paused = true)]
async fn a_repository_paused_before_a_rejection_sets_the_next_try() {
    let fixture = Fixture::load("keyless").await;
    let root = &fixture.root;
    let policies = policies(&[("a", "reg.test/a", "https://example.test/another")]);
    let run = Run::start(&fixture.store, policies.clone(), true, Ok(pinned()));
    let retry_at = Instant::now() + Duration::from_mins(1);
    run.discovery
        .paused
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert("reg.test/a".to_owned(), retry_at);
    run.discovery
        .fails
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert("reg.test/a".to_owned());
    run.discovery.upstream.add_permits(1);
    let key = Key {
        image: root,
        policies: hash(&policies, &["a"]),
        root: Some(pinned().hash()),
    };

    run.listed(
        &list(&[(&digest(1), &[("reg.test/a", root)])]),
        root,
        Ok(()),
    );

    assert_eq!(
        run.verdict(key).await,
        Verdict::Unverifiable {
            reason: "upstream rate limited: reg.test".into(),
            retry_at,
        }
    );
}

/// The failure of a repository the image has left meanwhile holds no rejection back.
#[tokio::test]
async fn a_name_gone_while_its_repository_is_asked_is_not_waited_for() {
    let fixture = Fixture::load("keyless").await;
    let root = &fixture.root;
    let policies = policies(&[("a", "reg.test/a/**", "https://example.test/another")]);
    let run = Run::start(&fixture.store, policies.clone(), true, Ok(pinned()));
    run.discovery
        .fails
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert("reg.test/a/1".to_owned());
    let key = Key {
        image: root,
        policies: hash(&policies, &["a"]),
        root: Some(pinned().hash()),
    };
    let named = ["reg.test/a/1", "reg.test/a/2"].map(|name| (name, root));
    run.listed(&list(&[(&digest(1), &named)]), root, Ok(()));
    tokio::time::sleep(Duration::from_millis(200)).await;

    run.found
        .send(Found::Roots {
            listed: roots(&list(&[(&digest(1), &named[1..])])),
            fetched: Roots::new(),
        })
        .expect("the engine runs");
    tokio::time::sleep(Duration::from_millis(200)).await;
    run.discovery.upstream.add_permits(1);

    let verdict = run.verdict(key).await;
    assert!(matches!(verdict, Verdict::Rejected { .. }), "{verdict:?}");
    let asked = run
        .discovery
        .names_again
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    assert_eq!(asked, ["reg.test/a/1", "reg.test/a/2"]);
}

/// What another repository gives may push out of the record what a key passed on: it stays allowed.
#[tokio::test]
async fn a_key_that_passed_stays_allowed_while_another_is_rejected() {
    let fixture = Fixture::load("keyless").await;
    let root = &fixture.root;
    let policies = policies(&[
        ("a", "reg.test/a", SAN),
        ("b", "reg.test/b", "https://example.test/another"),
    ]);
    let run = Run::start(&fixture.store, policies.clone(), true, Ok(pinned()));
    run.discovery
        .serves
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert("reg.test/b".to_owned(), Vec::new());
    run.discovery.upstream.add_permits(1);
    let key = |name| Key {
        image: root,
        policies: hash(&policies, &[name]),
        root: Some(pinned().hash()),
    };
    let named = ["reg.test/a", "reg.test/b"].map(|name| (name, root));

    run.listed(&list(&[(&digest(1), &named)]), root, Ok(()));

    assert!(matches!(
        run.verdict(key("b")).await,
        Verdict::Rejected { .. }
    ));
    assert_eq!(fixture.store.recorded(root), Some(Vec::new()));
    assert_eq!(run.verdicts.get(key("a")).verdict, Verdict::Allow);
}

#[tokio::test(start_paused = true)]
async fn an_allowed_root_is_not_verified_again_by_itself() {
    let fixture = Fixture::load("keyless").await;
    let root = &fixture.root;
    let policies = policies(&[("a", "reg.test/a", SAN)]);
    let run = Run::start(&fixture.store, policies.clone(), true, Ok(pinned()));
    let key = Key {
        image: root,
        policies: hash(&policies, &["a"]),
        root: Some(pinned().hash()),
    };
    run.listed(
        &list(&[(&digest(1), &[("reg.test/a", root)])]),
        root,
        Ok(()),
    );
    assert_eq!(run.verdict(key).await, Verdict::Allow);
    let reads = run.discovery.reads.load(Ordering::Relaxed);

    tokio::time::sleep(RETRY_MAX * 2).await;

    assert_eq!(run.discovery.reads.load(Ordering::Relaxed), reads);
}

/// A rejection `cache.bin` kept may have been made under fewer names than a running container's image has now.
#[tokio::test]
async fn a_kept_rejection_of_a_root_the_gate_asks_for_first_is_replaced() {
    let fixture = Fixture::load("keyless").await;
    let root = &fixture.root;
    let policies = policies(&[("a", "reg.test/a/**", SAN)]);
    let run = Run::start(&fixture.store, policies.clone(), true, Ok(pinned()));
    let key = Key {
        image: root,
        policies: hash(&policies, &["a"]),
        root: Some(pinned().hash()),
    };
    let rejected = Verdict::Rejected {
        reason: "no signature".into(),
    };
    run.verdicts.keep(key, rejected);

    run.asker
        .send(Asked {
            root: root.clone(),
            names: vec!["reg.test/a/copy".to_owned(), "reg.test/a/signed".to_owned()],
            by: Asking::Synchronize,
        })
        .expect("the engine runs");

    let lookup = lookup_until(&run.verdicts, key, |lookup| {
        lookup.verdict == Verdict::Allow
    })
    .await;
    assert_eq!(lookup.verdict, Verdict::Allow);
}

/// What the repositories gave under the policies before counts for nothing under the new ones: each is asked again.
#[tokio::test]
async fn a_policy_change_while_a_repository_is_asked_asks_every_repository_again() {
    let fixture = Fixture::load("keyless").await;
    let root = &fixture.root;
    let signed = fixture
        .store
        .recorded(root)
        .expect("the fixture is recorded");
    let rejecting = policies(&[("a", "reg.test/a", "https://example.test/another")]);
    let allowing = policies(&[("a", "reg.test/a", SAN)]);
    let run = Run::start(&fixture.store, rejecting, true, Ok(pinned()));
    let serve = |artifacts| {
        run.discovery
            .serves
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert("reg.test/a".to_owned(), artifacts)
    };
    let settle = || tokio::time::sleep(Duration::from_millis(200));
    serve(Vec::new());
    run.listed(
        &list(&[(&digest(1), &[("reg.test/a", root)])]),
        root,
        Ok(()),
    );
    settle().await;

    serve(signed);
    run.policies
        .send(Arc::new(allowing.clone()))
        .expect("the engine runs");
    settle().await;
    run.discovery.upstream.add_permits(1);

    let key = Key {
        image: root,
        policies: hash(&allowing, &["a"]),
        root: Some(pinned().hash()),
    };
    assert_eq!(run.verdict(key).await, Verdict::Allow);
}

/// A key that passed, then left with its name, is verified anew when the name comes back.
#[tokio::test]
async fn a_name_that_comes_back_has_its_repository_asked_for_its_key() {
    let fixture = Fixture::load("keyless").await;
    let root = &fixture.root;
    let signed = fixture
        .store
        .recorded(root)
        .expect("the fixture is recorded");
    let policies = policies(&[
        ("a", "reg.test/a", SAN),
        ("b", "reg.test/b", "https://example.test/another"),
    ]);
    let run = Run::start(&fixture.store, policies.clone(), true, Ok(pinned()));
    let serve = |name: &str, artifacts| {
        run.discovery
            .serves
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(name.to_owned(), artifacts)
    };
    serve("reg.test/b", Vec::new());
    run.discovery.upstream.add_permits(1);
    let key = |name| Key {
        image: root,
        policies: hash(&policies, &[name]),
        root: Some(pinned().hash()),
    };
    let named = ["reg.test/a", "reg.test/b"].map(|name| (name, root));
    run.listed(&list(&[(&digest(1), &named)]), root, Ok(()));
    assert!(matches!(
        run.verdict(key("b")).await,
        Verdict::Rejected { .. }
    ));
    assert_eq!(run.verdicts.get(key("a")).verdict, Verdict::Allow);

    serve("reg.test/a", signed);
    let relist = |named: &[(&str, &Digest)]| {
        run.found
            .send(Found::Roots {
                listed: roots(&list(&[(&digest(1), named)])),
                fetched: Roots::new(),
            })
            .expect("the engine runs");
    };
    // No policy matches it: nothing else asks the repositories.
    let unmatched = ("reg.test/c", root);
    relist(&[unmatched]);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(run.verdicts.get(key("a")).verdict, Verdict::Pending);
    relist(&[named[0], unmatched]);

    assert_eq!(run.verdict(key("a")).await, Verdict::Allow);
}

/// The pause of one repository does not hold back another that only failed.
#[tokio::test(start_paused = true)]
async fn a_paused_repository_does_not_delay_the_next_try_of_one_that_failed() {
    let fixture = Fixture::load("keyless").await;
    let root = &fixture.root;
    let policies = policies(&[("a", "reg.test/a/**", "https://example.test/another")]);
    let run = Run::start(&fixture.store, policies.clone(), true, Ok(pinned()));
    let start = Instant::now();
    run.discovery
        .paused
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert("reg.test/a/1".to_owned(), start + Duration::from_hours(1));
    run.discovery
        .fails
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .extend(["reg.test/a/1", "reg.test/a/2"].map(str::to_owned));
    run.discovery.upstream.add_permits(1);
    let key = Key {
        image: root,
        policies: hash(&policies, &["a"]),
        root: Some(pinned().hash()),
    };
    let named = ["reg.test/a/1", "reg.test/a/2"].map(|name| (name, root));

    run.listed(&list(&[(&digest(1), &named)]), root, Ok(()));

    let verdict = run.verdict(key).await;
    let Verdict::Unverifiable { reason, retry_at } = verdict else {
        panic!("{verdict:?}");
    };
    assert_eq!(&*reason, "artifacts unreachable");
    assert!(retry_at < start + Duration::from_mins(1));
}

/// Once the repository that served the root leaves, one that does not hold it is no ground for a rejection.
#[tokio::test(start_paused = true)]
async fn a_root_no_repository_left_serves_stays_unverifiable() {
    let fixture = Fixture::load("keyless").await;
    let root = &fixture.root;
    let policies = policies(&[("a", "reg.test/a/**", "https://example.test/another")]);
    let run = Run::start(&fixture.store, policies.clone(), true, Ok(pinned()));
    let fails = || {
        run.discovery
            .fails
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    };
    fails().insert("reg.test/a/2".to_owned());
    run.discovery.upstream.add_permits(1);
    let key = Key {
        image: root,
        policies: hash(&policies, &["a"]),
        root: Some(pinned().hash()),
    };
    let named = ["reg.test/a/1", "reg.test/a/2"].map(|name| (name, root));
    run.listed(&list(&[(&digest(1), &named)]), root, Ok(()));
    assert!(matches!(
        run.verdict(key).await,
        Verdict::Unverifiable { .. }
    ));

    fails().clear();
    run.discovery
        .absent
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert("reg.test/a/2".to_owned());
    run.found
        .send(Found::Roots {
            listed: roots(&list(&[(&digest(1), &named[1..])])),
            fetched: Roots::new(),
        })
        .expect("the engine runs");
    tokio::time::sleep(RETRY_MAX).await;

    let verdict = run.verdicts.get(key).verdict;
    assert!(
        matches!(verdict, Verdict::Unverifiable { .. }),
        "{verdict:?}"
    );
}

/// A rejection rests on the repository that served the root: once it leaves, the others decide.
#[tokio::test(start_paused = true)]
async fn a_rejection_does_not_outlive_the_repository_that_served_the_root() {
    let fixture = Fixture::load("keyless").await;
    let root = &fixture.root;
    let policies = policies(&[("a", "reg.test/a/**", "https://example.test/another")]);
    let run = Run::start(&fixture.store, policies.clone(), true, Ok(pinned()));
    run.discovery
        .absent
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert("reg.test/a/2".to_owned());
    run.discovery.upstream.add_permits(1);
    let key = Key {
        image: root,
        policies: hash(&policies, &["a"]),
        root: Some(pinned().hash()),
    };
    let named = ["reg.test/a/1", "reg.test/a/2"].map(|name| (name, root));
    run.listed(&list(&[(&digest(1), &named)]), root, Ok(()));
    assert!(matches!(run.verdict(key).await, Verdict::Rejected { .. }));

    run.found
        .send(Found::Roots {
            listed: roots(&list(&[(&digest(1), &named[1..])])),
            fetched: Roots::new(),
        })
        .expect("the engine runs");
    tokio::time::sleep(Duration::from_secs(1)).await;

    let verdict = run.verdicts.get(key).verdict;
    assert!(
        matches!(verdict, Verdict::Unverifiable { .. }),
        "{verdict:?}"
    );
}

/// What a key passed on may have left the record: an artifact that cannot be read there is no ground to doubt it.
#[tokio::test]
async fn a_key_that_passed_stays_allowed_when_another_artifact_cannot_be_read() {
    let fixture = Fixture::load("keyless").await;
    let root = &fixture.root;
    let policies = policies(&[
        ("a", "reg.test/a", SAN),
        ("b", "reg.test/b", "https://example.test/another"),
    ]);
    let run = Run::start(&fixture.store, policies.clone(), true, Ok(pinned()));
    let unreadable = Artifact {
        target: root.clone(),
        manifest: digest(20),
        kind: Kind::Bundle,
        blobs: vec![digest(21), digest(22)],
    };
    run.discovery
        .serves
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert("reg.test/b".to_owned(), vec![unreadable]);
    run.discovery.upstream.add_permits(1);
    let key = |name| Key {
        image: root,
        policies: hash(&policies, &[name]),
        root: Some(pinned().hash()),
    };
    let named = ["reg.test/a", "reg.test/b"].map(|name| (name, root));

    run.listed(&list(&[(&digest(1), &named)]), root, Ok(()));

    let verdict = run.verdict(key("b")).await;
    assert!(
        matches!(verdict, Verdict::Unverifiable { .. }),
        "{verdict:?}"
    );
    assert_eq!(run.verdicts.get(key("a")).verdict, Verdict::Allow);
}

/// A rejection is final for the names it was made under: the repository of a new one may hold the signature.
#[tokio::test]
async fn a_rejected_root_is_allowed_once_a_new_name_brings_its_signature() {
    let fixture = Fixture::load("keyless").await;
    let root = &fixture.root;
    let signed = fixture
        .store
        .recorded(root)
        .expect("the fixture is recorded");
    fixture
        .store
        .record(root, &[])
        .await
        .expect("the store writes");
    let policies = policies(&[("a", "reg.test/a/**", SAN)]);
    let run = Run::start(&fixture.store, policies.clone(), true, Ok(pinned()));
    run.discovery.upstream.add_permits(1);
    let key = Key {
        image: root,
        policies: hash(&policies, &["a"]),
        root: Some(pinned().hash()),
    };
    let copy = ("reg.test/a/copy", root);
    run.listed(&list(&[(&digest(1), &[copy])]), root, Ok(()));
    assert!(matches!(run.verdict(key).await, Verdict::Rejected { .. }));

    run.discovery
        .serves
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert("reg.test/a/signed".to_owned(), signed);
    let named = [copy, ("reg.test/a/signed", root)];
    run.listed(&list(&[(&digest(1), &named)]), root, Ok(()));

    let lookup = lookup_until(&run.verdicts, key, |lookup| {
        lookup.verdict == Verdict::Allow
    })
    .await;
    assert_eq!(lookup.verdict, Verdict::Allow);
}

#[tokio::test(start_paused = true)]
async fn an_unverifiable_key_is_tried_again_after_10_s_doubling_up_to_5_min() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let store = Arc::new(Store::open(dir.path()).expect("the store opens"));
    let policies = policies(&[("a", "reg.test/a", SAN)]);
    let root = digest(10);
    let list = list(&[(&digest(1), &[("reg.test/a", &root)])]);
    let run = Run::start(&store, policies.clone(), false, Ok(pinned()));
    let start = Instant::now();

    run.listed(&list, &root, Err(unreachable()));
    // The image list's own discovery failing again does not pace the engine's tries.
    tokio::time::sleep(Duration::from_secs(5)).await;
    run.found
        .send(Found::Ended {
            root: root.clone(),
            discovered: Err(unreachable()),
        })
        .expect("the engine runs");
    tokio::time::sleep(Duration::from_secs(995)).await;

    let tried: Vec<u64> = run
        .discovery
        .discovered
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .map(|at| at.duration_since(start).as_secs())
        .collect();
    assert_eq!(tried, [10, 30, 70, 150, 310, 610, 910]);
    let key = Key {
        image: &root,
        policies: hash(&policies, &["a"]),
        root: Some(pinned().hash()),
    };
    let Verdict::Unverifiable { reason, retry_at } = run.verdicts.get(key).verdict else {
        panic!("not unverifiable");
    };
    assert_eq!(&*reason, "artifacts unreachable");
    assert_eq!(retry_at, start + Duration::from_secs(910) + RETRY_MAX);
    assert_eq!(RETRY_FIRST, Duration::from_secs(10));
}

/// A bundle the store finds torn drops the root's record: the retry discovers the root again (D151, D323).
#[tokio::test(start_paused = true)]
async fn a_root_whose_bundle_is_torn_is_discovered_again_at_its_retry() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let store = Arc::new(Store::open(dir.path()).expect("the store opens"));
    let root = digest(10);
    let bundle = speculaire_oci::hash::of("sha256", b"bundle").expect("sha256 hashes");
    store
        .keep(&bundle, b"bundle")
        .await
        .expect("the bundle is kept");
    let artifact = Artifact {
        target: root.clone(),
        manifest: digest(11),
        kind: Kind::Bundle,
        blobs: vec![bundle.clone()],
    };
    store
        .record(&root, &[artifact])
        .await
        .expect("the root is recorded");
    let torn = dir.path().join("blobs/sha256").join(bundle.encoded());
    std::fs::write(torn, b"torn").expect("the bundle is torn");
    let policies = policies(&[("a", "reg.test/a", SAN)]);
    let list = list(&[(&digest(1), &[("reg.test/a", &root)])]);
    let run = Run::start(&store, policies, true, Ok(pinned()));

    run.listed(&list, &root, Ok(()));
    tokio::time::sleep(Duration::from_secs(60)).await;

    assert_eq!(store.recorded(&root), None);
    assert!(
        !run.discovery
            .discovered
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty()
    );
}

#[tokio::test]
async fn without_a_trust_root_a_key_is_unverifiable_under_no_root_hash() {
    let fixture = Fixture::load("keyless").await;
    let root = &fixture.root;
    let policies = policies(&[("a", "reg.test/a", SAN)]);
    let list = list(&[(&digest(1), &[("reg.test/a", root)])]);
    let run = Run::start(
        &fixture.store,
        policies.clone(),
        true,
        Err(Absent::new("TUF unreachable")),
    );

    run.listed(&list, root, Ok(()));

    let key = Key {
        image: root,
        policies: hash(&policies, &["a"]),
        root: None,
    };
    let verdict = run.verdict(key).await;
    assert_eq!(
        verdict.to_string(),
        "unverifiable: trust root: TUF unreachable"
    );
}

#[test]
fn a_rejection_is_final_for_its_key_and_a_verdict_under_another_root_replaces_its_own() {
    let verdicts = Verdicts::default();
    let image = digest(1);
    let policies = policies(&[("a", "reg.test/a", SAN)]);
    let key = Key {
        image: &image,
        policies: hash(&policies, &["a"]),
        root: Some(pinned().hash()),
    };
    let rejected = Verdict::Rejected {
        reason: "no signature".into(),
    };

    assert_eq!(verdicts.keep(key, rejected.clone()), Some(Verdict::Pending));
    assert_eq!(verdicts.keep(key, Verdict::Allow), None);
    assert_eq!(verdicts.get(key).verdict, rejected);
    let other = Key { root: None, ..key };
    assert_eq!(verdicts.keep(other, Verdict::Allow), Some(rejected));
    assert_eq!(verdicts.get(key).verdict, Verdict::Pending);
    assert_eq!(verdicts.get(other).verdict, Verdict::Allow);
}

#[tokio::test]
async fn a_key_follows_the_names_listed_and_its_verdict_leaves_with_its_root() {
    let fixture = Fixture::load("keyless").await;
    let root = &fixture.root;
    let policies = policies(&[("a", "reg.test/a", SAN), ("b", "reg.test/b", SAN)]);
    let recorder = PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    // The engine runs on this thread: the test's runtime has one.
    let _recorder = metrics::set_default_local_recorder(&recorder);
    let run = Run::start(&fixture.store, policies.clone(), true, Ok(pinned()));
    let key = |names: &[&str]| Key {
        image: root,
        policies: hash(&policies, names),
        root: Some(pinned().hash()),
    };
    let settle = || tokio::time::sleep(Duration::from_millis(200));
    let reads = || run.discovery.reads.load(Ordering::Relaxed);

    run.listed(
        &list(&[(&digest(1), &[("reg.test/a", root)])]),
        root,
        Ok(()),
    );
    assert_eq!(run.verdict(key(&["a"])).await, Verdict::Allow);
    let rendered = handle.render();
    for wanted in [
        r#"speculaire_verifications_total{result="allow",trigger="event"} 1"#,
        r#"speculaire_verdicts{state="allow"} 1"#,
        r#"speculaire_verdicts{state="pending"} 0"#,
    ] {
        assert!(rendered.contains(wanted), "{wanted} in {rendered}");
    }

    // Another root listed leaves this one's verdict as it is, and verifies nothing again.
    let before = reads();
    let other = list(&[
        (&digest(1), &[("reg.test/a", root)]),
        (&digest(2), &[("reg.test/c", &digest(20))]),
    ]);
    run.found
        .send(Found::Roots {
            listed: roots(&other),
            fetched: Roots::new(),
        })
        .expect("the engine runs");
    settle().await;
    assert_eq!(run.verdicts.get(key(&["a"])).verdict, Verdict::Allow);
    assert_eq!(reads(), before);

    // Listed under another name, the root has the key of the policies that name matches, and only that one.
    let renamed = list(&[(&digest(1), &[("reg.test/b", root)])]);
    run.found
        .send(Found::Roots {
            listed: roots(&renamed),
            fetched: Roots::new(),
        })
        .expect("the engine runs");
    assert_eq!(run.verdict(key(&["b"])).await, Verdict::Allow);
    assert_eq!(run.verdicts.get(key(&["a"])).verdict, Verdict::Pending);

    run.found
        .send(Found::Roots {
            listed: roots(&List::default()),
            fetched: Roots::new(),
        })
        .expect("the engine runs");
    settle().await;
    assert_eq!(run.verdicts.get(key(&["b"])).verdict, Verdict::Pending);
}

/// What `cache.bin` kept of an image removed while the agent was stopped leaves at the first listing, not at a fetch
/// before it (D358).
#[tokio::test]
async fn a_verdict_of_an_image_no_listing_names_leaves_at_the_first_listing() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let store = Arc::new(Store::open(dir.path()).expect("the store opens"));
    let policies = policies(&[("a", "reg.test/a", SAN)]);
    let run = Run::start(&store, policies.clone(), true, Ok(pinned()));
    let gone = digest(10);
    let key = Key {
        image: &gone,
        policies: hash(&policies, &["a"]),
        root: Some(pinned().hash()),
    };
    run.verdicts.keep(key, Verdict::Allow);
    let other = Roots::from([(digest(11), vec!["reg.test/other".to_owned()])]);

    run.found
        .send(Found::Roots {
            listed: Roots::new(),
            fetched: other.clone(),
        })
        .expect("the engine runs");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(run.verdicts.get(key).verdict, Verdict::Allow);

    run.found
        .send(Found::Roots {
            listed: other,
            fetched: Roots::new(),
        })
        .expect("the engine runs");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(run.verdicts.get(key).verdict, Verdict::Pending);
}

#[tokio::test]
async fn the_signature_results_of_an_image_leave_with_it() {
    let fixture = Fixture::load("keyless").await;
    let root = &fixture.root;
    let policies = policies(&[("a", "reg.test/a", SAN)]);
    let run = Run::start(&fixture.store, policies.clone(), true, Ok(pinned()));
    let key = Key {
        image: root,
        policies: hash(&policies, &["a"]),
        root: Some(pinned().hash()),
    };
    let image = digest(1);
    let held = list(&[(&image, &[("reg.test/a", root)])]);
    run.listed(&held, root, Ok(()));
    assert_eq!(run.verdict(key).await, Verdict::Allow);
    run.listed(&held, root, Ok(()));
    tokio::time::sleep(Duration::from_millis(200)).await;
    let hits = run.signatures.hits();
    assert_ne!(hits, 0, "kept while the image is listed");

    run.found
        .send(Found::Roots {
            listed: roots(&list(&[(&image, &[("reg.test/other", &digest(20))])])),
            fetched: Roots::new(),
        })
        .expect("the engine runs");
    tokio::time::sleep(Duration::from_millis(200)).await;
    run.listed(&held, root, Ok(()));
    assert_eq!(run.verdict(key).await, Verdict::Allow);
    assert_eq!(run.signatures.hits(), hits, "verified again");
}

#[tokio::test(start_paused = true)]
async fn a_rate_limit_sets_the_next_try_no_sooner_than_the_backoff_gives() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let store = Arc::new(Store::open(dir.path()).expect("the store opens"));
    let policies = policies(&[("a", "reg.test/a", SAN)]);
    let (soon, late) = (digest(10), digest(11));
    let list = list(&[
        (&digest(1), &[("reg.test/a", &soon)]),
        (&digest(2), &[("reg.test/a", &late)]),
    ]);
    let run = Run::start(&store, policies.clone(), false, Ok(pinned()));
    let start = Instant::now();
    let limited = |after| Error::Unverifiable {
        reason: Reason::RateLimited {
            host: "reg.test".to_owned(),
        },
        retry_at: start + Duration::from_secs(after),
    };

    run.listed(&list, &soon, Err(limited(1)));
    run.found
        .send(Found::Ended {
            root: late.clone(),
            discovered: Err(limited(60)),
        })
        .expect("the engine runs");
    tokio::time::sleep(Duration::from_millis(100)).await;

    for (root, after) in [(&soon, 10), (&late, 60)] {
        let key = Key {
            image: root,
            policies: hash(&policies, &["a"]),
            root: Some(pinned().hash()),
        };
        assert_eq!(
            run.verdicts.get(key).verdict,
            Verdict::Unverifiable {
                reason: "upstream rate limited: reg.test".into(),
                retry_at: start + Duration::from_secs(after),
            }
        );
    }
}

#[tokio::test]
async fn the_first_verification_of_a_root_a_fetch_made_counts_under_the_trigger_manifest_even_once_listed()
 {
    let fixture = Fixture::load("keyless").await;
    let root = &fixture.root;
    let policies = policies(&[("a", "reg.test/a", SAN)]);
    let recorder = PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    // The engine runs on this thread: the test's runtime has one.
    let _recorder = metrics::set_default_local_recorder(&recorder);
    let run = Run::start(&fixture.store, policies.clone(), true, Ok(pinned()));
    let key = Key {
        image: root,
        policies: hash(&policies, &["a"]),
        root: Some(pinned().hash()),
    };
    let named = Roots::from([(root.clone(), vec!["reg.test/a".to_owned()])]);
    let ended = || Found::Ended {
        root: root.clone(),
        discovered: Ok(()),
    };

    // Listed, and asked for as a running container's (D378), while the discovery the fetch started runs.
    for found in [
        Found::Roots {
            listed: Roots::new(),
            fetched: named.clone(),
        },
        Found::Roots {
            listed: named,
            fetched: Roots::new(),
        },
    ] {
        run.found.send(found).expect("the engine runs");
    }
    // The engine takes in what is ready in no set order: each message is taken in before the next is sent.
    let taken_in = || tokio::time::sleep(Duration::from_millis(50));
    taken_in().await;
    run.asker
        .send(Asked {
            root: root.clone(),
            names: vec!["reg.test/a".to_owned()],
            by: Asking::Synchronize,
        })
        .expect("the engine runs");
    taken_in().await;
    run.found.send(ended()).expect("the engine runs");
    assert_eq!(run.verdict(key).await, Verdict::Allow);
    let manifest = r#"speculaire_verifications_total{result="allow",trigger="manifest"} 1"#;
    assert!(handle.render().contains(manifest), "{manifest}");

    // A later verification counts as an event.
    run.found.send(ended()).expect("the engine runs");
    let event = r#"speculaire_verifications_total{result="allow",trigger="event"} 1"#;
    for _ in 0..200 {
        if handle.render().contains(event) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let rendered = handle.render();
    assert!(rendered.contains(event), "{event} in {rendered}");
    assert!(rendered.contains(manifest), "{manifest} in {rendered}");
    assert_eq!(run.verdicts.get(key).verdict, Verdict::Allow);
}

/// The lookup of `key` once `done` holds of it, waiting 10 s at most.
async fn lookup_until(verdicts: &Verdicts, key: Key<'_>, done: impl Fn(&Lookup) -> bool) -> Lookup {
    for _ in 0..200 {
        let lookup = verdicts.get(key);
        if done(&lookup) {
            return lookup;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    verdicts.get(key)
}

#[tokio::test]
async fn a_policy_change_answers_the_previous_verdict_stale_until_the_new_one_lands() {
    let fixture = Fixture::load("keyless").await;
    let root = &fixture.root;
    // Only `a` changes: the root keeps its verdict under `b` as it is.
    let before = policies(&[("a", "reg.test/a", SAN), ("b", "reg.test/b", SAN)]);
    let after = policies(&[
        ("a", "reg.test/a", "https://example.test/another"),
        ("b", "reg.test/b", SAN),
    ]);
    let recorder = PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    // The engine runs on this thread: the test's runtime has one.
    let _recorder = metrics::set_default_local_recorder(&recorder);
    let run = Run::start(&fixture.store, before.clone(), true, Ok(pinned()));
    let hour = Duration::from_secs(3600);
    run.verdicts.set_stale_max(hour);
    let key = |policies: &Policies| Key {
        image: root,
        policies: hash(policies, &["a"]),
        root: Some(pinned().hash()),
    };
    let unchanged = Key {
        policies: hash(&before, &["b"]),
        ..key(&before)
    };
    run.listed(
        &list(&[(&digest(1), &[("reg.test/a", root), ("reg.test/b", root)])]),
        root,
        Ok(()),
    );
    assert_eq!(run.verdict(key(&before)).await, Verdict::Allow);

    // The new policy fails: while upstream is asked once more (D126), the key answers the previous verdict, stale.
    run.policies
        .send(Arc::new(after.clone()))
        .expect("the engine runs");
    tokio::time::sleep(Duration::from_millis(200)).await;
    let stale = Lookup {
        verdict: Verdict::Allow,
        stale: true,
    };
    let pending = Lookup {
        verdict: Verdict::Pending,
        stale: false,
    };
    assert_eq!(run.verdicts.get(key(&after)), stale);
    assert_eq!(run.verdicts.get(key(&before)), pending);
    assert_eq!(
        run.verdicts.get(unchanged),
        Lookup {
            verdict: Verdict::Allow,
            stale: false
        }
    );
    run.verdicts.set_stale_max(Duration::ZERO);
    assert_eq!(run.verdicts.get(key(&after)), pending, "past stale_max");
    run.verdicts.set_stale_max(hour);
    assert_eq!(run.verdicts.get(key(&after)), stale);

    run.discovery.upstream.add_permits(1);
    let landed = lookup_until(&run.verdicts, key(&after), |lookup| !lookup.stale).await;
    assert!(
        matches!(
            landed,
            Lookup {
                verdict: Verdict::Rejected { .. },
                stale: false
            }
        ),
        "{landed:?}"
    );
    let reverified = r#"speculaire_verifications_total{result="rejected",trigger="reverify"} 1"#;
    let rendered = handle.render();
    assert!(rendered.contains(reverified), "{reverified} in {rendered}");

    // Then `b` changes alone: the root's key under it changes too.
    let third = policies(&[
        ("a", "reg.test/a", "https://example.test/another"),
        ("b", "reg.test/b", "https://example.test/another"),
    ]);
    run.policies
        .send(Arc::new(third.clone()))
        .expect("the engine runs");
    let b = Key {
        policies: hash(&third, &["b"]),
        ..key(&third)
    };
    let lookup = lookup_until(&run.verdicts, b, |lookup| {
        !lookup.stale && lookup.verdict != Verdict::Pending
    })
    .await;
    assert!(
        matches!(lookup.verdict, Verdict::Rejected { .. }),
        "{lookup:?}"
    );
}

#[tokio::test]
async fn a_trust_root_change_verifies_again_under_the_new_root_hash() {
    let fixture = Fixture::load("keyless").await;
    let root = &fixture.root;
    let policies = policies(&[("a", "reg.test/a", SAN)]);
    let run = Run::start(&fixture.store, policies.clone(), true, Ok(pinned()));
    run.verdicts.set_stale_max(Duration::from_secs(3600));
    let key = |root_hash| Key {
        image: root,
        policies: hash(&policies, &["a"]),
        root: root_hash,
    };
    run.listed(
        &list(&[(&digest(1), &[("reg.test/a", root)])]),
        root,
        Ok(()),
    );
    assert_eq!(
        run.verdict(key(Some(pinned().hash()))).await,
        Verdict::Allow
    );

    // The same root again changes nothing.
    run.trust.send(Ok(pinned())).expect("the engine runs");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        run.verdicts.get(key(Some(pinned().hash()))),
        Lookup {
            verdict: Verdict::Allow,
            stale: false
        }
    );

    run.trust
        .send(Err(Absent::new("TUF unreachable")))
        .expect("the engine runs");
    let landed = lookup_until(&run.verdicts, key(None), |lookup| {
        lookup.verdict != Verdict::Pending && !lookup.stale
    })
    .await;
    assert_eq!(
        landed.verdict.to_string(),
        "unverifiable: trust root: TUF unreachable"
    );
    assert_eq!(
        run.verdicts.get(key(Some(pinned().hash()))).verdict,
        Verdict::Pending
    );
}

/// A verdict `cache.bin` kept answers, stale, under a trust root that came before the first listing (D371).
#[tokio::test]
async fn a_verdict_of_an_image_not_listed_yet_follows_a_trust_root_change() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let store = Arc::new(Store::open(dir.path()).expect("the store opens"));
    let policies = policies(&[("a", "reg.test/a", SAN)]);
    let run = Run::start(&store, policies.clone(), true, Ok(pinned()));
    run.verdicts.set_stale_max(Duration::from_secs(3600));
    let root = digest(10);
    let key = |trust: &TrustRoot| Key {
        image: &root,
        policies: hash(&policies, &["a"]),
        root: Some(trust.hash()),
    };
    run.verdicts.keep(key(&pinned()), Verdict::Allow);

    // Another byte is another hash (D143).
    let mut bytes = std::fs::read(Path::new(FIXTURES).join("trusted_root.json"))
        .expect("the recorded trusted root");
    bytes.push(b'\n');
    let rotated = Arc::new(TrustRoot::parse(&bytes).expect("the same trusted root parses"));
    run.trust
        .send(Ok(Arc::clone(&rotated)))
        .expect("the engine runs");
    let stale = Lookup {
        verdict: Verdict::Allow,
        stale: true,
    };
    let moved = lookup_until(&run.verdicts, key(&rotated), |lookup| {
        lookup.verdict != Verdict::Pending
    })
    .await;
    assert_eq!(moved, stale);

    run.found
        .send(Found::Roots {
            listed: Roots::from([(root.clone(), vec!["reg.test/a".to_owned()])]),
            fetched: Roots::new(),
        })
        .expect("the engine runs");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(run.verdicts.get(key(&rotated)), stale);
}

/// A key pending before and after a listing changes no lookup: neither the gate's waits nor the saver wake.
#[tokio::test]
async fn listing_a_root_still_pending_wakes_nobody() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let store = Arc::new(Store::open(dir.path()).expect("the store opens"));
    let policies = policies(&[("a", "reg.test/a", SAN)]);
    let recorder = PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    // The engine runs on this thread: the test's runtime has one.
    let _recorder = metrics::set_default_local_recorder(&recorder);
    let run = Run::start(&store, policies, true, Ok(pinned()));
    let changed = run.verdicts.changed();
    tokio::pin!(changed);
    changed.as_mut().enable();

    run.found
        .send(Found::Roots {
            listed: Roots::from([(digest(10), vec!["reg.test/a".to_owned()])]),
            fetched: Roots::new(),
        })
        .expect("the engine runs");
    tokio::time::timeout(Duration::from_millis(200), changed)
        .await
        .expect_err("no verdict changed");
    let pending = r#"speculaire_verdicts{state="pending"} 1"#;
    assert!(handle.render().contains(pending), "{}", handle.render());
}

#[tokio::test]
async fn a_policy_change_leaves_a_root_whose_discovery_runs_to_its_end() {
    let fixture = Fixture::load("keyless").await;
    let root = &fixture.root;
    let before = policies(&[("a", "reg.test/a", SAN)]);
    let after = policies(&[("a", "reg.test/a", "https://example.test/another")]);
    let run = Run::start(&fixture.store, before, true, Ok(pinned()));
    let key = Key {
        image: root,
        policies: hash(&after, &["a"]),
        root: Some(pinned().hash()),
    };
    run.found
        .send(Found::Roots {
            listed: roots(&list(&[(&digest(1), &[("reg.test/a", root)])])),
            fetched: Roots::new(),
        })
        .expect("the engine runs");
    tokio::time::sleep(Duration::from_millis(200)).await;
    run.policies
        .send(Arc::new(after.clone()))
        .expect("the engine runs");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        run.discovery.reads.load(Ordering::Relaxed),
        0,
        "verified before its discovery ended"
    );
    assert_eq!(run.verdicts.get(key).verdict, Verdict::Pending);

    run.discovery.upstream.add_permits(1);
    run.found
        .send(Found::Ended {
            root: root.clone(),
            discovered: Ok(()),
        })
        .expect("the engine runs");
    assert!(matches!(run.verdict(key).await, Verdict::Rejected { .. }));
}

/// A policy change verifies the root again, a second one leaves it matching no policy before upstream answers, and a
/// third makes it match again.
#[tokio::test]
async fn a_root_no_policy_matched_for_a_while_is_verified_once_one_matches_again() {
    let fixture = Fixture::load("keyless").await;
    let root = &fixture.root;
    let allowing = policies(&[("a", "reg.test/a", SAN)]);
    let rejecting = policies(&[("a", "reg.test/a", "https://example.test/another")]);
    let elsewhere = policies(&[("a", "reg.test/b", SAN)]);
    let run = Run::start(&fixture.store, allowing.clone(), true, Ok(pinned()));
    let key = Key {
        image: root,
        policies: hash(&allowing, &["a"]),
        root: Some(pinned().hash()),
    };
    let settle = || tokio::time::sleep(Duration::from_millis(200));
    run.listed(
        &list(&[(&digest(1), &[("reg.test/a", root)])]),
        root,
        Ok(()),
    );
    assert_eq!(run.verdict(key).await, Verdict::Allow);

    run.policies
        .send(Arc::new(rejecting))
        .expect("the engine runs");
    settle().await;
    assert_eq!(
        run.discovery
            .asked_again
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len(),
        1,
        "upstream is asked once more"
    );
    run.policies
        .send(Arc::new(elsewhere))
        .expect("the engine runs");
    settle().await;
    run.discovery.upstream.add_permits(1);
    settle().await;
    run.policies
        .send(Arc::new(allowing.clone()))
        .expect("the engine runs");

    assert_eq!(run.verdict(key).await, Verdict::Allow);
}

#[tokio::test]
async fn a_change_verifies_the_roots_of_running_containers_first() {
    let fixture = Fixture::load("keyless").await;
    let before = policies(&[("a", "reg.test/a", SAN)]);
    let after = policies(&[("a", "reg.test/a", "https://example.test/another")]);
    let run = Run::start(&fixture.store, before.clone(), true, Ok(pinned()));
    run.discovery.upstream.add_permits(1);
    // Roots with the artifacts of another: rejected under either policy, each once upstream was asked once more
    // (D126).
    let images: Vec<Digest> = (0..8).map(digest).collect();
    let roots: Vec<Digest> = (10..18).map(digest).collect();
    for root in &roots {
        fixture
            .store
            .record(root, &fixture.artifacts)
            .await
            .expect("the store records the root");
    }
    let names: Vec<[(&str, &Digest); 1]> =
        roots.iter().map(|root| [("reg.test/a", root)]).collect();
    let listed: Vec<(&Digest, &[(&str, &Digest)])> = images
        .iter()
        .zip(&names)
        .map(|(image, names)| (image, names.as_slice()))
        .collect();
    run.found
        .send(Found::Roots {
            listed: speculaire_artifacts::follow::roots(&list(&listed)),
            fetched: Roots::new(),
        })
        .expect("the engine runs");
    for root in &roots {
        run.found
            .send(Found::Ended {
                root: root.clone(),
                discovered: Ok(()),
            })
            .expect("the engine runs");
    }
    // A rejection lands once the engine took upstream's answer in; a root still asking at the change would verify as
    // its answer lands, out of the change's order.
    for root in &roots {
        let key = Key {
            image: root,
            policies: hash(&before, &["a"]),
            root: Some(pinned().hash()),
        };
        assert!(
            matches!(run.verdict(key).await, Verdict::Rejected { .. }),
            "{root}"
        );
    }
    let asked = || {
        run.discovery
            .asked_again
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    };
    assert_eq!(asked().len(), roots.len(), "each root asked once more");

    let running = HashSet::from([roots[2].clone(), roots[5].clone()]);
    run.discovery
        .running
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone_from(&running);
    run.discovery
        .asked_again
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clear();
    run.policies.send(Arc::new(after)).expect("the engine runs");
    for _ in 0..200 {
        if asked().len() == roots.len() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let asked = asked();
    assert_eq!(asked.len(), roots.len(), "each root verified again");
    assert_eq!(
        asked[..2].iter().cloned().collect::<HashSet<_>>(),
        running,
        "{asked:?}"
    );
}

/// A root the gate asks for before any list names it is discovered and verified at once, under `trigger="gate_miss"`,
/// and the gate's wait wakes as its verdict lands; a known root goes on as it was (D22, D172).
#[tokio::test]
async fn a_root_the_gate_misses_is_discovered_and_verified_under_the_trigger_gate_miss() {
    let fixture = Fixture::load("keyless").await;
    let root = &fixture.root;
    let policies = policies(&[("a", "reg.test/a", SAN)]);
    let recorder = PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    // The engine runs on this thread: the test's runtime has one.
    let _recorder = metrics::set_default_local_recorder(&recorder);
    let run = Run::start(&fixture.store, policies.clone(), true, Ok(pinned()));
    let key = Key {
        image: root,
        policies: hash(&policies, &["a"]),
        root: Some(pinned().hash()),
    };
    let landed = run.verdicts.changed();
    tokio::pin!(landed);
    landed.as_mut().enable();
    let asked = Asked {
        root: root.clone(),
        names: vec!["reg.test/a".to_owned()],
        by: Asking::GateMiss,
    };
    run.asker.send(asked.clone()).expect("the engine runs");
    tokio::time::timeout(Duration::from_secs(10), landed)
        .await
        .expect("a verdict lands");
    assert_eq!(run.verdict(key).await, Verdict::Allow);
    let missed = r#"speculaire_verifications_total{result="allow",trigger="gate_miss"} 1"#;
    assert!(handle.render().contains(missed), "{missed}");
    assert_eq!(
        run.discovery
            .discovered
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len(),
        1
    );

    run.asker.send(asked).expect("the engine runs");
    run.found
        .send(Found::Ended {
            root: root.clone(),
            discovered: Ok(()),
        })
        .expect("the engine runs");
    let event = r#"speculaire_verifications_total{result="allow",trigger="event"} 1"#;
    for _ in 0..200 {
        if handle.render().contains(event) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(handle.render().contains(event), "{event}");
    assert_eq!(
        run.discovery
            .discovered
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len(),
        1,
        "a known root is not discovered again"
    );
}

/// A running container's root the list named before the gate asked for it is still verified under
/// `trigger="synchronize"`, by the listing's own discovery (D175).
#[tokio::test]
async fn a_listed_root_a_running_container_has_is_verified_under_the_trigger_synchronize() {
    let fixture = Fixture::load("keyless").await;
    let root = &fixture.root;
    let policies = policies(&[("a", "reg.test/a", SAN)]);
    let recorder = PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    // The engine runs on this thread: the test's runtime has one.
    let _recorder = metrics::set_default_local_recorder(&recorder);
    let run = Run::start(&fixture.store, policies.clone(), true, Ok(pinned()));
    let key = Key {
        image: root,
        policies: hash(&policies, &["a"]),
        root: Some(pinned().hash()),
    };
    // The engine takes in what is ready in no set order: each message is taken in before the next is sent.
    let taken_in = || tokio::time::sleep(Duration::from_millis(50));
    run.found
        .send(Found::Roots {
            listed: roots(&list(&[(&digest(1), &[("reg.test/a", root)])])),
            fetched: Roots::new(),
        })
        .expect("the engine runs");
    // Asked for again once verified, as when the runtime connects again, the root goes on as it was.
    for trigger in ["synchronize", "event"] {
        taken_in().await;
        run.asker
            .send(Asked {
                root: root.clone(),
                names: vec!["reg.test/a".to_owned()],
                by: Asking::Synchronize,
            })
            .expect("the engine runs");
        taken_in().await;
        run.found
            .send(Found::Ended {
                root: root.clone(),
                discovered: Ok(()),
            })
            .expect("the engine runs");
        let counted =
            format!(r#"speculaire_verifications_total{{result="allow",trigger="{trigger}"}} 1"#);
        for _ in 0..200 {
            if handle.render().contains(&counted) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let rendered = handle.render();
        assert!(rendered.contains(&counted), "{counted} in {rendered}");
    }
    assert_eq!(run.verdict(key).await, Verdict::Allow);
    assert!(
        run.discovery
            .discovered
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty(),
        "the listing's discovery is under way: the engine starts none"
    );
}

/// A root listed and still queued for discovery behind the listing's others, as on a node that just booted, is
/// discovered at once when the gate asks for it, and verified under `trigger="gate_miss"` (D174).
#[tokio::test]
async fn a_listed_root_the_gate_waits_on_is_discovered_at_once_under_the_trigger_gate_miss() {
    let fixture = Fixture::load("keyless").await;
    let root = &fixture.root;
    let policies = policies(&[("a", "reg.test/a", SAN)]);
    let recorder = PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    // The engine runs on this thread: the test's runtime has one.
    let _recorder = metrics::set_default_local_recorder(&recorder);
    let run = Run::start(&fixture.store, policies.clone(), true, Ok(pinned()));
    let key = Key {
        image: root,
        policies: hash(&policies, &["a"]),
        root: Some(pinned().hash()),
    };
    // The listing's discovery of the root has not ended.
    run.found
        .send(Found::Roots {
            listed: roots(&list(&[(&digest(1), &[("reg.test/a", root)])])),
            fetched: Roots::new(),
        })
        .expect("the engine runs");
    run.asker
        .send(Asked {
            root: root.clone(),
            names: vec!["reg.test/a".to_owned()],
            by: Asking::GateMiss,
        })
        .expect("the engine runs");
    assert_eq!(run.verdict(key).await, Verdict::Allow);
    let missed = r#"speculaire_verifications_total{result="allow",trigger="gate_miss"} 1"#;
    assert!(handle.render().contains(missed), "{}", handle.render());
}

/// The engine's own discovery failing does not hide the artifacts the listing's recorded meanwhile (D151, D174).
#[tokio::test]
async fn a_root_recorded_while_the_engines_discovery_fails_is_verified() {
    let fixture = Fixture::load("keyless").await;
    let root = &fixture.root;
    let policies = policies(&[("a", "reg.test/a", SAN)]);
    let run = Run::start(&fixture.store, policies.clone(), false, Ok(pinned()));
    let key = Key {
        image: root,
        policies: hash(&policies, &["a"]),
        root: Some(pinned().hash()),
    };
    let sources = run.discovery.sources.acquire().await;
    run.asker
        .send(Asked {
            root: root.clone(),
            names: vec!["reg.test/a".to_owned()],
            by: Asking::GateMiss,
        })
        .expect("the engine runs");
    tokio::time::sleep(Duration::from_millis(200)).await;
    run.listed(
        &list(&[(&digest(1), &[("reg.test/a", root)])]),
        root,
        Ok(()),
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(run.verdicts.get(key).verdict, Verdict::Pending);

    drop(sources);
    assert_eq!(run.verdict(key).await, Verdict::Allow);
}

#[tokio::test]
async fn an_engine_without_configs_verifies_and_reads_no_config_digest() {
    let fixture = Fixture::load("keyless").await;
    let root = &fixture.root;
    let policies = policies(&[("a", "reg.test/a", SAN)]);
    let run = Run::start_as(
        &fixture.store,
        policies.clone(),
        true,
        Ok(pinned()),
        Engine::without_configs,
    );
    let key = Key {
        image: root,
        policies: hash(&policies, &["a"]),
        root: Some(pinned().hash()),
    };

    run.listed(
        &list(&[(&digest(1), &[("reg.test/a", root)])]),
        root,
        Ok(()),
    );
    assert_eq!(run.verdict(key).await, Verdict::Allow);
    assert_eq!(run.discovery.config_reads.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn a_config_digest_unread_when_a_fetch_verified_the_root_is_read_once_a_list_names_it() {
    let fixture = Fixture::load("keyless").await;
    let root = &fixture.root;
    let policies = policies(&[("a", "reg.test/a", SAN)]);
    let run = Run::start(&fixture.store, policies.clone(), true, Ok(pinned()));
    let key = Key {
        image: root,
        policies: hash(&policies, &["a"]),
        root: Some(pinned().hash()),
    };
    let names = Roots::from([(root.clone(), vec!["reg.test/a".to_owned()])]);
    run.found
        .send(Found::Roots {
            listed: Roots::new(),
            fetched: names.clone(),
        })
        .expect("the engine runs");
    run.found
        .send(Found::Ended {
            root: root.clone(),
            discovered: Ok(()),
        })
        .expect("the engine runs");
    assert_eq!(run.verdict(key).await, Verdict::Allow);
    // CRI-O lists the image under its config digest, which the node did not hold at the fetch (D172).
    let id = digest(0xc);
    let crio = list(&[(&id, &[("reg.test/a", root)])]);
    let image = Arc::new(crio.images().next().expect("an image").clone());
    let identified = Identified::Image(image);
    let lookup = || {
        run.verdicts
            .identified(&identified, &policies, Some(pinned().hash()))
            .expect("a policy matches")
            .verdict
    };
    assert_eq!(lookup().state(), "unverifiable");

    *run.discovery
        .config
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = Some(id);
    run.found
        .send(Found::Roots {
            listed: names.clone(),
            fetched: Roots::new(),
        })
        .expect("the engine runs");
    for _ in 0..200 {
        if lookup() == Verdict::Allow {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(lookup(), Verdict::Allow);

    // A config digest read stays; a root no policy matches has none read.
    let reads = run.discovery.config_reads.load(Ordering::Relaxed);
    let mut listed = names;
    listed.insert(digest(0xd), vec!["reg.test/other".to_owned()]);
    run.found
        .send(Found::Roots {
            listed,
            fetched: Roots::new(),
        })
        .expect("the engine runs");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(run.discovery.config_reads.load(Ordering::Relaxed), reads);
}
