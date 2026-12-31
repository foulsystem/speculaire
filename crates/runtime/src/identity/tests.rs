// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Each path on requests made up for the cases a runtime does not record; `tests/identity.rs` has recorded ones.

use std::io::{Read as _, Write as _};
use std::time::Duration;

use futures_util::FutureExt as _;
use speculaire_fake_runtime::{Answers, Fake};
use speculaire_nri::api::{self, Container};
use speculaire_nri::create;
use speculaire_oci::platform::Matcher;

use super::*;
use crate::containerd::Containerd;
use crate::cri::ListedImage;
use crate::crio::CriO;
use crate::images::Update;
use crate::paths::Paths;

const ID: &str = "ad4f11f7c85f87c0a6d6c0fe492ad53f9cdcff6e8c88b881360c70eff701c67b";

fn digest(byte: u8) -> Digest {
    Digest::parse(&format!("sha256:{}", format!("{byte:02x}").repeat(32))).unwrap()
}

fn listed(id: &str, repo_tags: &[&str], repo_digests: &[&str]) -> List {
    let listed = ListedImage {
        id: id.to_owned(),
        repo_tags: repo_tags.iter().map(|&tag| tag.to_owned()).collect(),
        repo_digests: repo_digests.iter().map(|&repo| repo.to_owned()).collect(),
    };
    let mut list = List::default();
    list.apply(Update::Listing(vec![Image::from_listed(&listed).unwrap()]));
    list
}

fn identify<'a>(identity: &'a NodeIdentity, container: &'a Container) -> Identified<'a> {
    identity
        .identify(&(&api::PodSandbox::default()).into(), &container.into())
        .now_or_never()
        .expect("the path reads the request alone")
}

fn annotated(image_ref: &str) -> Container {
    Container {
        annotations: [(IMAGE_REF.to_owned(), image_ref.to_owned())].into(),
        ..Container::default()
    }
}

/// A container of the image of `ID`, listed with digest 1, which containerd names `name` and the pod `asked` for.
fn nri_container(name: &str, asked: Option<&str>) -> Container {
    Container {
        annotations: asked
            .map(|asked| (annotation::IMAGE_NAME.to_owned(), asked.to_owned()))
            .into_iter()
            .collect(),
        image: Some(api::Image {
            name: name.to_owned(),
            digest: digest(1).to_string(),
            config_digest: format!("sha256:{ID}"),
        }),
        ..Container::default()
    }
}

fn unconfirmed(names: &[&str]) -> Identified<'static> {
    Identified::Unconfirmed {
        digest: digest(1),
        names: names.iter().map(|&name| name.to_owned()).collect(),
    }
}

#[test]
fn nri_reads_the_image_digest_and_the_name_the_pod_asked_for_once_the_list_names_the_image_by_it() {
    let nri = Nri::default();
    let two = nri_container("reg.test/one:1", Some("reg.test/two:2"));
    let identified = nri.read(&(&two).into());
    assert_eq!(
        identified,
        unconfirmed(&["reg.test/two", "reg.test/one"]),
        "unlisted: every name"
    );
    assert_eq!(identified.identity(), Some(&digest(1)));
    assert_eq!(identified.digests().collect::<Vec<_>>(), [&digest(1)]);
    assert_eq!(
        identified.names().collect::<Vec<_>>(),
        ["reg.test/two", "reg.test/one"]
    );

    let by_digest = format!("reg.test/two@{}", digest(1));
    nri.keep(&listed(
        ID,
        &[
            "reg.test/one:1",
            "reg.test/two:2",
            "docker.io/library/busybox:1.37",
        ],
        &[&by_digest],
    ));
    let identified = nri.read(&(&two).into());
    let want = Identified::Listed {
        digest: digest(1),
        name: "reg.test/two:2",
    };
    assert_eq!(identified, want);
    assert_eq!(identified.names().collect::<Vec<_>>(), ["reg.test/two:2"]);
    for asked in ["busybox:1.37", by_digest.as_str()] {
        let container = nri_container("reg.test/one:1", Some(asked));
        let want = Identified::Listed {
            digest: digest(1),
            name: asked,
        };
        assert_eq!(nri.read(&(&container).into()), want, "{asked}");
    }

    let every = ["reg.test/one", "reg.test/two", "docker.io/library/busybox"];
    let three = [&["reg.test/three"][..], &every].concat();
    for (asked, names) in [
        (Some("reg.test/three:3"), &three[..]),
        (Some("not a name"), &every[..]),
        (None, &every[..]),
    ] {
        let container = nri_container("reg.test/one:1", asked);
        assert_eq!(
            nri.read(&(&container).into()),
            unconfirmed(names),
            "{asked:?}"
        );
    }
}

/// containerd's digest is its first name's manifest: the pod's repository has its own, which stands for the image.
#[test]
fn nri_takes_the_manifest_listed_for_the_repository_the_pod_asked_for() {
    let nri = Nri::default();
    let (one, two) = (
        format!("reg.test/one@{}", digest(1)),
        format!("reg.test/two@{}", digest(3)),
    );
    nri.keep(&listed(
        ID,
        &["reg.test/one:1", "reg.test/two:2"],
        &[&one, &two],
    ));
    let container = nri_container("reg.test/one:1", Some("reg.test/two:2"));
    let want = Identified::Listed {
        digest: digest(3),
        name: "reg.test/two:2",
    };
    assert_eq!(nri.read(&(&container).into()), want);
}

#[test]
fn nri_without_an_image_name_or_digest_reads_no_identity() {
    let image = |name: &str, digest: &str| api::Image {
        name: name.to_owned(),
        digest: digest.to_owned(),
        config_digest: String::new(),
    };
    for image in [
        None,
        Some(image("", &digest(1).to_string())),
        Some(image("busybox:1.37", "")),
        Some(image("busybox:1.37", "sha256:00")),
    ] {
        let container = Container {
            image: image.clone(),
            ..Container::default()
        };
        let nri = Nri::default();
        let identified = nri.read(&(&container).into());
        assert_eq!(identified, Identified::Unknown(MISSING), "{image:?}");
        assert_eq!(identified.identity(), None);
        assert_eq!(identified.digests().count(), 0);
        assert_eq!(identified.names().count(), 0);
    }
}

#[test]
fn image_id_reads_the_listed_image_with_every_manifest_and_repository_once() {
    let image_id = ImageId::default();
    let a = format!("{}", digest(0xa));
    let b = format!("{}", digest(0xb));
    image_id.keep(&listed(
        ID,
        &["reg.test/one:1", "reg.test/two:2", "reg.test/three:3"],
        &[
            &format!("reg.test/one@{a}"),
            &format!("reg.test/one@{b}"),
            &format!("reg.test/two@{a}"),
            &format!("reg.test/two@{b}"),
        ],
    ));
    for image_ref in [ID.to_owned(), format!("sha256:{ID}")] {
        let container = annotated(&image_ref);
        let identified = image_id.read(&(&container).into());
        let Identified::Image(image) = &identified else {
            panic!("{image_ref}: {identified:?}");
        };
        assert_eq!(image.id.encoded(), ID);
        assert_eq!(identified.identity(), Some(&image.id));
        let digests: Vec<_> = identified.digests().collect();
        assert_eq!(digests, [&digest(0xa), &digest(0xb)]);
        let names: Vec<_> = identified.names().collect();
        assert_eq!(names, ["reg.test/one", "reg.test/two", "reg.test/three"]);
    }
}

#[test]
fn image_id_without_a_listed_image_is_unlisted_until_a_list_names_it() {
    let image_id = ImageId::default();
    let unlisted = annotated(ID);
    assert_eq!(image_id.read(&(&unlisted).into()), Identified::Unlisted);
    assert_eq!(Identified::Unlisted.identity(), None);
    assert_eq!(Identified::Mismatched.identity(), None);
    image_id.keep(&listed(ID, &["reg.test/one:1"], &[]));
    let Identified::Image(image) = image_id.read(&(&unlisted).into()) else {
        panic!("the image is listed now");
    };
    assert_eq!(image.repo_digests, []);
    let other = "0".repeat(64);
    image_id.keep(&listed(&other, &[], &[]));
    assert_eq!(
        image_id.read(&(&unlisted).into()),
        Identified::Unlisted,
        "the list is replaced"
    );
    for bad in ["", "ad4f", &format!("{ID}0"), "sha256:", "é"] {
        assert_eq!(
            image_id.read(&(&annotated(bad)).into()),
            Identified::Unknown(NOT_CONFIG),
            "{bad:?}"
        );
    }
    assert_eq!(
        image_id.read(&(&Container::default()).into()),
        Identified::Unknown(MISSING)
    );
}

fn containerd() -> (NodeIdentity, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let containerd = Containerd::new(
        Paths::under(dir.path()),
        dir.path().join("containerd.sock"),
        None,
    );
    let identity = NodeIdentity::containerd(Annotation::new(containerd, Matcher::current()));
    (identity, dir)
}

#[test]
fn each_runtime_has_its_path() {
    let list = listed(ID, &[], &[&format!("reg.test/one@{}", digest(0xa))]);
    let (nri, _dir) = containerd();
    nri.keep(&list);
    assert_eq!(nri.path(), "nri");
    assert_eq!(identify(&nri, &annotated(ID)), Identified::Unknown(MISSING));
    let container = annotated(ID);
    let view = (&container).into();
    assert_eq!(
        nri.identify_now(&create::Pod::default(), &view),
        Some(Identified::Unknown(MISSING))
    );
    let image_id = NodeIdentity::crio();
    image_id.keep(&list);
    assert_eq!(image_id.path(), "image_id");
    assert_eq!(
        image_id.configure("v2.3.7"),
        "image_id",
        "CRI-O's path is by name"
    );
    assert!(matches!(
        identify(&image_id, &annotated(ID)),
        Identified::Image(_)
    ));
    assert!(matches!(
        image_id.identify_now(&create::Pod::default(), &view),
        Some(Identified::Image(_))
    ));
}

#[tokio::test]
async fn containerd_s_store_is_followed_from_the_first_configure_that_chooses_annotation() {
    let (identity, dir) = containerd();
    let fake = Fake::start(
        &dir.path().join("containerd.sock"),
        Answers::containerd("2.4.2"),
    )
    .unwrap();
    let followed = async {
        assert_eq!(identity.configure("v2.4.2"), "nri");
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!((fake.connections(), fake.listings()), (0, 0));
        assert_eq!(identity.configure("v2.3.7"), "annotation");
        // The image store's events and the snapshots'.
        while fake.subscribers() < 2 || fake.listings() == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::select! {
        () = identity.follow() => unreachable!("it never returns"),
        followed = tokio::time::timeout(Duration::from_secs(5), followed) => followed.unwrap(),
    }
}

#[test]
fn the_image_name_is_the_names_policies_match_and_else_containerd_s_annotation() {
    let mut container = annotated(ID);
    container
        .annotations
        .insert(annotation::IMAGE_NAME.to_owned(), "busybox:1.37".to_owned());
    let crio_container = container.clone();
    let container = (&container).into();
    let (containerd, _dir) = containerd();
    assert_eq!(containerd.image_name(&container, None), "busybox:1.37");
    assert_eq!(
        containerd.image_name(&create::Container::default(), None),
        ""
    );
    let unknown = Identified::Unknown(MISSING);
    assert_eq!(
        containerd.image_name(&container, Some(&unknown)),
        "busybox:1.37"
    );
    let every = unconfirmed(&["docker.io/library/busybox", "reg.test/one"]);
    assert_eq!(
        containerd.image_name(&container, Some(&every)),
        "docker.io/library/busybox, reg.test/one"
    );

    let crio = NodeIdentity::crio();
    crio.keep(&listed(ID, &["reg.test/one:1", "reg.test/two:2"], &[]));
    let identified = identify(&crio, &crio_container);
    assert_eq!(
        crio.image_name(&container, Some(&identified)),
        "reg.test/one, reg.test/two"
    );
    assert_eq!(crio.image_name(&container, None), "");
}

#[test]
fn containerd_reads_the_annotation_below_2_4_or_an_unknown_version() {
    let (identity, _dir) = containerd();
    // 2.3.8 links NRI v0.12.5, and still fills no `Container.image` (D242).
    for (version, path) in [
        ("v2.3.7", "annotation"),
        ("v2.4.0", "nri"),
        ("v2.3.8", "annotation"),
        ("v2.4.3", "nri"),
        ("", "annotation"),
        ("2.4.0-rc.0", "nri"),
        ("v2.3.99", "annotation"),
        ("v3.0.0", "nri"),
        ("devel", "annotation"),
    ] {
        assert_eq!(identity.configure(version), path, "{version:?}");
        assert_eq!(identity.path(), path, "{version:?}");
    }
    let container = Container {
        image: Some(api::Image {
            name: "docker.io/library/busybox:1.37".to_owned(),
            digest: digest(1).to_string(),
            config_digest: digest(2).to_string(),
        }),
        ..Container::default()
    };
    assert_eq!(
        identify(&identity, &container),
        Identified::Unknown(MISSING),
        "the annotation path reads no `Container.image`"
    );
    let view = (&container).into();
    assert_eq!(
        identity.identify_now(&create::Pod::default(), &view),
        Some(Identified::Unknown(MISSING)),
        "nor does the annotation path at once"
    );
    identity.configure("v2.4.3");
    assert_eq!(
        identify(&identity, &container),
        unconfirmed(&["docker.io/library/busybox"]),
        "the nri path reads `Container.image` again"
    );
    assert_eq!(
        identity.identify_now(&create::Pod::default(), &view),
        Some(unconfirmed(&["docker.io/library/busybox"]))
    );
}

fn mount(kind: &str, source: &str, options: &[&str]) -> api::Mount {
    api::Mount {
        destination: "/v".to_owned(),
        r#type: kind.to_owned(),
        source: source.to_owned(),
        options: options.iter().map(|&option| option.to_owned()).collect(),
    }
}

/// The identities of the images `mounts` are of; `has_volumes` agrees that there are some.
async fn volumes(identity: &NodeIdentity, mounts: &[api::Mount]) -> Vec<Identified<'static>> {
    let container = Container {
        mounts: mounts.to_vec(),
        ..Container::default()
    };
    let volumes = identity.volumes(&(&container).into()).await;
    assert_eq!(
        identity.has_volumes(&(&container).into()),
        !volumes.is_empty(),
        "{mounts:?}"
    );
    volumes
}

#[tokio::test]
async fn containerds_image_volume_has_each_repository_of_its_image_once() {
    let (identity, _dir) = containerd();
    let image = |id: &str, repo_digests: &[String]| {
        let listed = ListedImage {
            id: id.to_owned(),
            repo_tags: Vec::new(),
            repo_digests: repo_digests.to_vec(),
        };
        Image::from_listed(&listed).unwrap()
    };
    let by = |name: &str, byte| format!("reg.test/{name}@{}", digest(byte));
    let mut list = List::default();
    list.apply(Update::Listing(vec![
        image(ID, &[by("one", 1), by("two", 1)]),
        image(&"cc".repeat(32), &[by("other", 2)]),
    ]));
    identity.keep(&list);
    let at = |volume: &str| {
        let base = "/run/containerd/io.containerd.grpc.v1.cri/image-volumes/s";
        mount("bind", &format!("{base}/{volume}"), &["rbind", "ro"])
    };
    let one = at(&"01".repeat(32));
    let host = mount("bind", "/etc/hosts", &["rbind"]);
    let found = unconfirmed(&["reg.test/one", "reg.test/two"]);
    let unknown = Identified::Unknown(UNIDENTIFIED);
    for (mounts, want) in [
        (vec![], vec![]),
        (vec![host.clone()], vec![]),
        (vec![host, one.clone(), one.clone()], vec![found.clone()]),
        (vec![at(&"03".repeat(32))], vec![Identified::Unlisted]),
        (vec![one, at("short")], vec![found, unknown]),
    ] {
        assert_eq!(volumes(&identity, &mounts).await, want, "{mounts:?}");
    }
}

/// CRI-O's config names its store, whose `images.json` names the image of each layer.
#[tokio::test]
async fn crios_image_volume_is_every_image_on_the_layer_mounted() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("crio.sock");
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut request = [0_u8; 512];
            assert_ne!(stream.read(&mut request).unwrap(), 0);
            let config = "[crio]\nroot = \"/store\"\nstorage_driver = \"overlay\"\n";
            write!(stream, "HTTP/1.0 200 OK\r\n\r\n{config}").unwrap();
        }
    });
    let layer = |byte: &str| byte.repeat(32);
    let (one, two, none) = (layer("a1"), layer("a2"), layer("a3"));
    let other = layer("cc");
    let write = |path: &str, text: String| {
        let path = dir.path().join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    };
    let images = "store/overlay-images/images.json";
    write(
        images,
        format!(
            r#"[{{"id": "{ID}", "layer": "{one}"}}, {{"id": "{other}", "layer": "{two}", "mapped-layers": ["{one}"]}}, {{"id": "short", "layer": "{none}"}}]"#
        ),
    );
    write(
        "proc/self/mountinfo",
        format!(
            "1 2 0:3 /bin /run/subpath1 ro - overlay overlay ro,lowerdir=/store/overlay/{one}/diff\n"
        ),
    );

    let crio = CriO::new(Paths::under(dir.path()), &socket, "/systemctl");
    let identity = NodeIdentity::crio_at(crio);
    let repo = format!("reg.test/one@{}", digest(1));
    identity.keep(&listed(ID, &[], &[&repo]));
    let lower = |lower: &str| mount("overlay", "overlay", &[&format!("lowerdir={lower}:/empty")]);
    let on = |layer: &str| lower(&format!("/store/overlay/{layer}/merged"));
    let NodeIdentity::ImageId(image_id) = &identity else {
        panic!("not CRI-O's path");
    };
    let own = image_id.read(&(&annotated(ID)).into());
    assert!(matches!(own, Identified::Image(_)), "{own:?}");
    let shared = vec![own, Identified::Unlisted];
    let unknown = vec![Identified::Unknown(UNIDENTIFIED)];
    let host = mount("bind", "/etc/hosts", &["rbind"]);
    for (mounts, want) in [
        (vec![host], vec![]),
        (vec![on(&one), on(&one)], shared.clone()),
        (vec![on(&two)], vec![Identified::Unlisted]),
        (vec![on(&none)], vec![Identified::Unknown(NOT_CONFIG)]),
        (vec![on(&layer("a4"))], unknown.clone()),
        (vec![lower("/run/subpath1")], shared),
        (vec![lower("/run/subpath2")], unknown.clone()),
    ] {
        assert_eq!(volumes(&identity, &mounts).await, want, "{mounts:?}");
    }
    let mounts = [on(&one)];
    assert_eq!(volumes(&NodeIdentity::crio(), &mounts).await, unknown);
    std::fs::remove_file(dir.path().join(images)).unwrap();
    assert_eq!(volumes(&identity, &mounts).await, unknown, "no store");
}
