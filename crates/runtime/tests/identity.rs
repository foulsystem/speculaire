// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Each identity path on the `CreateContainer` requests a runtime sent, and the image list it held then.
//!
//! `recorded/<runtime>-<version>/` holds what an NRI plugin received for a pod run by tag (`tag.pb`) and by another
//! name, and `crictl images -o json` on the node right after.

use speculaire_nri::create::{Container, Request};
use speculaire_oci::reference::Digest;
use speculaire_runtime::cri::ListedImage;
use speculaire_runtime::identity::{Identified, ImageId, Nri};
use speculaire_runtime::images::{Image, List, Update};

/// busybox:1.37's index, which both runtimes pulled.
const INDEX: &str = "sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec";
/// Its linux/arm64 manifest.
const ARM64: &str = "sha256:d82c2ab94640ded77cf76514ce6a84870761105058a4a9e51b05a8a79be97a6c";
/// Its linux/arm64 config: the image ID on both runtimes.
const CONFIG: &str = "sha256:ad4f11f7c85f87c0a6d6c0fe492ad53f9cdcff6e8c88b881360c70eff701c67b";

fn recorded(path: &str) -> Vec<u8> {
    let path = format!("{}/tests/recorded/{path}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(path).expect("a recording")
}

fn container(request: &[u8]) -> Container<'_> {
    let request = Request::read(request).expect("a request");
    request.container.expect("a container")
}

/// The image list in `crictl images -o json`.
fn list(path: &str) -> List {
    let json: serde_json::Value = serde_json::from_slice(&recorded(path)).expect("JSON");
    let strings = |image: &serde_json::Value, key: &str| -> Vec<String> {
        image[key]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|text| Some(text.as_str()?.to_owned()))
            .collect()
    };
    let images = json["images"].as_array().expect("images");
    let images = images.iter().filter_map(|image| {
        Image::from_listed(&ListedImage {
            id: image["id"].as_str()?.to_owned(),
            repo_tags: strings(image, "repoTags"),
            repo_digests: strings(image, "repoDigests"),
        })
    });
    let mut list = List::default();
    list.apply(Update::Listing(images.collect()));
    list
}

fn digest(text: &str) -> Digest {
    Digest::parse(text).expect("a digest")
}

/// containerd names the digest of the image's index, by tag or by platform manifest digest alike: the target of the
/// image it resolved, which is a repository digest it lists for the image. The name is the pod's, which the list
/// confirms names the image (D179).
#[test]
fn nri_on_containerd_2_4_2_reads_the_index_the_image_was_listed_with_and_the_pod_s_name() {
    let list = list("containerd-2.4.2/images.json");
    let image = list
        .images()
        .find(|image| image.id == digest(CONFIG))
        .expect("busybox");
    let nri = Nri::default();
    nri.keep(&list);
    for (path, name) in [
        ("containerd-2.4.2/tag.pb", "busybox:1.37"),
        ("containerd-2.4.2/digest.pb", &format!("busybox@{ARM64}")),
    ] {
        let request = recorded(path);
        let container = container(&request);
        let identified = nri.read(&container);
        let want = Identified::Listed {
            digest: digest(INDEX),
            name,
        };
        assert_eq!(identified, want, "{path}");
        let repo_digests: Vec<_> = image.repo_digests.iter().map(|repo| &repo.digest).collect();
        assert!(repo_digests.contains(&&digest(INDEX)), "{repo_digests:?}");
        assert!(repo_digests.contains(&&digest(ARM64)), "{repo_digests:?}");
    }
}

/// CRI-O names the image ID, whichever name the pod used: the identity is every listed manifest of the image, and its
/// names are both repositories it was pulled from.
#[test]
fn image_id_on_cri_o_1_37_2_reads_every_manifest_and_name_of_the_image() {
    let image_id = ImageId::default();
    image_id.keep(&list("crio-1.37.2/images.json"));
    for path in ["crio-1.37.2/tag.pb", "crio-1.37.2/mirror.pb"] {
        let request = recorded(path);
        let container = container(&request);
        assert!(container.image.is_none(), "CRI-O fills no Container.image");
        let identified = image_id.read(&container);
        let Identified::Image(image) = &identified else {
            panic!("{path}: {identified:?}");
        };
        assert_eq!(image.id, digest(CONFIG), "{path}");
        let digests: Vec<_> = identified.digests().collect();
        assert_eq!(digests, [&digest(INDEX), &digest(ARM64)], "{path}");
        let names: Vec<_> = identified.names().collect();
        let want = ["docker.io/library/busybox", "mirror.gcr.io/library/busybox"];
        assert_eq!(names, want, "{path}");
    }
}

/// On CRI-O the Configure call announces NRI v0.12.2 but `Container.image` stays empty: `nri` reads no identity there,
/// so the path is chosen by the runtime's name.
#[test]
fn nri_on_cri_o_1_37_2_reads_no_identity() {
    let request = recorded("crio-1.37.2/tag.pb");
    let container = container(&request);
    let nri = Nri::default();
    assert!(matches!(nri.read(&container), Identified::Unknown(_)));
}
