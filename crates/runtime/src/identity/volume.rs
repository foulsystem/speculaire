// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Which of a container's mounts are Kubernetes `image` volumes, and what each says of its image (D390).
//!
//! NRI names no volume's image: only where the runtime mounted it. containerd mounts the image at
//! `<state>/io.containerd.grpc.v1.cri/image-volumes/<sandbox>/<target digest>` and binds it, or a directory of it, into
//! the container (v2.3.8 and v2.4.4 `internal/cri/server/container_image_mount.go`). CRI-O mounts an overlay over the
//! image's own mount, `<root>/overlay/<layer>/merged`, or over a temporary bind of a path in it; of an OCI artifact, it
//! binds each file from `<root>/artifacts/blobs` (v1.35.0 to v1.37.5 `server/container_create_linux.go`).

use speculaire_nri::create::Mount;

/// Why an image volume has no identity: its mount leads to no image of the runtime's store; an `Unverifiable` reason.
pub const UNIDENTIFIED: &str = "image volume without an image identity";

/// What precedes `<sandbox>/<target digest>` in the source of containerd's image volumes.
const CONTAINERD: &str = "/io.containerd.grpc.v1.cri/image-volumes/";

/// What precedes `<algorithm>/<hex>` in the source of a file of an OCI artifact on CRI-O.
const ARTIFACTS: &str = "/artifacts/blobs/";

/// What the mount of an image volume says of its image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Volume<'a> {
    /// containerd's: the hex of the image's target digest.
    Target(&'a str),
    /// CRI-O's: the image's top layer in its store.
    Layer(&'a str),
    /// CRI-O's, with a `subPath`: where it bound the path of the image.
    Bound(&'a str),
    /// Nothing that leads to an image.
    Unknown,
}

/// What `mount` says as a mount of containerd's; none when it is no image volume.
pub(crate) fn of_containerd<'a>(mount: &Mount<'a>) -> Option<Volume<'a>> {
    let (_, volume) = mount.source.split_once(CONTAINERD)?;
    let target = volume.split('/').nth(1).filter(|hex| !hex.is_empty());
    Some(target.map_or(Volume::Unknown, Volume::Target))
}

/// What `mount` says as a mount of CRI-O's; none when it is no image volume. CRI-O gives a container no overlay but
/// those of image volumes.
pub(crate) fn of_crio<'a>(mount: &Mount<'a>) -> Option<Volume<'a>> {
    if mount.kind != "overlay" {
        let artifact = mount
            .source
            .split_once(ARTIFACTS)
            .and_then(|(_, blob)| blob.split_once('/'))
            .is_some_and(|(_, hex)| is_hex(hex));
        return artifact.then_some(Volume::Unknown);
    }
    let lower = mount
        .options
        .iter()
        .find_map(|option| option.strip_prefix("lowerdir="))
        .and_then(|lower| lower.split(':').next());
    Some(lower.map_or(Volume::Unknown, |lower| {
        layer(lower).map_or(Volume::Bound(lower), Volume::Layer)
    }))
}

/// The layer of `path`, `<root>/overlay/<layer>/merged`.
fn layer(path: &str) -> Option<&str> {
    let (driver, layer) = path.strip_suffix("/merged")?.rsplit_once('/')?;
    (driver.ends_with("/overlay") && is_hex(layer)).then_some(layer)
}

/// Whether `text` is a SHA-256 in hex.
fn is_hex(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// The top layer of the image that `path` is bound from, in `mountinfo` (`proc_pid_mountinfo(5)`): the first `lowerdir`
/// of the overlay below the bind, `<root>/overlay/<layer>/diff` (go.podman.io/storage v1.63.0
/// `drivers/overlay/overlay.go`). The image's own mount is not looked for: CRI-O's storage makes its directory a private
/// mount, so the agent's unit does not see it. None when the bind is out of the agent's sight, as in a pod.
pub(crate) fn bound_layer<'a>(mountinfo: &'a str, path: &str) -> Option<&'a str> {
    // `<id> <parent> <major:minor> <root> <mount point> <options> … - <type> <source> <super options>`
    let bind = mountinfo
        .lines()
        .rfind(|line| line.split(' ').nth(4) == Some(path))?;
    let (_, filesystem) = bind.split_once(" - ")?;
    let mut fields = filesystem.split(' ');
    if fields.next() != Some("overlay") {
        return None;
    }
    let top = fields
        .nth(1)?
        .split(',')
        .find_map(|option| option.strip_prefix("lowerdir="))?
        .split(':')
        .next()?;
    // Relative to the directory of layers when the options would not fit a page.
    let directory = top.strip_suffix("/diff")?;
    let layer = directory
        .rsplit_once('/')
        .map_or(directory, |(_, layer)| layer);
    is_hex(layer).then_some(layer)
}

#[cfg(test)]
mod tests {
    use speculaire_nri::api;

    use super::*;

    const HEX: &str = "83334bbe806290da0ea8d4b3f0abaa320da9411a436337f48e0d42821ef2b0f5";

    fn mount(kind: &str, source: &str, options: &[&str]) -> api::Mount {
        api::Mount {
            destination: "/v".to_owned(),
            r#type: kind.to_owned(),
            source: source.to_owned(),
            options: options.iter().map(|&option| option.to_owned()).collect(),
        }
    }

    #[test]
    fn containerds_mount_names_the_target_digest_with_and_without_a_sub_path() {
        let base = "/run/containerd/io.containerd.grpc.v1.cri/image-volumes";
        for (source, volume) in [
            (format!("{base}/sandbox/{HEX}"), Some(Volume::Target(HEX))),
            (
                format!("{base}/sandbox/{HEX}/usr/bin"),
                Some(Volume::Target(HEX)),
            ),
            (format!("{base}/sandbox"), Some(Volume::Unknown)),
            (format!("{base}/sandbox/"), Some(Volume::Unknown)),
            ("/var/lib/kubelet/pods/p/volumes/v".to_owned(), None),
        ] {
            let mount = mount("bind", &source, &["rbind", "ro"]);
            assert_eq!(of_containerd(&(&mount).into()), volume, "{source}");
        }
    }

    #[test]
    fn crios_overlay_names_the_layer_or_where_a_sub_path_is_bound() {
        let root = "/var/lib/containers/storage";
        let bound = "/run/containers/storage/overlay-containers/c/userdata/subpath3664846724";
        let volumes = "/var/run/crio/image-volumes";
        let elsewhere = format!("/srv/{HEX}/merged");
        let not_hex = format!("/srv/overlay/{}/merged", "z".repeat(64));
        for (options, volume) in [
            (
                vec![format!("lowerdir={root}/overlay/{HEX}/merged:{volumes}")],
                Volume::Layer(HEX),
            ),
            (
                vec![format!("lowerdir={bound}:{volumes}")],
                Volume::Bound(bound),
            ),
            (
                vec!["lowerdir=/srv/overlay/short/merged".to_owned()],
                Volume::Bound("/srv/overlay/short/merged"),
            ),
            (
                vec![format!("lowerdir=/srv/{HEX}/merged")],
                Volume::Bound(&elsewhere),
            ),
            (vec![format!("lowerdir={not_hex}")], Volume::Bound(&not_hex)),
            (vec!["ro".to_owned()], Volume::Unknown),
            (Vec::new(), Volume::Unknown),
        ] {
            let options: Vec<&str> = options.iter().map(String::as_str).collect();
            let mount = mount("overlay", "overlay", &options);
            assert_eq!(of_crio(&(&mount).into()), Some(volume), "{options:?}");
        }
    }

    #[test]
    fn a_file_of_a_crio_artifact_is_an_image_volume_and_a_host_path_is_none() {
        let root = "/var/lib/containers/storage";
        for (source, volume) in [
            (
                format!("{root}/artifacts/blobs/sha256/{HEX}"),
                Some(Volume::Unknown),
            ),
            (format!("{root}/artifacts/blobs/sha256"), None),
            ("/srv/artifacts/blobs/build/output".to_owned(), None),
            ("/etc/hosts".to_owned(), None),
        ] {
            let mount = mount("bind", &source, &["bind", "ro"]);
            assert_eq!(of_crio(&(&mount).into()), volume, "{source}");
        }
    }

    /// The lines are those the agent's unit saw on CRI-O 1.37.5: no line has the image's own mount.
    #[test]
    fn a_bound_path_leads_to_the_top_layer_of_the_overlay_below_it() {
        let root = "/var/lib/containers/storage/overlay";
        let lower = "9".repeat(64);
        let mountinfo = format!(
            "1191 1190 254:1 {root} {root} ro,nosuid,relatime shared:318 - ext4 /dev/vda1 rw,discard\n\
             1075 1179 0:348 /bin /run/userdata/one ro,relatime shared:372 master:371 - overlay overlay \
             ro,lowerdir={root}/{HEX}/diff:{root}/{HEX}/empty,redirect_dir=on,nouserxattr\n\
             1076 1179 0:349 /etc /run/userdata/two ro,relatime shared:373 - overlay overlay \
             ro,lowerdir={root}/{HEX}/diff:{root}/{lower}/diff,redirect_dir=on\n\
             1077 1179 0:350 /etc /run/userdata/relative ro,relatime - overlay overlay \
             ro,lowerdir={HEX}/diff:{lower}/diff\n\
             1078 1179 0:351 / /run/userdata/other ro,relatime - overlay overlay ro,lowerdir=/srv/{HEX}/data\n\
             1079 1179 254:1 /srv /run/userdata/disk ro,relatime - ext4 /dev/vda1 rw,lowerdir={root}/{HEX}/diff\n"
        );
        for (path, layer) in [
            ("one", Some(HEX)),
            ("two", Some(HEX)),
            ("relative", Some(HEX)),
            ("other", None),
            ("disk", None),
            ("missing", None),
        ] {
            let path = format!("/run/userdata/{path}");
            assert_eq!(bound_layer(&mountinfo, &path), layer, "{path}");
        }
        assert_eq!(bound_layer("", "/run/userdata/one"), None);
    }
}
