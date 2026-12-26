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

/// The layer whose mount `path` is bound from, in `mountinfo` (`proc_pid_mountinfo(5)`): the one mounted from the same
/// device, as each overlay is a device of its own. None when the mount is out of the agent's sight, as in a pod.
pub(crate) fn bound_layer<'a>(mountinfo: &'a str, path: &str) -> Option<&'a str> {
    // `<id> <parent> <major:minor> <root> <mount point> …`
    let mounts = || {
        mountinfo.lines().filter_map(|line| {
            let mut fields = line.split(' ').skip(2);
            Some((fields.next()?, fields.next()?, fields.next()?))
        })
    };
    let (bound, ..) = mounts().rfind(|&(.., point)| point == path)?;
    mounts()
        .filter(|&(device, root, _)| device == bound && root == "/")
        .find_map(|(.., point)| layer(point))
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
        for (options, volume) in [
            (
                vec![format!("lowerdir={root}/overlay/{HEX}/merged:{volumes}")],
                Volume::Layer(HEX),
            ),
            (
                vec![format!("lowerdir={bound}:{volumes}")],
                Volume::Bound(bound),
            ),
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

    #[test]
    fn a_bound_path_leads_to_the_layer_mounted_from_its_device() {
        let root = "/var/lib/containers/storage/overlay";
        let other = "9".repeat(64);
        let mountinfo = format!(
            "1291 1290 0:180 / {root}/{other}/merged ro,relatime shared:319 - overlay overlay rw\n\
             1300 1290 0:333 / {root}/{HEX}/merged ro,relatime shared:377 - overlay overlay ro\n\
             1329 1278 0:333 /bin /run/userdata/subpath1 ro,relatime shared:378 - overlay overlay ro\n\
             1330 1278 254:1 /srv /run/userdata/subpath2 ro,relatime - ext4 /dev/vda1 rw\n"
        );
        assert_eq!(bound_layer(&mountinfo, "/run/userdata/subpath1"), Some(HEX));
        assert_eq!(bound_layer(&mountinfo, "/run/userdata/subpath2"), None);
        assert_eq!(bound_layer(&mountinfo, "/run/userdata/subpath3"), None);
        assert_eq!(bound_layer("", "/run/userdata/subpath1"), None);
    }
}
