# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

# D35's reset of a node, run in its host namespaces: no mirror, no bench image, a cold page cache. check.sh then
# checks what it left.
set -euo pipefail

if systemctl cat speculaire.service >/dev/null 2>&1; then
    systemctl disable --now speculaire.service >/dev/null 2>&1
fi
# The bench's install, in /opt/bin (D236), or the release assets' one, which `just e2e-up` makes (D69): both configure the
# same entries.
for bin in /opt/bin/speculaire /usr/bin/speculaire; do
    if [[ -x "$bin" ]]; then
        "$bin" unconfigure >/dev/null
        break
    fi
done
# Only what exists: an rm in the read-only /usr of Flatcar fails.
for path in /opt/bin/speculaire /etc/systemd/system/speculaire.service /usr/bin/speculaire \
    /usr/lib/systemd/system/speculaire.service /etc/speculaire /var/lib/speculaire /var/lib/spegel; do
    if [[ -e "$path" ]]; then
        rm -rf "$path"
    fi
done
systemctl daemon-reload

images="$(crictl images | awk '$1 == "ghcr.io/spegel-org/benchmark" { print $3 }')"
if [[ -n "$images" ]]; then
    # One ID per word.
    # shellcheck disable=SC2086
    crictl rmi $images >/dev/null
fi

# containerd's garbage collector removes the blobs of a removed image a moment later.
for _ in $(seq 30); do
    [[ "$(ctr -n k8s.io content ls | grep -c 'spegel-org/benchmark' || true)" == 0 ]] && break
    sleep 1
done

sync
echo 3 >/proc/sys/vm/drop_caches
