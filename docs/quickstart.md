# Quickstart

From nothing to a cluster whose nodes pull from each other and refuse an unsigned image, in about ten minutes. You need Docker, [kind](https://kind.sigs.k8s.io/), `kubectl`, Helm 3.8 or later, `curl` and `jq`; kind's node image must run a Kubernetes minor of [`support.md`](support.md). A kubeadm cluster on containerd works too: use its node names in place of kind's, and skip step 1. [`install.md`](install.md) covers CRI-O, the systemd unit and a production setup.

e2e runs this page as written (`e2e/tests/quickstart.rs`): an edit here fails it until the test agrees.

## 1. Create a cluster

A control plane, which runs the reflector, and two workers, which pull from each other. The patch keeps the layers containerd unpacks, which a node serves its peers, and points containerd at the directory where the mirror entry goes; the agent refuses to start without either (D270):

```sh
kind create cluster --name speculaire --config - <<'EOF'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
nodes:
  - role: control-plane
  - role: worker
  - role: worker
containerdConfigPatches:
  - |-
    [plugins."io.containerd.grpc.v1.cri".containerd]
      discard_unpacked_layers = false
    [plugins."io.containerd.grpc.v1.cri".registry]
      config_path = "/etc/containerd/certs.d"
EOF
```

kind's node image ships `/etc/containerd` as `0644`, a directory that root without capabilities, as the chart's containers run, cannot enter. Give it the usual `0755`:

```sh
for node in $(kind get nodes --name speculaire); do docker exec "$node" chmod 0755 /etc/containerd; done
```

## 2. Install the chart

[`examples/quickstart-values.yaml`](examples/quickstart-values.yaml) leaves the gate in `audit`, which lets every container start and logs what `enforce` would refuse, turns audit events on, exempts the cluster's own namespaces, and points the agents at the reflector on the control-plane node, at its address:

```sh
curl -fsSLO https://raw.githubusercontent.com/foulsystem/speculaire/v0.3.1/docs/examples/quickstart-values.yaml
```

```sh
reflector=$(kubectl get node speculaire-control-plane --output jsonpath='{.status.addresses[?(@.type=="InternalIP")].address}')
sed "s/REFLECTOR_IP/$reflector/g" quickstart-values.yaml >values.yaml
helm install speculaire oci://ghcr.io/spnngl/charts/speculaire --version 0.11.1 \
  --namespace kube-system --values values.yaml --wait
```

The chart runs a reflector on the control-plane node and an agent on each worker. On each node, an init container runs `speculaire configure`, which sends the runtime's pulls through the agent's mirror and registers the agent's gate with the runtime's NRI. This throwaway cluster uses `kube-system`; on a real one, install into a namespace of its own ([`install.md` § Helm chart](install.md#helm-chart), D303).

## 3. Check the agents

`/readyz` answers `200` once the agent serves its mirror and its gate, and `503` before. The API server reaches it on the agent's status port, 7482; the command prints nothing when the agent is ready, and `Error from server (ServiceUnavailable)` when it is not:

```sh
agent() { kubectl get pods --namespace kube-system --selector app.kubernetes.io/name=speculaire \
  --field-selector "spec.nodeName=$1" --output jsonpath='{.items[0].metadata.name}'; }
status() { kubectl get --raw "/api/v1/namespaces/kube-system/pods/$(agent "$1"):7482/proxy$2"; }
status speculaire-worker /readyz
```

A ready agent may not stream to the reflector yet: one that started before the reflector waits up to 10 s between its attempts (D275), and its pulls go to upstream until then. Wait until each worker's agent streams, `speculaire_reflector_connected` at `1`; `connected` fails, naming the node, when its agent does not within 90 s:

```sh
connected() {
  for attempt in $(seq 45); do
    status "$1" /metrics | grep '^speculaire_reflector_connected{.*} 1$' >/dev/null && return
    sleep 2
  done
  echo "$1: the agent does not stream to the reflector after 90 s" >&2
  return 1
}
connected speculaire-worker
connected speculaire-worker2
```

## 4. Pull from a peer

Run a pod on the first worker, then the same image on the second. The second worker's agent asks the reflector who holds the image, and fetches it from the first:

```sh
kubectl run first --image=busybox:1.37 --overrides='{"spec":{"nodeName":"speculaire-worker"}}' -- sleep 3600
kubectl wait --for=condition=Ready pod/first --timeout=120s
kubectl run second --image=busybox:1.37 --overrides='{"spec":{"nodeName":"speculaire-worker2"}}' -- sleep 3600
kubectl wait --for=condition=Ready pod/second --timeout=120s
```

On the second worker, `speculaire_peer_fetches_total{result="ok"}` counts what the agent received whole from its peers and checked against its digest, and `speculaire_mirror_bytes_total{source="peer"}` the bytes of it the runtime pulled:

```sh
status speculaire-worker2 /metrics \
  | grep -E '^speculaire_(peer_fetches_total\{result="ok"|mirror_bytes_total\{source="peer")'
```

## 5. Read an audit event

No policy matches busybox yet, and `gate.unmatched` is `deny`: in `audit`, the gate let the container start and logged what `enforce` would have done, `"result":"unmatched"`:

```sh
kubectl logs --namespace kube-system "$(agent speculaire-worker)" \
  | jq -c 'select(.target == "speculaire::audit" and .fields.pod == "first") | .fields'
```

[`operations.md` § Audit events](operations.md#audit-events) names each field.

## 6. Require a signature and enforce

A policy that requires busybox to be signed by a GitHub Actions workflow of `docker-library`, which no busybox image is:

```sh
cat >policy.yaml <<'EOF'
apiVersion: policy.sigstore.dev/v1beta1
kind: ClusterImagePolicy
metadata:
  name: busybox
spec:
  images:
  - glob: docker.io/library/busybox
  authorities:
  - keyless:
      identities:
      - issuer: https://token.actions.githubusercontent.com
        subjectRegExp: https://github\.com/docker-library/.+
EOF
```

[`policy.md`](policy.md) describes the format. Give the agents the policy and turn on `enforce`; the agents read both again without a restart:

```sh
sed 's/mode = "audit"/mode = "enforce"/' values.yaml >enforce.yaml
helm upgrade speculaire oci://ghcr.io/spnngl/charts/speculaire --version 0.11.1 \
  --namespace kube-system --values enforce.yaml --set-file config.policy=policy.yaml --wait
```

The kubelet updates the pods' copy of the config within about a minute and a half, and the agents read it within 10 s. A change of the pods has the kubelet update it at once:

```sh
kubectl annotate pods --namespace kube-system --selector app.kubernetes.io/name=speculaire --overwrite \
  speculaire/synced="$(date +%s)"
sleep 30
```

## 7. See an unsigned image refused

The running pods stay: the gate decides when a container is created. A new one is refused:

```sh
kubectl run third --image=busybox:1.37 --overrides='{"spec":{"nodeName":"speculaire-worker"}}' -- sleep 3600
```

The kubelet reports the gate's refusal as the container's creation error, and retries it with a backoff. The first attempt may be refused with `verification pending`, while the agent looks for busybox's signatures ([`operations.md` § Rejection reasons](operations.md#rejection-reasons)); a later one with `rejected: no signature`:

```sh
for attempt in $(seq 24); do
  kubectl get pod third --output jsonpath='{.status.containerStatuses[0].state.waiting.message}{"\n"}' \
    | grep 'rejected: ' && break
  sleep 5
done
```

The audit event names the policy and the reason:

```sh
kubectl logs --namespace kube-system "$(agent speculaire-worker)" \
  | jq -c 'select(.target == "speculaire::audit" and .fields.pod == "third") | .fields' | tail -n 1
```

## Next

- [`install.md`](install.md): the values per runtime, upgrades, the systemd unit, removal.
- [`operations.md` § Before turning on `enforce`](operations.md#before-turning-on-enforce): what a node needs before the runtime requires the gate.
- [`configuration.md`](configuration.md): the settings by task.

Delete the cluster:

```sh
kind delete cluster --name speculaire
```
