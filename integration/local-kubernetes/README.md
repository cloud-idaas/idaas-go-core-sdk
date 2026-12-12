# Local Kubernetes ServiceAccount integration lab

This lab uses a real local Kubernetes API server and kubelet with a simulated
IDaaS endpoint that verifies SA signatures and claims. For real IDaaS tests, use
`--live-config` below. Simulated results do not validate ACK networking or EIAM trust.

Use a dedicated Colima profile and kubeconfig. The runner requires loopback-only
API access and the expected local node, creates an isolated namespace and restricts
Pod privileges and egress. Tokens are not passed through command arguments.
The scratch test image is built from the local Go test binary; no base image is needed.

## Requirements

- An isolated Colima profile running k3s, with its API server reachable only over
  the host loopback interface. The examples use `idaas-sdk-lab` and port `16443`.
- Go 1.27.5 for the executed test binary, Python 3, `kubectl`, `lsof`, and `colima`.
  The Go test source also compiles with the repository's Go 1.18 minimum.
- Enough space for the VM, its official k3s/Colima images, and a test binary.

Do not point this runner at a real ACK kubeconfig. The loopback and node-name
checks deliberately reject that configuration before creating resources.

## Start an isolated local profile

Choose an artifact directory outside Git and restrict it to your account. Keep
`KUBECONFIG` scoped to this command so Colima does not merge into another cluster's
configuration. `--activate=false` also preserves your active context.

```sh
umask 077
IDAAS_LAB_ROOT="$HOME/.cloud_idaas/sdk-integration/local-kubernetes-lab"
mkdir -p "$IDAAS_LAB_ROOT"
chmod 700 "$IDAAS_LAB_ROOT"
KUBECONFIG="$IDAAS_LAB_ROOT/kubeconfig" colima start idaas-sdk-lab \
  --activate=false --ssh-config=false --mount none \
  --cpus 2 --memory 3 --disk 12 --root-disk 12 \
  --runtime containerd --port-forwarder none \
  --kubernetes --k3s-listen-port 16443
```

Disable Colima's wildcard port forwarding: some versions map wildcard guest
listeners to every host interface. Loopback-only component forwards may remain.
Connect this local VM's API to host
loopback through its existing SSH connection:

```sh
colima ssh-config --profile idaas-sdk-lab > "$IDAAS_LAB_ROOT/ssh.config"
chmod 600 "$IDAAS_LAB_ROOT/ssh.config"
ssh -F "$IDAAS_LAB_ROOT/ssh.config" -N -f -o ExitOnForwardFailure=yes \
  -L 127.0.0.1:16443:127.0.0.1:16443 colima-idaas-sdk-lab
lsof -nP -iTCP:16443 -sTCP:LISTEN
```

The listener must be `127.0.0.1:16443`, never `*:16443` or `0.0.0.0:16443`.
Keep this connection scoped to the dedicated local VM.

Select the lab context **in that dedicated file** if it has no current context:

```sh
kubectl --kubeconfig "$IDAAS_LAB_ROOT/kubeconfig" config use-context colima-idaas-sdk-lab
kubectl --kubeconfig "$IDAAS_LAB_ROOT/kubeconfig" config set-cluster colima-idaas-sdk-lab \
  --server=https://127.0.0.1:16443
chmod 600 "$IDAAS_LAB_ROOT/kubeconfig"
```

The example assumes a fresh profile. Colima retains an existing profile's runtime
and may retain its original guest API port even when a new listen port is passed.
When reusing a profile, verify the actual guest API port and the host loopback
endpoint. Keep TLS verification enabled and use only the dedicated kubeconfig.

## Execute

From the SDK repository root:

```sh
# Fast source-selection, real SA signature, negative and atomic-replacement cases.
python3 integration/local-kubernetes/run.py \
  --kubeconfig "$IDAAS_LAB_ROOT/kubeconfig" \
  --artifacts "$IDAAS_LAB_ROOT/short" --profile idaas-sdk-lab

# Also wait for kubelet to replace a real 600-second projected SA token and for
# the initial token to expire. This usually takes about ten minutes.
python3 integration/local-kubernetes/run.py \
  --kubeconfig "$IDAAS_LAB_ROOT/kubeconfig" \
  --artifacts "$IDAAS_LAB_ROOT/rotation" --profile idaas-sdk-lab --rotation
```

The runner records status, progress, namespace, image digest and exit codes, not
raw diagnostics or credentials. Required tests must complete and pass; SKIP or a
still-running container is not success.

## Connect the local cluster to real IDaaS

The `--live-config` option runs `TestLiveKubernetes*` against a real HTTPS IDaaS
endpoint. It never starts the simulated token endpoint. Before running, register
the local API server's public JWKS and exact issuer as a dedicated static-JWKS
OIDC provider in the test instance. Bind a dedicated application federated
credential to the exact `system:serviceaccount:<namespace>:sdk-client` subject
and the audience `idaas-core-local`. Keep existing application policies and
token lifetimes. No public Kubernetes endpoint is needed.

Create a mode-600 configuration outside Git with this structure (all values are
non-secret; client secrets, private keys and source-file paths are rejected):

```json
{
  "namespace": "idaas-sdk-local-12345678",
  "clientConfig": {
    "idaasInstanceId": "<test-instance>",
    "clientId": "<test-application>",
    "issuer": "https://<idaas-domain>/<oauth-path>",
    "tokenEndpoint": "https://<idaas-domain>/<oauth-path>/token",
    "scope": "<existing-authorized-scope>",
    "failureMode": "STRICT",
    "authnConfiguration": {
      "identityType": "CLIENT",
      "authnMethod": "oidc",
      "clientDeployEnvironment": "KUBERNETES",
      "applicationFederatedCredentialName": "<dedicated-sa-binding>"
    }
  }
}
```

```sh
python3 integration/local-kubernetes/run.py \
  --kubeconfig "$IDAAS_LAB_ROOT/kubeconfig" \
  --artifacts "$IDAAS_LAB_ROOT/live" --profile idaas-sdk-lab \
  --live-config /absolute/path/outside/git/live-config.json --rotation
```

Use a fresh dedicated namespace for each independent run, matching the remote
subject binding. To retry a failed run, inspect its ledger and ownership label
before removing only that failed local test namespace; retain remote trust
configuration. Fresh TokenRequests will then replace expired fixtures.

The runner pins the configured IDaaS hostname to its current public IPv4 DNS
answers from the VM, preserves hostname and certificate verification, and permits
Pod egress only to those addresses over TCP 443. The scratch Pod uses the VM's
public system CA bundle; no cloud management credentials enter the Pod.

The real tests verify source selection, actual OAuth rejection, file replacement,
and cache reuse. With `--rotation`, the same provider naturally waits across the
initial real IDaaS token's expiry, proves a refreshed request used a rotated SA,
and submits the saved original SA after expiry for real server rejection. A
1200-second IDaaS lifetime takes about twenty minutes. No clocks or responses are
modified. Failure stops later cases; a skipped long test is not acceptance.

An access-control/challenge HTML page is a failed integration attempt, even if
its HTTP status is 200. The runner records a fixed challenge checkpoint without
saving raw HTML, requests, or credentials. Restore normal authorized API access
through the existing environment controls before retrying.

Fast cases cover source precedence, missing sources, invalid tokens, caching and
atomic file replacement. Rotation uses natural time: the rotated SA remains
usable across the original SA's expiry, and the expired original is rejected.

## Validation and lifecycle

```sh
python3 -m unittest discover -s integration/local-kubernetes -p test_run.py
go test -tags 'integration localk8s' -run '^TestLocalKubernetes' ./integration
```

Without the explicit lab fixture variable the Go lab tests skip. Normal unit
builds exclude them entirely. The Python safety tests do not need a running VM.

The runner leaves the local namespace and terminated Pod for inspection.
Retain remote trust configuration, and remove only owned test resources after
checking the ledger. Stop the dedicated profile when finished:

```sh
colima stop idaas-sdk-lab
```

References: [Kubernetes projected SA tokens](https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/)
and [Colima](https://github.com/abiosoft/colima).
