#!/usr/bin/env python3
"""Run the Go Core SDK SA contract tests in a dedicated, loopback-only k3s lab.

All kubectl calls use the supplied kubeconfig. Credentials travel through stdin
and Kubernetes Secrets; reports contain only test states and fixed checkpoints.
"""
import argparse
import base64
import hashlib
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
import time
import uuid
from urllib.parse import urlsplit


def execute(args, *, data=None, timeout=40, env=None):
    result = subprocess.run(args, input=data, capture_output=True, timeout=timeout, env=env)
    if result.returncode:
        raise RuntimeError("command_failed:" + Path(args[0]).name)
    return result.stdout


def private_write(path, data):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(data)
    os.chmod(path, 0o600)


def verify_loopback_listener(endpoint):
    # A loopback URL alone does not prove that the underlying VM forwarder is
    # loopback-only. Colima can forward a wildcard guest listener to all host NICs.
    output = execute(["lsof", "-nP", "-iTCP:" + str(endpoint.port or 443), "-sTCP:LISTEN", "-Fn"])
    listeners = [line[1:] for line in output.decode().splitlines() if line.startswith("n")]
    if not listeners or any(not address.startswith(("127.0.0.1:", "[::1]:")) for address in listeners):
        raise RuntimeError("local_api_listener_must_bind_only_to_loopback")


def load_live_configuration(path):
    if path.stat().st_mode & 0o077:
        raise RuntimeError("live_configuration_requires_mode_0600")
    value = json.loads(path.read_text())
    namespace, cfg = value["namespace"], value["clientConfig"]
    if not re.fullmatch(r"idaas-sdk-local-[a-z0-9]{8,24}", namespace):
        raise RuntimeError("live_namespace_must_be_dedicated")
    allowed = {"idaasInstanceId", "clientId", "issuer", "tokenEndpoint", "scope", "openApiEndpoint", "developerApiEndpoint", "httpConfiguration", "authnConfiguration", "failureMode"}
    auth = cfg.get("authnConfiguration", {})
    if set(cfg) - allowed or set(auth) - {"identityType", "authnMethod", "clientDeployEnvironment", "applicationFederatedCredentialName"}:
        raise RuntimeError("live_configuration_must_not_contain_secrets_or_source_paths")
    if auth.get("identityType") != "CLIENT" or auth.get("authnMethod") != "oidc" or auth.get("clientDeployEnvironment") != "KUBERNETES" or cfg.get("failureMode") != "STRICT" or not auth.get("applicationFederatedCredentialName"):
        raise RuntimeError("live_configuration_requires_strict_kubernetes_oidc")
    http = cfg.get("httpConfiguration", {})
    if set(http) - {"connectTimeout", "readTimeout"}:
        raise RuntimeError("live_http_configuration_must_preserve_tls_verification")
    endpoint, issuer = urlsplit(cfg["tokenEndpoint"]), urlsplit(cfg["issuer"])
    if endpoint.scheme != "https" or issuer.scheme != "https" or endpoint.hostname != issuer.hostname or not re.fullmatch(r"[A-Za-z0-9.-]+", endpoint.hostname or "") or endpoint.username or endpoint.password or endpoint.query or endpoint.fragment or endpoint.hostname in {"localhost", "127.0.0.1"} or endpoint.port not in {None, 443}:
        raise RuntimeError("live_idaas_endpoint_requires_remote_https")
    if not cfg.get("clientId") or not cfg.get("idaasInstanceId") or not cfg.get("scope"):
        raise RuntimeError("live_configuration_is_incomplete")
    return namespace, cfg


def make_image(binary, destination, architecture):
    """Create a scratch OCI image archive, without a registry or a base image."""
    layer_buffer = io.BytesIO()
    with tarfile.open(fileobj=layer_buffer, mode="w") as archive:
        entry = tarfile.TarInfo("sdk-test")
        entry.mode, entry.size = 0o555, binary.stat().st_size
        with binary.open("rb") as stream:
            archive.addfile(entry, stream)
        for name in ["tmp", "etc"]:
            entry = tarfile.TarInfo(name)
            entry.type, entry.mode = tarfile.DIRTYPE, 0o755
            archive.addfile(entry)
    layer = layer_buffer.getvalue()
    digest = lambda value: "sha256:" + hashlib.sha256(value).hexdigest()
    config = json.dumps({
        "architecture": architecture, "os": "linux",
        "config": {"User": "10001:10001", "Entrypoint": ["/sdk-test"]},
        "rootfs": {"type": "layers", "diff_ids": [digest(layer)]},
    }, separators=(",", ":")).encode()
    manifest = json.dumps({
        "schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": digest(config), "size": len(config)},
        "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": digest(layer), "size": len(layer)}],
    }, separators=(",", ":")).encode()
    image_digest = digest(manifest)
    tag = "docker.io/library/idaas-core-local:" + hashlib.sha256(manifest).hexdigest()[:20]
    index = json.dumps({"schemaVersion": 2, "manifests": [{
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "digest": image_digest, "size": len(manifest),
        "platform": {"architecture": architecture, "os": "linux"},
        "annotations": {"org.opencontainers.image.ref.name": tag},
    }]}).encode()
    # The Docker archive manifest lets a Colima Docker-backed kubelet load the
    # same content without a registry; containerd consumes the OCI index.
    docker_manifest = json.dumps([{
        "Config": "blobs/sha256/" + hashlib.sha256(config).hexdigest(),
        "RepoTags": [tag],
        "Layers": ["blobs/sha256/" + hashlib.sha256(layer).hexdigest()],
    }]).encode()
    entries = {"oci-layout": b'{"imageLayoutVersion":"1.0.0"}', "index.json": index,
               "manifest.json": docker_manifest}
    for content in [layer, config, manifest]:
        entries["blobs/sha256/" + hashlib.sha256(content).hexdigest()] = content
    with tarfile.open(destination, "w") as archive:
        for name, content in entries.items():
            entry = tarfile.TarInfo(name)
            entry.size, entry.mode = len(content), 0o600
            archive.addfile(entry, io.BytesIO(content))
    os.chmod(destination, 0o600)
    return tag, image_digest


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--kubeconfig", type=Path, required=True)
    parser.add_argument("--artifacts", type=Path, required=True)
    parser.add_argument("--profile", default="idaas-sdk-lab")
    parser.add_argument("--rotation", action="store_true")
    parser.add_argument("--live-config", type=Path, help="Explicit non-secret config for a dedicated real IDaaS SA trust")
    args = parser.parse_args()
    root = args.artifacts.resolve()
    root.mkdir(parents=True, exist_ok=True)
    os.chmod(root, 0o700)
    live = load_live_configuration(args.live_config) if args.live_config else None
    if args.kubeconfig.stat().st_mode & 0o077:
        raise RuntimeError("kubeconfig_requires_mode_0600")
    base = ["kubectl", "--kubeconfig", str(args.kubeconfig.resolve()), "--request-timeout=15s"]

    def kube(*parts, body=None):
        return execute(base + list(parts), data=json.dumps(body).encode() if body is not None else None)

    configuration = json.loads(kube("config", "view", "--minify", "-o", "json"))
    endpoints = [urlsplit(x["cluster"]["server"]) for x in configuration["clusters"]]
    if len(endpoints) != 1 or endpoints[0].hostname not in ["127.0.0.1", "localhost", "::1"]:
        raise RuntimeError("only_loopback_kubernetes_endpoints_are_allowed")
    nodes = json.loads(kube("get", "nodes", "-o", "json"))["items"]
    if not nodes or any(args.profile not in node["metadata"]["name"] for node in nodes):
        raise RuntimeError("kubeconfig_does_not_target_the_dedicated_local_profile")
    verify_loopback_listener(endpoints[0])
    print("LOCAL_LAB_STAGE=local_cluster_verified", flush=True)
    repo = Path(__file__).resolve().parents[2]
    binary = root / "sdk-test"
    architecture = nodes[0]["status"]["nodeInfo"]["architecture"]
    if architecture not in ["arm64", "amd64"]:
        raise RuntimeError("unsupported_local_node_architecture")
    environment = dict(os.environ, GOTOOLCHAIN="go1.27.4", GOOS="linux", GOARCH=architecture, CGO_ENABLED="0", GOWORK="off")
    execute(["go", "test", "-c", "-tags", "integration localk8s", "-o", str(binary), "./integration"],
            timeout=60, env=environment) if Path.cwd() == repo else build_at_repo(repo, binary, environment)
    image, manifest_digest = make_image(binary, root / "sdk-test.oci.tar", architecture)
    runtime = nodes[0]["status"]["nodeInfo"]["containerRuntimeVersion"]
    import_command = (["docker", "image", "load"] if runtime.startswith("docker://") else
                      ["k3s", "ctr", "--namespace", "k8s.io", "images", "import", "-"])
    execute(["colima", "ssh", "--profile", args.profile, "--", "sudo"] + import_command,
            data=(root / "sdk-test.oci.tar").read_bytes(), timeout=60)
    print("LOCAL_LAB_STAGE=scratch_test_image_imported", flush=True)
    namespace = live[0] if live else "idaas-sdk-local-" + uuid.uuid4().hex[:8]
    labels = {"app.kubernetes.io/managed-by": "idaas-sdk-local-test"}
    kube("create", "-f", "-", body={"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": namespace, "labels": labels}})
    for name in ["sdk-client", "different-client"]:
        kube("create", "-f", "-", body={"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": name, "namespace": namespace}, "automountServiceAccountToken": False})
    audience = "idaas-core-local"

    def request_token(account, aud):
        result = json.loads(kube("create", "--raw", "/api/v1/namespaces/" + namespace + "/serviceaccounts/" + account + "/token", "-f", "-", body={
            "apiVersion": "authentication.k8s.io/v1", "kind": "TokenRequest", "spec": {"audiences": [aud], "expirationSeconds": 1200}}))
        return result["status"]["token"]

    tokens = {"valid": request_token("sdk-client", audience), "rotated": request_token("sdk-client", audience),
              "wrong-audience": request_token("sdk-client", "different-audience"), "wrong-subject": request_token("different-client", audience)}
    discovery = json.loads(kube("get", "--raw", "/.well-known/openid-configuration"))
    jwks = json.loads(kube("get", "--raw", "/openid/v1/jwks"))
    fixture = {"issuer": discovery["issuer"], "audience": audience, "subject": "system:serviceaccount:" + namespace + ":sdk-client",
               "jwksFile": "/lab/public/jwks.json", "validFile": "/lab/tokens/valid", "rotatedFile": "/lab/tokens/rotated",
               "wrongAudienceFile": "/lab/tokens/wrong-audience", "wrongSubjectFile": "/lab/tokens/wrong-subject"}
    public_data = {"jwks.json": json.dumps(jwks)}
    live_ips, live_host = [], None
    if live:
        fixture["clientConfig"] = live[1]
        live_host = urlsplit(live[1]["tokenEndpoint"]).hostname
        # Pin only verified DNS answers for the configured HTTPS hostname. TLS
        # still verifies that hostname; the Pod needs no general DNS egress.
        resolver = "import json,socket,sys; print(json.dumps(sorted({x[4][0] for x in socket.getaddrinfo(sys.argv[1],443,socket.AF_INET,socket.SOCK_STREAM)})))"
        live_ips = json.loads(execute(["colima", "ssh", "--profile", args.profile, "--", "python3", "-c", resolver, live_host]))
        if not live_ips or any(not ipaddress.ip_address(ip).is_global for ip in live_ips):
            raise RuntimeError("live_idaas_requires_public_ipv4_dns_answers")
        public_data["ca-certificates.crt"] = execute(["colima", "ssh", "--profile", args.profile, "--", "cat", "/etc/ssl/certs/ca-certificates.crt"]).decode()
    public_data["fixture.json"] = json.dumps(fixture)
    kube("create", "-f", "-", body={"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "public-trust", "namespace": namespace},
         "data": public_data})
    kube("create", "-f", "-", body={"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "short-lived-sa-fixtures", "namespace": namespace},
         "type": "Opaque", "data": {name: base64.b64encode(value.encode()).decode() for name, value in tokens.items()}})
    tokens.clear()
    kube("create", "-f", "-", body={"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": {"name": "deny-network", "namespace": namespace},
         "spec": {"podSelector": {}, "policyTypes": ["Ingress", "Egress"], "ingress": [], "egress": [{"to": [{"ipBlock": {"cidr": ip + "/32"}} for ip in live_ips], "ports": [{"protocol": "TCP", "port": 443}]}] if live else []}})
    pod = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "sdk-test", "namespace": namespace, "labels": labels}, "spec": {
        "serviceAccountName": "sdk-client", "automountServiceAccountToken": False, "restartPolicy": "Never", "activeDeadlineSeconds": 1700 if live else 1000,
        "securityContext": {"runAsNonRoot": True, "runAsUser": 10001, "runAsGroup": 10001, "fsGroup": 10001, "seccompProfile": {"type": "RuntimeDefault"}},
        "containers": [{"name": "sdk", "image": image, "imagePullPolicy": "Never", "args": ["-test.v", "-test.run", "^TestLiveKubernetes" if live else "^TestLocalKubernetes", "-test.timeout", "27m" if live else "14m"],
            "env": [{"name": "IDAAS_LOCAL_K8S_FIXTURE", "value": "/lab/public/fixture.json"}, {"name": "IDAAS_LOCAL_K8S_ROTATION", "value": "on" if args.rotation else "off"}],
            "securityContext": {"readOnlyRootFilesystem": True, "allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}},
            "resources": {"requests": {"cpu": "100m", "memory": "64Mi"}, "limits": {"cpu": "1", "memory": "256Mi"}},
            "volumeMounts": [{"name": "public", "mountPath": "/lab/public", "readOnly": True}, {"name": "tokens", "mountPath": "/lab/tokens", "readOnly": True},
                             {"name": "projected-sa", "mountPath": "/var/run/secrets/kubernetes.io/serviceaccount", "readOnly": True}, {"name": "tmp", "mountPath": "/tmp"}]}],
        "volumes": [{"name": "public", "configMap": {"name": "public-trust"}}, {"name": "tokens", "secret": {"secretName": "short-lived-sa-fixtures", "defaultMode": 0o440}},
                    {"name": "tmp", "emptyDir": {"sizeLimit": "64Mi"}}, {"name": "projected-sa", "projected": {"defaultMode": 0o400,
                     "sources": [{"serviceAccountToken": {"audience": audience, "expirationSeconds": 600, "path": "token"}}]}}]}}
    if live:
        pod["spec"]["hostAliases"] = [{"ip": ip, "hostnames": [live_host]} for ip in live_ips]
        pod["spec"]["containers"][0]["args"].append("-test.failfast")
        pod["spec"]["containers"][0]["env"] += [{"name": "IDAAS_LIVE_K8S", "value": "on"}, {"name": "SSL_CERT_FILE", "value": "/lab/public/ca-certificates.crt"}]
    kube("create", "-f", "-", body=pod)
    ledger = {"profile": args.profile, "kubeconfigFile": str(args.kubeconfig.resolve()), "namespace": namespace, "pod": "sdk-test", "image": image,
              "imageManifestSHA256": manifest_digest, "remoteACKChanged": False, "remoteEIAMChanged": False, "status": "running", "realKubernetesTokenRequest": True,
              "realIDaaSEndpoint": bool(live), "endpointIPv4": live_ips, "nodeRuntime": runtime}
    private_write(root / "ledger.json", json.dumps(ledger, indent=2).encode())
    print("LOCAL_LAB_STAGE=isolated_test_pod_created", flush=True)
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        state = json.loads(kube("get", "pod", "sdk-test", "-n", namespace, "-o", "json"))
        if state.get("status", {}).get("phase") in ["Running", "Succeeded", "Failed"]:
            break
        time.sleep(1)
    else:
        status = state.get("status", {}).get("containerStatuses", [])
        ledger["status"] = "pod-start-failed"
        ledger["waitingReasons"] = [x.get("state", {}).get("waiting", {}).get("reason") for x in status]
        private_write(root / "ledger.json", json.dumps(ledger, indent=2).encode())
        raise RuntimeError("local_test_pod_did_not_start")
    log_base = ["kubectl", "--kubeconfig", str(args.kubeconfig.resolve()), "--request-timeout=0"]
    process = subprocess.Popen(log_base + ["logs", "--follow", "sdk-test", "-n", namespace], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    results, stages = {}, []
    for line in process.stdout:
        result = re.search(r"--- (PASS|FAIL|SKIP): (Test(?:Local|Live)Kubernetes[A-Za-z0-9_/-]*) \(([0-9.]+)s\)", line)
        if result:
            name = result[2]
            results[name] = {"status": result[1], "elapsedSeconds": float(result[3])}
            print(json.dumps({"test": name, **results[name]}), flush=True)
        checkpoint = re.search(r"LOCAL_K8S_STAGE=([a-z_]+)", line)
        if checkpoint:
            stages.append(checkpoint[1])
            print("LOCAL_K8S_STAGE=" + checkpoint[1], flush=True)
        progress = re.search(r"LOCAL_K8S_PROGRESS_SECONDS=([0-9]+)", line)
        if progress:
            print("LOCAL_K8S_PROGRESS_SECONDS=" + progress[1], flush=True)
    process.wait(timeout=20)
    final = json.loads(kube("get", "pod", "sdk-test", "-n", namespace, "-o", "json"))
    container_status = final.get("status", {}).get("containerStatuses", [])
    terminated = [x["state"]["terminated"] for x in container_status if "terminated" in x.get("state", {})]
    finish_deadline = time.monotonic() + 10
    while not terminated and time.monotonic() < finish_deadline:
        time.sleep(0.5)
        final = json.loads(kube("get", "pod", "sdk-test", "-n", namespace, "-o", "json"))
        terminated = [x["state"]["terminated"] for x in final.get("status", {}).get("containerStatuses", []) if "terminated" in x.get("state", {})]
    required = ["TestLiveKubernetesServiceAccountContract" if live else "TestLocalKubernetesServiceAccountContract"]
    if args.rotation:
        required.append("TestLiveKubernetesNaturalRotation" if live else "TestLocalKubernetesProjectedTokenRotation")
    passed = bool(terminated) and all(results.get(name, {}).get("status") == "PASS" for name in required) and not any(x["status"] == "FAIL" for x in results.values()) and all(x.get("exitCode") == 0 for x in terminated)
    ledger.update(status="passed" if passed else "failed", results=results, checkpoints=stages, rawOutputSaved=False,
                  containerExitCodes=[x.get("exitCode") for x in terminated], podPhase=final.get("status", {}).get("phase"))
    private_write(root / "ledger.json", json.dumps(ledger, indent=2).encode())
    print("LOCAL_LAB_RESULT=" + ledger["status"], flush=True)
    return 0 if passed else 1


def build_at_repo(repo, binary, environment):
    result = subprocess.run(["go", "test", "-c", "-tags", "integration localk8s", "-o", str(binary), "./integration"], cwd=repo,
                            env=environment, capture_output=True, timeout=60)
    if result.returncode:
        raise RuntimeError("local_test_binary_build_failed")


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (RuntimeError, subprocess.TimeoutExpired, OSError, ValueError, KeyError) as failure:
        print("LOCAL_LAB_FAILURE_CLASS=" + type(failure).__name__, flush=True)
        if isinstance(failure, RuntimeError):
            # Only fixed diagnostics generated by this runner, never CLI output.
            print("LOCAL_LAB_FAILURE=" + str(failure), flush=True)
        raise SystemExit(1)
