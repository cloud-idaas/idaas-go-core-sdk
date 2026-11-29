"""Safety and image-format checks for the local-only Kubernetes test runner."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest import mock

specification = importlib.util.spec_from_file_location("local_kubernetes_runner", Path(__file__).with_name("run.py"))
runner = importlib.util.module_from_spec(specification)
specification.loader.exec_module(runner)


class RunnerSafetyTests(unittest.TestCase):
    def live_config(self):
        return {"namespace": "idaas-sdk-local-12345678", "clientConfig": {
            "idaasInstanceId": "idaas_test", "clientId": "app_test", "scope": "test|read", "failureMode": "STRICT",
            "issuer": "https://idaas.example/issuer", "tokenEndpoint": "https://idaas.example/token",
            "authnConfiguration": {"identityType": "CLIENT", "authnMethod": "oidc", "clientDeployEnvironment": "KUBERNETES", "applicationFederatedCredentialName": "dedicated-test"}}}

    def load_live(self, value):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "config.json"
            runner.private_write(path, json.dumps(value).encode())
            return runner.load_live_configuration(path)

    def test_live_configuration_accepts_only_explicit_nonsecret_sa_configuration(self):
        value = self.live_config()
        namespace, cfg = self.load_live(value)
        self.assertEqual(namespace, value["namespace"])
        self.assertEqual(cfg["clientId"], "app_test")

    def test_live_configuration_rejects_credentials_and_source_paths(self):
        for field in ["clientSecret", "oidcTokenFilePath"]:
            with self.subTest(field=field):
                value = self.live_config()
                value["clientConfig"]["authnConfiguration"][field] = "not-for-a-configmap"
                with self.assertRaisesRegex(RuntimeError, "must_not_contain_secrets"):
                    self.load_live(value)

    def test_live_configuration_rejects_disabled_tls_and_unrelated_namespaces(self):
        value = self.live_config()
        value["clientConfig"]["httpConfiguration"] = {"unsafeIgnoreSSLCert": True}
        with self.assertRaisesRegex(RuntimeError, "preserve_tls"):
            self.load_live(value)
        value = self.live_config()
        value["namespace"] = "default"
        with self.assertRaisesRegex(RuntimeError, "namespace_must_be_dedicated"):
            self.load_live(value)

    def test_live_configuration_rejects_insecure_or_embedded_auth_endpoint(self):
        for endpoint in ["http://idaas.example/token", "https://user:password@idaas.example/token", "https://127.0.0.1/token"]:
            with self.subTest(endpoint=endpoint):
                value = self.live_config()
                value["clientConfig"]["tokenEndpoint"] = endpoint
                with self.assertRaisesRegex(RuntimeError, "remote_https"):
                    self.load_live(value)

    def test_loopback_url_does_not_allow_a_wildcard_api_listener(self):
        with mock.patch.object(runner, "execute", return_value=b"p123\nn*:16443\n"):
            with self.assertRaisesRegex(RuntimeError, "listener_must_bind_only_to_loopback"):
                runner.verify_loopback_listener(runner.urlsplit("https://127.0.0.1:16443"))

    def test_local_ipv4_and_ipv6_listeners_are_accepted(self):
        with mock.patch.object(runner, "execute", return_value=b"p123\nn127.0.0.1:16443\nn[::1]:16443\n"):
            runner.verify_loopback_listener(runner.urlsplit("https://localhost:16443"))

    def test_scratch_image_contains_exact_binary_and_valid_content_digests(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            binary = root / "driver"
            binary.write_bytes(b"local test binary without credentials")
            archive_path = root / "image.tar"
            reference, expected_manifest_digest = runner.make_image(binary, archive_path, "arm64")
            with tarfile.open(archive_path) as archive:
                index = json.load(archive.extractfile("index.json"))
                descriptor = index["manifests"][0]
                self.assertEqual(descriptor["digest"], expected_manifest_digest)
                self.assertEqual(descriptor["annotations"]["org.opencontainers.image.ref.name"], reference)
                manifest_bytes = archive.extractfile("blobs/sha256/" + descriptor["digest"].split(":")[1]).read()
                self.assertEqual("sha256:" + hashlib.sha256(manifest_bytes).hexdigest(), descriptor["digest"])
                manifest = json.loads(manifest_bytes)
                config = json.load(archive.extractfile("blobs/sha256/" + manifest["config"]["digest"].split(":")[1]))
                self.assertEqual(config["architecture"], "arm64")
                self.assertEqual(config["config"]["User"], "10001:10001")
                self.assertEqual(config["config"]["Entrypoint"], ["/sdk-test"])
                layer = archive.extractfile("blobs/sha256/" + manifest["layers"][0]["digest"].split(":")[1]).read()
                self.assertEqual("sha256:" + hashlib.sha256(layer).hexdigest(), config["rootfs"]["diff_ids"][0])
                with tarfile.open(fileobj=runner.io.BytesIO(layer)) as filesystem:
                    self.assertEqual(set(filesystem.getnames()), {"sdk-test", "tmp", "etc"})
                    self.assertEqual(filesystem.extractfile("sdk-test").read(), binary.read_bytes())
            self.assertEqual(archive_path.stat().st_mode & 0o777, 0o600)

    def test_private_artifact_write_restricts_existing_file_permissions(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "artifact.json"
            path.write_bytes(b"stale")
            os.chmod(path, 0o644)
            runner.private_write(path, b"new state")
            self.assertEqual(path.read_bytes(), b"new state")
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def assert_guard_stops_before_any_mutation(self, endpoint, nodes, expected, mode=0o600):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            kubeconfig = root / "kubeconfig"
            kubeconfig.write_text("{}")
            os.chmod(kubeconfig, mode)
            calls = []

            def read_only(args, **unused):
                calls.append(args)
                if "view" in args:
                    return json.dumps({"clusters": [{"cluster": {"server": endpoint}}]}).encode()
                if "nodes" in args:
                    return json.dumps({"items": nodes}).encode()
                self.fail("runner reached a mutating or build command before the local-cluster guard")

            with mock.patch("sys.argv", ["run.py", "--kubeconfig", str(kubeconfig), "--artifacts", str(root / "artifacts")]), mock.patch.object(runner, "execute", side_effect=read_only):
                with self.assertRaisesRegex(RuntimeError, expected):
                    runner.main()
            return calls

    def test_remote_ack_endpoint_is_rejected_before_cluster_requests(self):
        calls = self.assert_guard_stops_before_any_mutation("https://remote-ack.invalid:6443", [], "only_loopback")
        self.assertEqual(len(calls), 1)

    def test_other_local_cluster_is_rejected_before_build_or_creation(self):
        self.assert_guard_stops_before_any_mutation("https://127.0.0.1:16443", [{"metadata": {"name": "unrelated-cluster"}}], "dedicated_local_profile")

    def test_readable_kubeconfig_is_rejected_before_any_command(self):
        calls = self.assert_guard_stops_before_any_mutation("https://127.0.0.1:16443", [], "mode_0600", mode=0o644)
        self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
