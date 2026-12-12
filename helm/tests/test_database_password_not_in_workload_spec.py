"""Database passwords must not be literal fields on workload specs.

The agent chart builds DATABASE_URL in three ways, and each one is copied
into the Deployment as a plain environment value:

- postgresql.enabled
- externalDatabase (the default umbrella install)
- env.DATABASE_URL

The PostgreSQL chart does the same for DATA_SOURCE_NAME when metrics are
enabled. API keys and POSTGRES_PASSWORD already use secretKeyRef.

kubectl describe prints an environment value in full when valueFrom is
absent, and prints only the secret name when secretKeyRef is set
(kubernetes v1.37.4, staging/src/k8s.io/kubectl/pkg/describe/describe.go
describeContainerEnvVars). The built-in view role can get pods,
deployments, statefulsets, and configmaps, and cannot get secrets
(plugin/pkg/auth/authorizer/rbac/bootstrappolicy/policy.go viewRules).
These tests fail while a configured password is still present on any
non-Secret manifest.

Run:
    python3 -m unittest discover -s helm/tests -v
"""

import base64
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

# Obvious placeholder. Not a credential.
PASSWORD = "chart-test-db-password"
CONNECTION_MARKER = "postgresql://"

REPO_ROOT = Path(__file__).resolve().parents[2]
UMBRELLA = REPO_ROOT / "helm"
POSTGRES_CHART = REPO_ROOT / "helm" / "charts" / "postgresql"


def _helm_template(chart, values):
    helm = shutil.which("helm")
    if helm is None:
        raise unittest.SkipTest("helm is not installed")
    with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as handle:
        yaml.safe_dump(values, handle)
        values_path = handle.name
    completed = subprocess.run(
        [
            helm,
            "template",
            "bytebot",
            str(chart),
            "--namespace",
            "bytebot",
            "--values",
            values_path,
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    if completed.returncode != 0:
        raise AssertionError(
            "helm template failed for {0}:\n{1}".format(chart, completed.stderr)
        )
    return [doc for doc in yaml.safe_load_all(completed.stdout) if doc]


def _pod_spec(doc):
    spec = doc.get("spec") or {}
    template = spec.get("template")
    if isinstance(template, dict):
        return template.get("spec") or {}
    job_spec = spec.get("jobTemplate", {})
    if isinstance(job_spec, dict) and "spec" in job_spec:
        nested = job_spec["spec"].get("template", {}).get("spec")
        if isinstance(nested, dict):
            return nested
    return spec if doc.get("kind") == "Pod" else {}


def _containers(doc):
    spec = _pod_spec(doc)
    containers = []
    for key in ("initContainers", "containers", "ephemeralContainers"):
        containers.extend(spec.get(key) or [])
    return containers


def _walk_strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _walk_strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _walk_strings(item)


def _decodes_to_password(text, password):
    try:
        decoded = base64.b64decode(text, validate=True)
    except (ValueError, TypeError):
        return False
    return password.encode() in decoded


def _secret_string(secret, key):
    data = secret.get("data") or {}
    if key in data and data[key] is not None:
        return base64.b64decode(data[key]).decode()
    string_data = secret.get("stringData") or {}
    if key in string_data and string_data[key] is not None:
        return string_data[key]
    return None


def _find_secret(docs, name):
    for doc in docs:
        if doc.get("kind") == "Secret" and doc.get("metadata", {}).get("name") == name:
            return doc
    return None


def _literal_env_disclosure(env):
    """Return the text kubectl describe would print for a literal env value.

    describeContainerEnvVars writes e.Value when e.ValueFrom is nil, and
    writes a secret-name placeholder when SecretKeyRef is set. It does not
    read the Secret.
    """
    if env.get("valueFrom") is None:
        return env.get("value") or ""
    return None


class DatabasePasswordNotInWorkloadSpecTest(unittest.TestCase):
    def assert_password_only_in_secrets(self, docs, password):
        leaks = []
        for doc in docs:
            if doc.get("kind") == "Secret":
                continue
            kind = doc.get("kind")
            name = doc.get("metadata", {}).get("name")
            for text in _walk_strings(doc):
                if password in text or _decodes_to_password(text, password):
                    leaks.append(
                        "{0}/{1} contains the configured database password".format(
                            kind, name
                        )
                    )
                    break
        self.assertEqual(
            leaks,
            [],
            "Password is visible to a subject who can read workloads or "
            "ConfigMaps and cannot read Secrets:\n" + "\n".join(leaks),
        )

    def assert_connection_env_uses_secret(self, docs, env_name, password):
        found = []
        for doc in docs:
            kind = doc.get("kind")
            name = doc.get("metadata", {}).get("name")
            for container in _containers(doc):
                for env in container.get("env") or []:
                    if env.get("name") == env_name:
                        found.append((kind, name, container.get("name"), env))
        self.assertTrue(
            found,
            "{0} is not set on any rendered container".format(env_name),
        )
        for kind, name, container_name, env in found:
            disclosed = _literal_env_disclosure(env)
            where = "{0}/{1} container {2} env {3}".format(
                kind, name, container_name, env_name
            )
            self.assertTrue(
                disclosed is None,
                "{0} is a literal environment value, so describe and get "
                "show it to workload readers. The rendered value contains "
                "the configured password: {1}".format(
                    where, bool(disclosed and password in disclosed)
                ),
            )
            ref = (env.get("valueFrom") or {}).get("secretKeyRef")
            self.assertIsInstance(
                ref,
                dict,
                "{0} must use valueFrom.secretKeyRef, not a ConfigMap or "
                "other source readable by the view role".format(where),
            )
            self.assertTrue(ref.get("name"), where + " secretKeyRef.name is empty")
            self.assertTrue(ref.get("key"), where + " secretKeyRef.key is empty")
            self.assertFalse(
                env.get("value"),
                where + " also sets a literal value beside secretKeyRef",
            )
            secret = _find_secret(docs, ref["name"])
            self.assertIsNotNone(
                secret,
                "{0} references Secret {1}, which is not rendered".format(
                    where, ref["name"]
                ),
            )
            stored = _secret_string(secret, ref["key"])
            self.assertIsNotNone(
                stored,
                "{0} references {1} key {2}, which has no value".format(
                    where, ref["name"], ref["key"]
                ),
            )
            self.assertIn(password, stored)
            self.assertIn(CONNECTION_MARKER, stored)

    def test_default_install_keeps_replaced_password_out_of_agent_pod_spec(self):
        """Umbrella install uses externalDatabase and copies that password."""
        docs = _helm_template(
            UMBRELLA,
            {
                "postgresql": {"auth": {"password": PASSWORD}},
                "bytebot-agent": {
                    "externalDatabase": {
                        "password": PASSWORD,
                        "existingSecret": "bytebot-postgresql-secret",
                        "existingSecretPasswordKey": "postgres-password",
                    }
                },
            },
        )
        self.assert_connection_env_uses_secret(docs, "DATABASE_URL", PASSWORD)
        self.assert_password_only_in_secrets(docs, PASSWORD)

    def test_bundled_postgres_branch_keeps_password_out_of_agent_pod_spec(self):
        """bytebot-agent.databaseUrl uses postgresql.auth when that chart is on."""
        docs = _helm_template(
            UMBRELLA,
            {
                "bytebot-agent": {
                    "postgresql": {
                        "enabled": True,
                        "auth": {"password": PASSWORD},
                    }
                }
            },
        )
        self.assert_connection_env_uses_secret(docs, "DATABASE_URL", PASSWORD)
        self.assert_password_only_in_secrets(docs, PASSWORD)

    def test_env_database_url_branch_keeps_password_out_of_agent_pod_spec(self):
        """The fallback copies env.DATABASE_URL into the Deployment unchanged."""
        url = "postgresql://postgres:{0}@bytebot-postgresql:5432/bytebotdb".format(
            PASSWORD
        )
        docs = _helm_template(
            UMBRELLA,
            {
                "bytebot-agent": {
                    "postgresql": {"enabled": False},
                    "externalDatabase": {"host": ""},
                    "env": {"DATABASE_URL": url},
                }
            },
        )
        self.assert_connection_env_uses_secret(docs, "DATABASE_URL", PASSWORD)
        self.assert_password_only_in_secrets(docs, PASSWORD)

    def test_metrics_datasource_keeps_password_out_of_statefulset(self):
        """postgres_exporter DATA_SOURCE_NAME is a literal when metrics are on."""
        values = {
            "auth": {"password": PASSWORD},
            "metrics": {"enabled": True},
        }
        for chart, extra in (
            (POSTGRES_CHART, values),
            (
                UMBRELLA,
                {"postgresql": values},
            ),
        ):
            with self.subTest(chart=str(chart.relative_to(REPO_ROOT))):
                docs = _helm_template(chart, extra)
                self.assert_connection_env_uses_secret(
                    docs, "DATA_SOURCE_NAME", PASSWORD
                )
                self.assert_password_only_in_secrets(docs, PASSWORD)


if __name__ == "__main__":
    unittest.main()
