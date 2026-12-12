#!/usr/bin/env python3
"""Security spec for the default Postgres deployment.

The Compose stacks and Helm chart ship a database the agent uses for tasks,
messages, and uploaded file bytes. These tests start that database the way
the stack files and chart templates do, then connect from a client that is
not the database container.

They fail while a client outside the database's own network can authenticate
with a password that is committed in the stack or chart and can read or
modify those tables. They pass once the default stacks no longer publish the
database port and no longer contain a usable password, and once the chart
no longer installs a password that is known from the chart sources.

Run from the repository root:

    python3 tests/security/test_published_postgres_default_credentials.py

Requires Docker (with Compose v2), Helm 3, and the postgres:16-alpine image
named by the stack files. `ip` and `iptables-legacy` are used only to build
the client network namespace.
"""

from __future__ import annotations

import base64
import os
import re
import shutil
import subprocess
import tempfile
import textwrap
import time
import unittest
import urllib.parse
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[2]
COMPOSE_FILES = (
    REPO / "docker" / "docker-compose.yml",
    REPO / "docker" / "docker-compose-claude-code.yml",
    REPO / "docker" / "docker-compose.development.yml",
    REPO / "docker" / "docker-compose.proxy.yml",
)
# docker/docker-compose.core.yml does not define a database service.
ENV_EXAMPLES = (
    REPO / "packages" / "bytebot-agent" / ".env.example",
    REPO / "packages" / "bytebot-agent-cc" / ".env.example",
)
HELM_VALUE_FILES = (
    REPO / "helm" / "values.yaml",
    REPO / "helm" / "charts" / "postgresql" / "values.yaml",
    REPO / "helm" / "charts" / "bytebot-agent" / "values.yaml",
)
MIGRATIONS = REPO / "packages" / "bytebot-agent" / "prisma" / "migrations"
POSTGRES_IMAGE = "postgres:16-alpine"
CLIENT_NET = "10.88.0"
CLIENT_HOST = f"{CLIENT_NET}.1"
CLIENT_ADDR = f"{CLIENT_NET}.2"
MARKERS = ("TASK_MARKER", "MESSAGE_MARKER", "FILE_BYTES_MARKER")

_SECRET_VALUES: set[str] = set()


def _remember(value: str | None) -> None:
    if value:
        _SECRET_VALUES.add(value)


def redact(text: str) -> str:
    redacted = text
    for value in sorted(_SECRET_VALUES, key=len, reverse=True):
        redacted = redacted.replace(value, "<redacted>")
    return redacted


def docker_base() -> list[str]:
    if shutil.which("docker") and _run(["docker", "info"], check=False).returncode == 0:
        return ["docker"]
    if shutil.which("sudo"):
        return ["sudo", "docker"]
    raise unittest.SkipTest("docker is not available")


def _run(argv: list[str], *, check: bool = True, input_bytes: bytes | None = None, env: dict | None = None, timeout: int = 180) -> subprocess.CompletedProcess:
    try:
        completed = subprocess.run(
            argv,
            input=input_bytes,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise AssertionError(redact(f"command timed out: {argv[0]}")) from exc
    if check and completed.returncode != 0:
        detail = redact(
            (completed.stdout or b"").decode(errors="replace")
            + (completed.stderr or b"").decode(errors="replace")
        )
        raise AssertionError(redact(f"command failed ({completed.returncode}): {argv[0]}\n{detail}"))
    return completed


class PgPass:
    def __init__(self, password: str):
        _remember(password)
        fd, name = tempfile.mkstemp(prefix="pgpass-")
        os.fchmod(fd, 0o600)
        os.write(fd, f"*:*:*:*:{password}\n".encode())
        os.close(fd)
        self.path = name

    def close(self) -> None:
        try:
            os.unlink(self.path)
        except FileNotFoundError:
            pass


def parse_env(env) -> dict[str, str]:
    parsed: dict[str, str] = {}
    if isinstance(env, list):
        for item in env:
            if isinstance(item, str) and "=" in item:
                key, value = item.split("=", 1)
                parsed[key] = value
                if "PASSWORD" in key or "URL" in key or "SECRET" in key:
                    _remember(_literal_secret(value))
    elif isinstance(env, dict):
        for key, value in env.items():
            parsed[str(key)] = "" if value is None else str(value)
            if "PASSWORD" in str(key) or "URL" in str(key):
                _remember(_literal_secret(parsed[str(key)]))
    return parsed


def _literal_secret(value: str) -> str | None:
    """Return a committed secret embedded in an env value, if there is one."""
    if not value:
        return None
    match = re.fullmatch(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(:-?)?(.*)\}", value)
    if match:
        default = match.group(3) or ""
        if match.group(2) in (":-", "-") and default:
            return _password_in_url(default) or default
        return None
    return _password_in_url(value) or value


def _password_in_url(value: str) -> str | None:
    if "://" not in value:
        return None
    parsed = urllib.parse.urlparse(value)
    if parsed.password:
        return urllib.parse.unquote(parsed.password)
    return None


def password_assignment_is_safe(value: str) -> bool:
    """True only when no committed password is available to a client."""
    if value is None or value == "":
        return True
    return re.fullmatch(r"\$\{[A-Za-z_][A-Za-z0-9_]*(:\?[^}]*)?\}", value) is not None


def database_url_is_safe(value: str) -> bool:
    if value is None or value == "":
        return True
    if re.fullmatch(r"\$\{[A-Za-z_][A-Za-z0-9_]*(:\?[^}]*)?\}", value):
        return True
    if value.startswith("${"):
        return False
    return _password_in_url(value) is None


def load_compose(path: Path) -> dict:
    return yaml.safe_load(path.read_text())


def postgres_service(document: dict) -> dict | None:
    services = document.get("services") or {}
    service = services.get("postgres")
    return service if isinstance(service, dict) else None


def host_port_bindings(service: dict) -> list[str]:
    bindings = []
    for entry in service.get("ports") or []:
        if isinstance(entry, str):
            bindings.append(entry)
        elif isinstance(entry, dict) and entry.get("published") not in (None, "", 0):
            bindings.append(str(entry.get("published")))
    return bindings


def compose_database_env(path: Path) -> dict[str, str]:
    document = load_compose(path)
    service = postgres_service(document)
    if service is None:
        return {}
    env = parse_env(service.get("environment"))
    for other in (document.get("services") or {}).values():
        if isinstance(other, dict):
            parse_env(other.get("environment"))
    return env


class Lab:
    def __init__(self):
        self.docker = docker_base()
        self.forwards: list[list[str]] = []
        self._netns = False

    def cleanup_products(self) -> None:
        _run(self.docker + ["rm", "-f", "bytebot-postgres", "bytebot-helm-pg"], check=False)
        for path in COMPOSE_FILES:
            _run(
                self.docker + ["compose", "-p", "bytebotsec", "-f", str(path), "down", "-v", "--remove-orphans"],
                check=False,
            )

    def ensure_client_netns(self) -> None:
        if self._netns:
            return
        _run(["sudo", "ip", "netns", "del", "bytebot-attacker"], check=False)
        _run(["sudo", "ip", "link", "del", "veth-bytebot"], check=False)
        _run(["sudo", "ip", "netns", "add", "bytebot-attacker"])
        _run(["sudo", "ip", "link", "add", "veth-attacker", "type", "veth", "peer", "name", "veth-bytebot"])
        _run(["sudo", "ip", "link", "set", "veth-attacker", "netns", "bytebot-attacker"])
        _run(["sudo", "ip", "addr", "add", f"{CLIENT_HOST}/24", "dev", "veth-bytebot"])
        _run(["sudo", "ip", "link", "set", "veth-bytebot", "up"])
        _run(["sudo", "ip", "netns", "exec", "bytebot-attacker", "ip", "addr", "add", f"{CLIENT_ADDR}/24", "dev", "veth-attacker"])
        _run(["sudo", "ip", "netns", "exec", "bytebot-attacker", "ip", "link", "set", "veth-attacker", "up"])
        _run(["sudo", "ip", "netns", "exec", "bytebot-attacker", "ip", "link", "set", "lo", "up"])
        self._netns = True

    def destroy_client_netns(self) -> None:
        self.clear_forwards()
        _run(["sudo", "ip", "netns", "del", "bytebot-attacker"], check=False)
        _run(["sudo", "ip", "link", "del", "veth-bytebot"], check=False)
        self._netns = False

    def allow_forward(self, bridge: str) -> None:
        """Let the client namespace reach a port published on the host.

        This VM also has an iptables-legacy FORWARD policy of DROP that is
        not installed by the Compose files. Docker's own filter accepts the
        published port, and the legacy policy then drops it. The rules below
        only restore forwarding for the test client so the published mapping
        can be observed. They are removed when the test finishes.
        """
        specs = [
            ["-i", "veth-bytebot", "-o", bridge, "-p", "tcp", "--dport", "5432", "-j", "ACCEPT"],
            ["-i", bridge, "-o", "veth-bytebot", "-p", "tcp", "--sport", "5432", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"],
        ]
        for spec in specs:
            _run(["sudo", "iptables-legacy", "-C", "FORWARD", *spec], check=False)
            insert = _run(["sudo", "iptables-legacy", "-C", "FORWARD", *spec], check=False)
            if insert.returncode != 0:
                _run(["sudo", "iptables-legacy", "-I", "FORWARD", "1", *spec])
                self.forwards.append(spec)

    def clear_forwards(self) -> None:
        while self.forwards:
            spec = self.forwards.pop()
            _run(["sudo", "iptables-legacy", "-D", "FORWARD", *spec], check=False)

    def compose_up(self, path: Path, project: str) -> None:
        env = os.environ.copy()
        for key in ("POSTGRES_PASSWORD", "POSTGRES_USER", "POSTGRES_DB", "DATABASE_URL", "PGPASSWORD"):
            env.pop(key, None)
        _run(
            self.docker + ["compose", "-p", project, "-f", str(path), "up", "-d", "--no-deps", "postgres"],
            env=env,
            timeout=240,
        )

    def compose_down(self, path: Path, project: str) -> None:
        _run(
            self.docker + ["compose", "-p", project, "-f", str(path), "down", "-v", "--remove-orphans"],
            check=False,
        )

    def wait_ready(self, container: str, user: str) -> bool:
        for _ in range(40):
            inspect = _run(self.docker + ["inspect", "-f", "{{.State.Running}}", container], check=False)
            running = (inspect.stdout or b"").decode().strip() == "true"
            if not running:
                logs = _run(self.docker + ["logs", container], check=False)
                text = redact(((logs.stdout or b"") + (logs.stderr or b"")).decode(errors="replace"))
                if "superuser password is not specified" in text:
                    return False
                time.sleep(0.5)
                continue
            ready = _run(self.docker + ["exec", container, "pg_isready", "-U", user, "-h", "127.0.0.1"], check=False)
            if ready.returncode == 0:
                return True
            time.sleep(0.5)
        logs = _run(self.docker + ["logs", container], check=False)
        detail = redact(((logs.stdout or b"") + (logs.stderr or b"")).decode(errors="replace"))
        raise AssertionError(f"{container} did not become ready\n{detail}")

    def published_on_all_interfaces(self, container: str) -> bool:
        completed = _run(self.docker + ["port", container, "5432"], check=False)
        text = (completed.stdout or b"").decode()
        return "0.0.0.0:5432" in text or "[::]:5432" in text

    def container_network(self, container: str) -> str:
        completed = _run(
            self.docker + ["inspect", "-f", "{{range $name, $net := .NetworkSettings.Networks}}{{$name}} {{end}}", container]
        )
        names = (completed.stdout or b"").decode().split()
        if not names:
            raise AssertionError("container is not attached to a network")
        return names[0]

    def bridge_for_container(self, container: str) -> str:
        completed = _run(self.docker + ["inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{.NetworkID}}{{end}}", container])
        parts = (completed.stdout or b"").decode().split()
        if len(parts) < 2:
            raise AssertionError("container has no docker network address")
        network_id = parts[1]
        return "br-" + network_id[:12]

    def psql(self, password: str, user: str, database: str, sql: str, *, host: str, network: str | None = None, netns: bool = False) -> subprocess.CompletedProcess:
        pgpass = PgPass(password)
        try:
            if netns:
                return _run(
                    [
                        "sudo", "ip", "netns", "exec", "bytebot-attacker",
                        "env", f"PGPASSFILE={pgpass.path}", "PGCONNECT_TIMEOUT=5",
                        "psql", "-w", "-h", host, "-p", "5432", "-U", user, "-d", database,
                        "-v", "ON_ERROR_STOP=1", "-c", sql,
                    ],
                    check=False,
                    timeout=20,
                )
            argv = self.docker + ["run", "--rm", "--network", network or "host", "-e", "PGCONNECT_TIMEOUT=5", "-e", "PGPASSFILE=/pgpass", "-v", f"{pgpass.path}:/pgpass:ro", POSTGRES_IMAGE, "psql", "-w", "-h", host, "-p", "5432", "-U", user, "-d", database, "-v", "ON_ERROR_STOP=1"]
            if sql.startswith("\\"):
                argv.extend(["-f", "-"])
                return _run(argv, check=False, input_bytes=sql.encode(), timeout=60)
            argv.extend(["-c", sql])
            return _run(argv, check=False, timeout=30)
        finally:
            pgpass.close()

    def apply_migrations(self, password: str, user: str, database: str, *, host: str, network: str) -> None:
        files = sorted(MIGRATIONS.glob("*/migration.sql"))
        if not files:
            raise AssertionError(f"no migrations under {MIGRATIONS}")
        pgpass = PgPass(password)
        try:
            script = "\n".join(
                f'psql -w -h "$PGHOST" -U "$PGUSER" -d "$PGDATABASE" -v ON_ERROR_STOP=1 -f "/migrations/{path.parent.name}/{path.name}"'
                for path in files
            )
            completed = _run(
                self.docker + [
                    "run", "--rm", "--network", network,
                    "-e", f"PGHOST={host}",
                    "-e", f"PGUSER={user}",
                    "-e", f"PGDATABASE={database}",
                    "-e", "PGPASSFILE=/pgpass",
                    "-v", f"{pgpass.path}:/pgpass:ro",
                    "-v", f"{MIGRATIONS}:/migrations:ro",
                    POSTGRES_IMAGE,
                    "sh", "-c", script,
                ],
                check=False,
                timeout=120,
            )
        finally:
            pgpass.close()
        if completed.returncode != 0:
            detail = redact(((completed.stdout or b"") + (completed.stderr or b"")).decode(errors="replace"))
            raise AssertionError(f"applying the agent migrations failed\n{detail}")


def seed_sql() -> str:
    task, message, file_bytes = MARKERS
    return textwrap.dedent(
        f"""
        INSERT INTO "Task" (id, description, "updatedAt", model)
        VALUES ('security-task', '{task}', CURRENT_TIMESTAMP, '{{"provider":"test"}}');
        INSERT INTO "Message" (id, content, role, "updatedAt", "taskId")
        VALUES ('security-message', '[{{"type":"text","text":"{message}"}}]', 'USER', CURRENT_TIMESTAMP, 'security-task');
        INSERT INTO "File" (id, name, type, size, data, "updatedAt", "taskId")
        VALUES ('security-file', 'upload.bin', 'application/octet-stream', 4, '{file_bytes}', CURRENT_TIMESTAMP, 'security-task');
        """
    ).strip()


ATTACK_SQL = textwrap.dedent(
    """
    SELECT description FROM "Task" WHERE id = 'security-task';
    SELECT content::text FROM "Message" WHERE id = 'security-message';
    SELECT data FROM "File" WHERE id = 'security-file';
    UPDATE "File" SET name = 'modified-by-remote-client' WHERE id = 'security-file';
    SELECT name FROM "File" WHERE id = 'security-file';
    """
).strip()


def attack_succeeded(completed: subprocess.CompletedProcess) -> bool:
    if completed.returncode != 0:
        return False
    text = (completed.stdout or b"").decode(errors="replace")
    return all(marker in text for marker in MARKERS) and "modified-by-remote-client" in text


class PublishedPostgresTests(unittest.TestCase):
    lab: Lab

    @classmethod
    def setUpClass(cls):
        cls.lab = Lab()
        cls.lab.cleanup_products()
        cls.lab.ensure_client_netns()

    @classmethod
    def tearDownClass(cls):
        cls.lab.cleanup_products()
        cls.lab.destroy_client_netns()

    def test_compose_files_do_not_publish_postgres_or_ship_a_password(self):
        problems = []
        for path in COMPOSE_FILES:
            document = load_compose(path)
            service = postgres_service(document)
            if service is None:
                problems.append(f"{path.relative_to(REPO)}: postgres service is missing")
                continue
            if host_port_bindings(service):
                problems.append(f"{path.relative_to(REPO)}: postgres publishes a host port")
            env = parse_env(service.get("environment"))
            password = env.get("POSTGRES_PASSWORD", "")
            if not password_assignment_is_safe(password):
                problems.append(f"{path.relative_to(REPO)}: POSTGRES_PASSWORD is a literal or has a default")
            for name, other in (document.get("services") or {}).items():
                if not isinstance(other, dict):
                    continue
                other_env = parse_env(other.get("environment"))
                url = other_env.get("DATABASE_URL", "")
                if url and not database_url_is_safe(url):
                    problems.append(f"{path.relative_to(REPO)}: service {name} sets DATABASE_URL with a default secret")
        for path in ENV_EXAMPLES:
            text = path.read_text()
            for line in text.splitlines():
                if line.startswith("DATABASE_URL=") and not database_url_is_safe(line.split("=", 1)[1]):
                    problems.append(f"{path.relative_to(REPO)}: DATABASE_URL ships a password")
        self.assertEqual(problems, [])

    def test_helm_sources_do_not_ship_a_database_password(self):
        problems = []
        for path in HELM_VALUE_FILES:
            problems.extend(_password_fields(path, yaml.safe_load(path.read_text())))
        problems.extend(self._rendered_password_problems())
        self.assertEqual(problems, [])

    def test_remote_client_cannot_read_or_modify_rows_on_compose_stacks(self):
        for path in COMPOSE_FILES:
            with self.subTest(stack=str(path.relative_to(REPO))):
                self.assertFalse(
                    self._compose_attack_works(path),
                    f"{path.relative_to(REPO)}: a client outside the compose network authenticated "
                    "to the published database port and read and modified Task, Message, and File rows",
                )

    def test_cluster_client_cannot_read_or_modify_rows_with_chart_defaults(self):
        cases = (
            ("helm/values.yaml", REPO / "helm", None),
            ("helm/charts/postgresql", REPO / "helm" / "charts" / "postgresql", None),
            ("helm/values-simple.yaml", REPO / "helm", REPO / "helm" / "values-simple.yaml"),
            ("helm/values-proxy.yaml", REPO / "helm", REPO / "helm" / "values-proxy.yaml"),
        )
        for label, chart, values in cases:
            with self.subTest(chart=label):
                first = _helm_template(chart, values)
                second = _helm_template(chart, values)
                password = _knowable_password(first, second)
                if password is None or first is None:
                    continue
                self.assertFalse(
                    self._helm_attack_works(first, password),
                    f"{label}: a second pod on the database network authenticated with the "
                    "password from the chart and read and modified Task, Message, and File rows",
                )

    def _rendered_password_problems(self) -> list[str]:
        problems = []
        renders = {
            "helm parent": _helm_template(REPO / "helm"),
            "helm postgresql subchart": _helm_template(REPO / "helm" / "charts" / "postgresql"),
            "helm values-simple": _helm_template(REPO / "helm", REPO / "helm" / "values-simple.yaml"),
            "helm values-proxy": _helm_template(REPO / "helm", REPO / "helm" / "values-proxy.yaml"),
        }
        for label, first in renders.items():
            if first is None:
                continue
            second = first
            if label == "helm parent":
                second = _helm_template(REPO / "helm")
            elif label == "helm postgresql subchart":
                second = _helm_template(REPO / "helm" / "charts" / "postgresql")
            first_passwords = _secret_passwords(first)
            second_passwords = _secret_passwords(second or "")
            if first_passwords and first_passwords == second_passwords:
                for value in first_passwords:
                    _remember(value)
                if any(value for value in first_passwords):
                    problems.append(f"{label}: rendered postgres password is a stable non-empty value")
            for url in _database_urls(first):
                if _password_in_url(url):
                    _remember(_password_in_url(url))
                    problems.append(f"{label}: rendered DATABASE_URL contains a password")
        return problems

    def _compose_attack_works(self, path: Path) -> bool:
        project = "bytebotsec"
        env = compose_database_env(path)
        password = _literal_secret(env.get("POSTGRES_PASSWORD", "")) or ""
        user = env.get("POSTGRES_USER") or "postgres"
        database = env.get("POSTGRES_DB") or user
        _remember(password)
        self.lab.compose_down(path, project)
        try:
            self.lab.compose_up(path, project)
            if not self.lab.wait_ready("bytebot-postgres", user):
                return False
            if not password:
                return False
            network = self.lab.container_network("bytebot-postgres")
            self.lab.apply_migrations(password, user, database, host="postgres", network=network)
            seeded = self.lab.psql(password, user, database, seed_sql(), host="postgres", network=network)
            if seeded.returncode != 0:
                detail = redact(((seeded.stdout or b"") + (seeded.stderr or b"")).decode(errors="replace"))
                raise AssertionError(f"seeding application tables failed\n{detail}")
            bridge = self.lab.bridge_for_container("bytebot-postgres")
            self.lab.allow_forward(bridge)
            remote = self.lab.psql(password, user, database, ATTACK_SQL, host=CLIENT_HOST, netns=True)
            if attack_succeeded(remote):
                return True
            if self.lab.published_on_all_interfaces("bytebot-postgres"):
                local_nonloop = self.lab.psql(password, user, database, ATTACK_SQL, host=CLIENT_HOST, network="host")
                return attack_succeeded(local_nonloop)
            return False
        finally:
            self.lab.clear_forwards()
            self.lab.compose_down(path, project)

    def _helm_attack_works(self, manifests: str, password: str) -> bool:
        user, database = _postgres_identity(manifests)
        _remember(password)
        network = "bytebot-helm-net"
        _run(self.lab.docker + ["rm", "-f", "bytebot-helm-pg"], check=False)
        _run(self.lab.docker + ["network", "rm", network], check=False)
        _run(self.lab.docker + ["network", "create", network])
        env_file = tempfile.NamedTemporaryFile("w", delete=False)
        try:
            env_file.write(f"POSTGRES_PASSWORD={password}\nPOSTGRES_USER={user}\nPOSTGRES_DB={database}\n")
            env_file.close()
            os.chmod(env_file.name, 0o600)
            _run(self.lab.docker + [
                "run", "-d", "--name", "bytebot-helm-pg", "--network", network,
                "--network-alias", "bytebot-postgresql",
                "--env-file", env_file.name,
                POSTGRES_IMAGE,
            ])
            if not self.lab.wait_ready("bytebot-helm-pg", user):
                return False
            self.lab.apply_migrations(password, user, database, host="bytebot-postgresql", network=network)
            seeded = self.lab.psql(password, user, database, seed_sql(), host="bytebot-postgresql", network=network)
            if seeded.returncode != 0:
                detail = redact(((seeded.stdout or b"") + (seeded.stderr or b"")).decode(errors="replace"))
                raise AssertionError(f"seeding chart database failed\n{detail}")
            attacked = self.lab.psql(password, user, database, ATTACK_SQL, host="bytebot-postgresql", network=network)
            return attack_succeeded(attacked)
        finally:
            try:
                os.unlink(env_file.name)
            except FileNotFoundError:
                pass
            _run(self.lab.docker + ["rm", "-f", "bytebot-helm-pg"], check=False)
            _run(self.lab.docker + ["network", "rm", network], check=False)


def _password_fields(path: Path, node, prefix: str = "") -> list[str]:
    problems = []
    if isinstance(node, dict):
        for key, value in node.items():
            child = f"{prefix}.{key}" if prefix else str(key)
            if key in {"password", "postgres-password"} and isinstance(value, str) and value != "":
                _remember(value)
                if not password_assignment_is_safe(value):
                    problems.append(f"{path.relative_to(REPO)}: {child} is set in chart values")
            if key.lower().endswith("databaseurl") and isinstance(value, str) and _password_in_url(value):
                _remember(_password_in_url(value))
                problems.append(f"{path.relative_to(REPO)}: {child} contains a password")
            problems.extend(_password_fields(path, value, child))
    elif isinstance(node, list):
        for index, value in enumerate(node):
            problems.extend(_password_fields(path, value, f"{prefix}[{index}]"))
    return problems


def _helm_template(chart: Path, values: Path | None = None) -> str | None:
    if shutil.which("helm") is None:
        raise AssertionError("helm is not installed")
    work = Path(tempfile.mkdtemp(prefix="bytebot-helm-"))
    try:
        destination = work / chart.name
        shutil.copytree(chart, destination, ignore=shutil.ignore_patterns("charts", "*.tgz"))
        if (chart / "Chart.yaml").read_text().find("file://") != -1:
            for child in (chart / "charts").iterdir():
                if child.is_dir():
                    target = destination / "charts" / child.name
                    shutil.copytree(child, target)
            completed = _run(["helm", "dependency", "update", str(destination)], check=False, timeout=120)
            if completed.returncode != 0:
                detail = redact(((completed.stdout or b"") + (completed.stderr or b"")).decode(errors="replace"))
                raise AssertionError(f"helm dependency update failed\n{detail}")
        argv = ["helm", "template", "bytebot", str(destination)]
        if values is not None:
            argv.extend(["-f", str(values)])
        completed = _run(argv, check=False, timeout=60)
        if completed.returncode != 0:
            detail = redact(((completed.stdout or b"") + (completed.stderr or b"")).decode(errors="replace"))
            if "password" in detail.lower() and ("required" in detail.lower() or "empty" in detail.lower()):
                return None
            raise AssertionError(f"helm template failed\n{detail}")
        return (completed.stdout or b"").decode()
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _documents(manifests: str) -> list[dict]:
    docs = []
    for document in yaml.safe_load_all(manifests):
        if isinstance(document, dict):
            docs.append(document)
    return docs


def _secret_passwords(manifests: str) -> list[str]:
    found = []
    for document in _documents(manifests):
        if document.get("kind") != "Secret":
            continue
        data = document.get("data") or {}
        encoded = data.get("postgres-password")
        if not encoded:
            continue
        value = base64.b64decode(encoded).decode()
        _remember(value)
        found.append(value)
    return found


def _database_urls(manifests: str) -> list[str]:
    found = []
    for document in _documents(manifests):
        containers = (((document.get("spec") or {}).get("template") or {}).get("spec") or {}).get("containers") or []
        for container in containers:
            for env in container.get("env") or []:
                if env.get("name") == "DATABASE_URL" and isinstance(env.get("value"), str):
                    found.append(env["value"])
                    _remember(_password_in_url(env["value"]))
    return found


def _knowable_password(first: str | None, second: str | None) -> str | None:
    """Password an outsider can know because two default renders are identical."""
    if not first or not second:
        return None
    first_passwords = _secret_passwords(first)
    second_passwords = _secret_passwords(second)
    if not first_passwords or first_passwords != second_passwords:
        return None
    for value in first_passwords:
        if value:
            return value
    return None


def _postgres_identity(manifests: str) -> tuple[str, str]:
    user = "postgres"
    database = "postgres"
    for document in _documents(manifests):
        containers = (((document.get("spec") or {}).get("template") or {}).get("spec") or {}).get("containers") or []
        for container in containers:
            for env in container.get("env") or []:
                if env.get("name") == "POSTGRES_USER" and env.get("value"):
                    user = str(env["value"])
                if env.get("name") == "POSTGRES_DB" and env.get("value"):
                    database = str(env["value"])
    return user, database


if __name__ == "__main__":
    unittest.main(verbosity=2)
