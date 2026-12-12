"""Security spec for the documented PostgreSQL exposure.

The quickstart starts docker/docker-compose.yml. That stack, and the other
Compose stacks that define the same database service, publish PostgreSQL on a
host port and set the database password from a literal in the file. The agent
stores task text, message JSON, and full file bodies in that database
(packages/bytebot-agent/prisma/schema.prisma model File, field data;
packages/bytebot-agent/src/tasks/tasks.service.ts).

These tests fail while that exposure is present. They pass once the database
is not reachable from a host-network client with a password shipped in the
repository, including the Helm values the database chart and the agent chart
copy into the running pods.

Run:

    python3 -m pip install pyyaml
    python3 -m unittest tests.security.test_default_database_exposure -v

The runtime test needs Docker and the postgres image named by the Compose
file. It starts only the database service from docker/docker-compose.yml,
then tears it down. docker/docker-compose.core.yml does not define a database
service, so these tests do not cover it.
"""

from __future__ import annotations

import os
import socket
import subprocess
import time
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]

# Stacks whose agent runs on the Compose network and does not need a host port.
AGENT_COMPOSE_FILES = (
    "docker/docker-compose.yml",
    "docker/docker-compose.proxy.yml",
    "docker/docker-compose-claude-code.yml",
)

# The host process connects to the database during local development, so a
# loopback publish is the widest binding that still matches the security note
# that services are not exposed externally.
DEVELOPMENT_COMPOSE = "docker/docker-compose.development.yml"

COMPOSE_FILES = AGENT_COMPOSE_FILES + (DEVELOPMENT_COMPOSE,)

HELM_VALUE_FILES = (
    "helm/values.yaml",
    "helm/charts/postgresql/values.yaml",
    "helm/charts/bytebot-agent/values.yaml",
)

ENV_EXAMPLES = (
    "packages/bytebot-agent/.env.example",
    "packages/bytebot-agent-cc/.env.example",
)

MIGRATIONS = ROOT / "packages/bytebot-agent/prisma/migrations"
LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost"}
DOCUMENTED_STACK = ROOT / "docker/docker-compose.yml"
POSTGRES_CONTAINER = "bytebot-postgres"


def _load_yaml(relative: str):
    path = ROOT / relative
    with path.open("r", encoding="utf-8") as handle:
        loaded = yaml.safe_load(handle)
    return loaded or {}


def _env_map(service: dict) -> dict[str, str]:
    raw = service.get("environment") or {}
    if isinstance(raw, list):
        mapped: dict[str, str] = {}
        for item in raw:
            if isinstance(item, str) and "=" in item:
                key, value = item.split("=", 1)
                mapped[key] = value
        return mapped
    if isinstance(raw, dict):
        return {str(key): "" if value is None else str(value) for key, value in raw.items()}
    return {}


def _postgres_service(document: dict) -> dict | None:
    services = document.get("services") or {}
    service = services.get("postgres")
    return service if isinstance(service, dict) else None


def _short_port_host(spec: str) -> str | None:
    """Return the host IP a short Compose port binds, or None for all interfaces."""
    text = spec.strip().strip("\"'")
    if text.startswith("["):
        address, _rest = text[1:].split("]", 1)
        return address or None
    parts = text.split(":")
    if len(parts) >= 3:
        return parts[0] or None
    return None


def published_host_addresses(service: dict) -> list[str | None]:
    """Host addresses for each published port. None means every interface."""
    ports = service.get("ports") or []
    addresses: list[str | None] = []
    for entry in ports:
        if isinstance(entry, int):
            addresses.append(None)
            continue
        if isinstance(entry, str):
            addresses.append(_short_port_host(entry))
            continue
        if isinstance(entry, dict):
            host_ip = entry.get("host_ip")
            addresses.append(None if host_ip in (None, "") else str(host_ip))
    return addresses


def _interpolation_ships_a_default(value: str) -> bool:
    if not (value.startswith("${") and value.endswith("}")):
        return False
    inner = value[2:-1]
    name, separator, _default = inner.partition(":-")
    if separator:
        return True
    name, separator, _default = inner.partition("-")
    if separator and name.replace("_", "").isalnum():
        return True
    return False


def ships_literal_secret(value: object) -> bool:
    """True when a password is present in the file rather than required at install."""
    if value is None:
        return False
    if not isinstance(value, str):
        return True
    text = value.strip().strip("\"'")
    if text == "":
        return False
    if text.startswith("${") and text.endswith("}") and not _interpolation_ships_a_default(text):
        return False
    return True


def url_embeds_password(value: object) -> bool:
    if not isinstance(value, str):
        return False
    text = value.strip().strip("\"'")
    if text.startswith("${") and text.endswith("}") and not _interpolation_ships_a_default(text):
        return False
    # An interpolation default that still contains userinfo is a shipped password.
    payload = text
    marker = ":-"
    if marker in text:
        payload = text.split(marker, 1)[1]
    scheme = "://"
    if scheme not in payload or "@" not in payload:
        return False
    userinfo = payload.split(scheme, 1)[1].split("@", 1)[0]
    return ":" in userinfo and userinfo.split(":", 1)[1] not in ("", "")


def credential_violations(relative: str, document: dict) -> list[str]:
    found: list[str] = []

    def walk(node: object, path: str) -> None:
        if isinstance(node, dict):
            for key, child in node.items():
                child_path = f"{path}.{key}" if path else str(key)
                if key in {"password", "POSTGRES_PASSWORD"} and ships_literal_secret(child):
                    found.append(f"{relative}: {child_path} is a literal database password")
                if key in {"databaseUrl", "DATABASE_URL"} and url_embeds_password(child):
                    found.append(f"{relative}: {child_path} embeds a database password")
                walk(child, child_path)
        elif isinstance(node, list):
            for index, child in enumerate(node):
                walk(child, f"{path}[{index}]")

    service = _postgres_service(document)
    if service is not None:
        for key, value in _env_map(service).items():
            if key == "POSTGRES_PASSWORD" and ships_literal_secret(value):
                found.append(f"{relative}: postgres environment {key} is a literal database password")
            if key == "DATABASE_URL" and url_embeds_password(value):
                found.append(f"{relative}: postgres environment {key} embeds a database password")
        for other_name, other in (document.get("services") or {}).items():
            if not isinstance(other, dict) or other_name == "postgres":
                continue
            for key, value in _env_map(other).items():
                if key == "DATABASE_URL" and url_embeds_password(value):
                    found.append(
                        f"{relative}: service {other_name} environment {key} embeds a database password"
                    )
    walk(document, "")
    # walk() also visits environment entries that were already reported from _env_map
    # when they are scalars under a different shape. Deduplicate while keeping order.
    unique: list[str] = []
    for item in found:
        if item not in unique:
            unique.append(item)
    return unique


def env_file_violations(relative: str) -> list[str]:
    found: list[str] = []
    for line in (ROOT / relative).read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, value = stripped.split("=", 1)
        if key == "DATABASE_URL" and url_embeds_password(value):
            found.append(f"{relative}: {key} embeds a database password")
        if key == "POSTGRES_PASSWORD" and ships_literal_secret(value):
            found.append(f"{relative}: {key} is a literal database password")
    return found


def _redact(text: str) -> str:
    kept: list[str] = []
    for line in text.splitlines():
        upper = line.upper()
        if "PASSWORD" in upper or "DATABASE_URL" in upper or ("://" in line and "@" in line):
            kept.append("[redacted]")
        else:
            kept.append(line)
    return "\n".join(kept)


def _run(command: list[str], *, env: dict | None = None, check: bool = True) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(command, capture_output=True, text=True, env=env, check=False)
    if check and result.returncode != 0:
        detail = _redact((result.stdout or "") + "\n" + (result.stderr or ""))
        raise AssertionError(f"command failed ({result.returncode}): {command[0]} ...\n{detail}")
    return result


def _docker_available() -> bool:
    result = _run(["docker", "info"], check=False)
    return result.returncode == 0


def _primary_ipv4() -> str | None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("8.8.8.8", 80))
        address = sock.getsockname()[0]
    except OSError:
        return None
    finally:
        sock.close()
    if address.startswith("127."):
        return None
    return address


def _wait_until_ready(timeout: float = 60.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        probe = _run(
            ["docker", "exec", POSTGRES_CONTAINER, "pg_isready", "-h", "127.0.0.1"],
            check=False,
        )
        if probe.returncode == 0:
            return
        time.sleep(0.5)
    logs = _run(["docker", "logs", POSTGRES_CONTAINER], check=False)
    raise AssertionError("database container did not become ready\n" + _redact(logs.stdout + logs.stderr))


def _container_env(key: str) -> str:
    result = _run(["docker", "exec", POSTGRES_CONTAINER, "printenv", key])
    return result.stdout.rstrip("\n")


def _connect_published(
    bindings: list[str], user: str, password: str, database: str
) -> tuple[str, str, subprocess.CompletedProcess[str]]:
    """Try each published address. Prefer a non-loopback route over localhost."""
    candidates: list[tuple[str, str]] = []
    for binding in bindings:
        host, port = _split_host_port(binding)
        if host in {"0.0.0.0", "::", "[::]"}:
            external = _primary_ipv4()
            if external:
                candidates.append((external, port))
            candidates.append(("127.0.0.1", port))
        else:
            candidates.append((host, port))
    last: subprocess.CompletedProcess[str] | None = None
    last_host, last_port = candidates[0]
    for host, port in candidates:
        last_host, last_port = host, port
        probe = _psql(host, port, user, password, database, "SELECT 1;")
        last = probe
        if probe.returncode == 0:
            return host, port, probe
    assert last is not None
    return last_host, last_port, last


def _psql(host: str, port: str, user: str, password: str, database: str, sql: str) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["PGPASSWORD"] = password
    return _run(
        [
            "psql",
            "-h",
            host,
            "-p",
            port,
            "-U",
            user,
            "-d",
            database,
            "-v",
            "ON_ERROR_STOP=1",
            "-At",
            "-c",
            sql,
        ],
        env=env,
        check=False,
    )


def _apply_migrations(host: str, port: str, user: str, password: str, database: str) -> None:
    directories = sorted(path for path in MIGRATIONS.iterdir() if path.is_dir())
    for directory in directories:
        sql_path = directory / "migration.sql"
        if not sql_path.is_file():
            continue
        env = os.environ.copy()
        env["PGPASSWORD"] = password
        result = _run(
            [
                "psql",
                "-h",
                host,
                "-p",
                port,
                "-U",
                user,
                "-d",
                database,
                "-v",
                "ON_ERROR_STOP=1",
                "-f",
                str(sql_path),
            ],
            env=env,
            check=False,
        )
        if result.returncode != 0:
            raise AssertionError(
                f"migration {directory.name} failed\n{_redact(result.stdout + result.stderr)}"
            )


class PublishedDatabaseTests(unittest.TestCase):
    def test_agent_compose_stacks_do_not_publish_the_database(self) -> None:
        violations: list[str] = []
        for relative in AGENT_COMPOSE_FILES:
            service = _postgres_service(_load_yaml(relative))
            self.assertIsNotNone(service, relative)
            assert service is not None
            if service.get("ports"):
                violations.append(
                    f"{relative}: postgres publishes host ports {service.get('ports')!r}; "
                    "only the Compose network should reach it"
                )
        self.assertEqual(violations, [])

    def test_development_compose_does_not_publish_the_database_beyond_loopback(self) -> None:
        service = _postgres_service(_load_yaml(DEVELOPMENT_COMPOSE))
        self.assertIsNotNone(service)
        assert service is not None
        offenders = [
            address
            for address in published_host_addresses(service)
            if address not in LOOPBACK_HOSTS
        ]
        self.assertEqual(
            offenders,
            [],
            f"{DEVELOPMENT_COMPOSE}: postgres host bindings must be loopback, got {service.get('ports')!r}",
        )

    def test_shipped_config_does_not_contain_a_literal_database_password(self) -> None:
        violations: list[str] = []
        for relative in COMPOSE_FILES:
            violations.extend(credential_violations(relative, _load_yaml(relative)))
        for relative in HELM_VALUE_FILES:
            violations.extend(credential_violations(relative, _load_yaml(relative)))
        for relative in ENV_EXAMPLES:
            violations.extend(env_file_violations(relative))
        self.assertEqual(violations, [])

    def test_documented_stack_host_client_cannot_read_or_modify_stored_files(self) -> None:
        """A client that can open the published host port must not be able to
        authenticate with the credentials the Compose file ships and then read
        or modify task, message, and file rows.
        """
        document = _load_yaml("docker/docker-compose.yml")
        service = _postgres_service(document)
        self.assertIsNotNone(service)
        assert service is not None
        still_configured = bool(service.get("ports")) and (
            ships_literal_secret(_env_map(service).get("POSTGRES_PASSWORD"))
            or url_embeds_password(_env_map(service).get("DATABASE_URL", ""))
        )
        if not _docker_available():
            if still_configured:
                self.fail(
                    "docker/docker-compose.yml still publishes the database with a "
                    "shipped password, and Docker is required to exercise that client path"
                )
            return

        self._exercise_published_port(still_configured)

    def _exercise_published_port(self, still_configured: bool) -> None:
        started = _run(
            [
                "docker",
                "compose",
                "-f",
                str(DOCUMENTED_STACK),
                "up",
                "-d",
                "--no-deps",
                "postgres",
            ],
            check=False,
        )
        if started.returncode != 0:
            if still_configured:
                self.fail(
                    "documented database service did not start\n"
                    + _redact(started.stdout + started.stderr)
                )
            return
        try:
            _wait_until_ready()
            mapping = _run(["docker", "port", POSTGRES_CONTAINER, "5432"], check=False)
            published = [line.strip() for line in mapping.stdout.splitlines() if line.strip()]
            non_loopback = [
                line
                for line in published
                if not line.startswith("127.0.0.1:") and not line.startswith("[::1]:")
            ]
            if not non_loopback:
                self.assertFalse(
                    still_configured,
                    f"Compose file still ships a published database, but docker port returned {published!r}",
                )
                return

            user = _container_env("POSTGRES_USER")
            password = _container_env("POSTGRES_PASSWORD")
            database = _container_env("POSTGRES_DB")
            host, port, probe = _connect_published(non_loopback, user, password, database)
            if probe.returncode != 0:
                if still_configured:
                    self.fail(
                        "could not authenticate to the published port with the credentials "
                        "the running container was given\n" + _redact(probe.stderr)
                    )
                return

            settings = _psql(host, port, user, password, database, "SHOW listen_addresses;")
            _apply_migrations(host, port, user, password, database)
            file_body = "stored-file-body"
            rewritten = "rewritten-task-description"
            message_text = "original-message"
            setup = _psql(
                host,
                port,
                user,
                password,
                database,
                f"""
                INSERT INTO "Task" (id, description, model, "updatedAt")
                VALUES ('exposure-task', 'original-task', '{{"provider":"exposure"}}'::jsonb, CURRENT_TIMESTAMP);
                INSERT INTO "Message" (id, content, role, "taskId", "updatedAt")
                VALUES (
                  'exposure-message',
                  '{{"type":"text","text":"{message_text}"}}'::jsonb,
                  'USER',
                  'exposure-task',
                  CURRENT_TIMESTAMP
                );
                INSERT INTO "File" (id, name, type, size, data, "taskId", "updatedAt")
                VALUES (
                  'exposure-file',
                  'notes.txt',
                  'text/plain',
                  {len(file_body)},
                  '{file_body}',
                  'exposure-task',
                  CURRENT_TIMESTAMP
                );
                UPDATE "Task" SET description = '{rewritten}' WHERE id = 'exposure-task';
                SELECT f.data || '|' || t.description || '|' || m.content::text
                FROM "File" f
                JOIN "Task" t ON t.id = f."taskId"
                JOIN "Message" m ON m."taskId" = t.id
                WHERE f.id = 'exposure-file';
                """,
            )
            self.assertEqual(
                setup.returncode,
                0,
                "client query failed\n" + _redact(setup.stderr + setup.stdout),
            )
            readable = (
                file_body in setup.stdout
                and rewritten in setup.stdout
                and message_text in setup.stdout
            )
            detail = (
                f"published={published!r} connected={host}:{port} "
                f"listen_addresses={settings.stdout.strip()!r} row={setup.stdout.strip()!r}"
            )
            self.assertFalse(
                readable,
                "a host-network client authenticated with the shipped database credentials "
                "and read the full file body plus task and message rows. " + detail,
            )
        finally:
            _run(
                ["docker", "compose", "-f", str(DOCUMENTED_STACK), "down", "-v"],
                check=False,
            )


def _split_host_port(binding: str) -> tuple[str, str]:
    if binding.startswith("["):
        host, port = binding[1:].split("]:", 1)
        return host, port
    host, port = binding.rsplit(":", 1)
    return host, port


if __name__ == "__main__":
    unittest.main()
