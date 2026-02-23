"""Fixtures for aws-guardrail integration tests.

Uses moto's ThreadedMotoServer to provide real HTTP endpoints for
EC2, IAM, DynamoDB, Lambda, STS, and S3. The Go binary is built once
and started as a subprocess in reverse-proxy mode pointing at moto.
boto3 clients send real SigV4-signed requests through the guardrail proxy.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import tempfile
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any, Protocol, TypedDict

import boto3
import pytest
import yaml
from filelock import FileLock
from moto.server import ThreadedMotoServer

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def find_free_port() -> int:
    """Find a free port. Uses SO_REUSEADDR to minimize the TOCTOU race window."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", 0))
        _, port = s.getsockname()
        return int(port)


_MAX_PORT_RETRIES = 3


def wait_for_port(port: int, host: str = "127.0.0.1", timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=0.1):
                return
        except OSError:
            time.sleep(0.1)
    raise TimeoutError(f"Port {port} not ready after {timeout}s")


def parse_audit_log(path: str, min_entries: int = 1, timeout: float = 5.0) -> list[dict[str, Any]]:
    """Read JSONL audit log file, retrying until min_entries are available."""
    deadline = time.monotonic() + timeout
    entries: list[dict[str, Any]] = []
    while time.monotonic() < deadline:
        entries = []
        try:
            with open(path) as f:
                for line in f:
                    line = line.strip()
                    if line:
                        entries.append(json.loads(line))
        except FileNotFoundError:
            pass
        if len(entries) >= min_entries:
            return entries
        time.sleep(0.2)
    return entries


# ---------------------------------------------------------------------------
# Type definitions
# ---------------------------------------------------------------------------


class GuardrailContext(TypedDict):
    proxy_url: str
    moto_endpoint: str
    audit_log_path: str | None


PolicyDict = dict[str, Any]


class GuardrailStarter(Protocol):
    def __call__(
        self,
        policies: dict[str, PolicyDict] | None = None,
        credential_mode: str = "inject",
        mode: str = "reverse",
        tls: dict[str, Any] | None = None,
        approval: dict[str, Any] | None = None,
        audit_to_file: bool = False,
        account_id: str | None = None,
        authentication: dict[str, Any] | None = None,
        use_policy: str = "default",
        deny_mode: str | None = None,
    ) -> GuardrailContext: ...


# ---------------------------------------------------------------------------
# Session-scoped: binary build
# ---------------------------------------------------------------------------


@pytest.fixture(scope="session")
def integration_bin_dir() -> Path:
    d = Path(__file__).parent / "bin"
    d.mkdir(exist_ok=True)
    return d


@pytest.fixture(scope="session")
def guardrail_binary(integration_bin_dir: Path) -> Path:
    binary = integration_bin_dir / "aws-guardrail"
    lock = FileLock(str(binary) + ".lock", timeout=120)

    with lock:
        if binary.exists():
            return binary
        project_root = Path(__file__).parent.parent.parent
        result = subprocess.run(
            ["go", "build", "-o", str(binary), "./cmd/aws-guardrail"],
            cwd=str(project_root),
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            pytest.fail(f"Failed to build aws-guardrail:\n{result.stderr}")
    return binary


# ---------------------------------------------------------------------------
# Function-scoped: moto server
# ---------------------------------------------------------------------------


@pytest.fixture
def moto_server() -> Iterator[str]:
    """Start a moto server on a random port."""
    server = ThreadedMotoServer(port=0, verbose=False)
    server.start()
    _, port = server.get_host_and_port()
    endpoint = f"http://127.0.0.1:{port}"
    yield endpoint
    server.stop()


# ---------------------------------------------------------------------------
# Session fixture: pre-configured boto3 session with test credentials
# ---------------------------------------------------------------------------


@pytest.fixture
def testing_session() -> boto3.Session:
    """A boto3 session pre-configured with test credentials."""
    return boto3.Session(
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
        aws_session_token="testing",
        region_name="ap-northeast-1",
    )


# ---------------------------------------------------------------------------
# Core fixture: guardrail proxy with moto backend
# ---------------------------------------------------------------------------


@pytest.fixture
def guardrail_with_moto(
    guardrail_binary: Path,
    moto_server: str,
) -> Iterator[GuardrailStarter]:
    """
    Start an aws-guardrail proxy, configured with the given policies,
    pointed at a moto backend.

    Usage in tests:
        def test_something(guardrail_with_moto):
            ctx = guardrail_with_moto(policies={"default": {"statements": [...]}})
    """

    processes: list[subprocess.Popen[bytes]] = []
    tmpfiles: list[str] = []

    def _start(
        policies: dict[str, PolicyDict] | None = None,
        credential_mode: str = "inject",
        mode: str = "reverse",
        tls: dict[str, Any] | None = None,
        approval: dict[str, Any] | None = None,
        audit_to_file: bool = False,
        account_id: str | None = None,
        authentication: dict[str, Any] | None = None,
        use_policy: str = "default",
        deny_mode: str | None = None,
    ) -> GuardrailContext:
        last_err: str | None = None

        # Audit log file
        audit_log_path: str | None = None
        if audit_to_file:
            audit_file = tempfile.NamedTemporaryFile(mode="w", suffix=".jsonl", delete=False)
            audit_file.close()
            audit_log_path = audit_file.name
            tmpfiles.append(audit_log_path)

        for _attempt in range(_MAX_PORT_RETRIES):
            proxy_port = find_free_port()

            creds_cfg: dict[str, Any] = {"mode": credential_mode}
            if authentication is not None:
                creds_cfg["authentication"] = authentication

            # Build policies map. If none provided, create a default allow-all.
            policies_map = (
                policies
                if policies is not None
                else {
                    "default": {
                        "statements": [{"effect": "Allow", "actions": ["*"], "resources": ["*"]}],
                    },
                }
            )

            # Inject denyMode into the active policy if specified.
            if deny_mode is not None and use_policy in policies_map:
                policies_map[use_policy]["denyMode"] = deny_mode

            cfg: dict[str, Any] = {
                "listen": {"address": f"127.0.0.1:{proxy_port}"},
                "mode": mode,
                "credentials": creds_cfg,
                "policies": policies_map,
            }

            # Only set usePolicy when there are policies to reference.
            if policies_map:
                cfg["usePolicy"] = use_policy

            # Only set upstream for reverse mode
            if mode == "reverse":
                cfg["upstream"] = moto_server

            # TLS config
            if tls is not None:
                cfg["tls"] = tls

            # Approval config
            if approval is not None:
                cfg["approval"] = approval
            else:
                cfg["approval"] = {"enabled": False}

            # Audit config
            if audit_to_file and audit_log_path:
                cfg["audit"] = {"enabled": True, "output": audit_log_path}
            else:
                cfg["audit"] = {"enabled": True, "output": "stderr"}

            # Account ID
            if account_id is not None:
                cfg["accountId"] = account_id

            config_file = tempfile.NamedTemporaryFile(mode="w", suffix=".yaml", delete=False)
            yaml.dump(cfg, config_file)
            config_file.close()
            tmpfiles.append(config_file.name)

            # For inject mode, the proxy needs AWS credentials to re-sign requests.
            # Provide dummy credentials that moto will accept.
            proc_env = os.environ.copy()
            if credential_mode == "inject":
                proc_env.setdefault("AWS_ACCESS_KEY_ID", "testing")
                proc_env.setdefault("AWS_SECRET_ACCESS_KEY", "testing")
                proc_env.setdefault("AWS_DEFAULT_REGION", "ap-northeast-1")

            proc = subprocess.Popen(
                [str(guardrail_binary), "--config", config_file.name],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=proc_env,
            )

            try:
                wait_for_port(proxy_port, timeout=10.0)
            except TimeoutError:
                proc.terminate()
                _, stderr = proc.communicate(timeout=5)
                last_err = stderr.decode()
                # Port may have been stolen between find_free_port() and
                # the proxy's bind(); retry with a fresh port.
                continue

            processes.append(proc)
            return GuardrailContext(
                proxy_url=f"http://127.0.0.1:{proxy_port}",
                moto_endpoint=moto_server,
                audit_log_path=audit_log_path,
            )

        pytest.fail(f"Guardrail proxy failed to start after {_MAX_PORT_RETRIES} attempts (port race?):\n{last_err}")

    yield _start

    # Teardown
    for proc in processes:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
    for f in tmpfiles:
        try:
            os.unlink(f)
        except OSError:
            pass
