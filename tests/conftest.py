"""Shared pytest fixtures for Raildeck test isolation."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

_TEST_SIGNER_CODE = """
import base64, json, sys
from raildeck.kernel.ed25519 import Ed25519KeyPair

kp = Ed25519KeyPair(bytes.fromhex(sys.argv[1]))
payload = base64.b64decode(sys.stdin.buffer.read())
print(json.dumps({
    "key_id": kp.key_id,
    "public_key_hex": kp.public_key_hex,
    "sig_hex": kp.sign(payload).hex(),
}))
""".strip()


@pytest.fixture(scope="session")
def _test_operator_signer_cmd(tmp_path_factory: pytest.TempPathFactory) -> str:
    """Create one real out-of-process Ed25519 external signer script for the test session."""
    signer_dir = tmp_path_factory.mktemp("rdk_test_signer")
    script = signer_dir / "operator_signer.py"
    script.write_text(_TEST_SIGNER_CODE + "\n", encoding="utf-8")
    seed_hex = "a2" * 32
    return f"{sys.executable} {script} {seed_hex}"


@pytest.fixture(autouse=True)
def _isolate_rdk_home(
    tmp_path_factory: pytest.TempPathFactory,
    monkeypatch: pytest.MonkeyPatch,
    _test_operator_signer_cmd: str,
) -> Path:
    """Isolate `RDK_HOME` per test and wire a real out-of-process external operator signer."""
    rdk_home = tmp_path_factory.mktemp("rdk_home")
    monkeypatch.setenv("RDK_HOME", str(rdk_home))
    monkeypatch.setenv("RDK_OPERATOR_SIGNER_CMD", _test_operator_signer_cmd)
    monkeypatch.delenv("RDK_OPERATOR_SSH_KEY", raising=False)
    return rdk_home
