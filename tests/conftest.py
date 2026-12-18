"""Shared pytest fixtures for Raildeck test isolation."""

from __future__ import annotations

import importlib
import json
import os
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

_OPTIONAL_EXTRA_PREFIXES: tuple[str, ...] = ("raildeck_studio3d", "raildeck_packs")
_TEST_OPERATOR_SEED_HEX = "a2" * 32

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
    return f"{sys.executable} {script} {_TEST_OPERATOR_SEED_HEX}"


@pytest.fixture(scope="session")
def _test_operator_pubkey() -> tuple[str, str]:
    """Return `(key_id, public_key_hex)` matching `_test_operator_signer_cmd`."""
    from raildeck.kernel.ed25519 import Ed25519KeyPair

    kp = Ed25519KeyPair(bytes.fromhex(_TEST_OPERATOR_SEED_HEX))
    return kp.key_id, kp.public_key_hex


@pytest.fixture(autouse=True)
def _isolate_rdk_home(
    tmp_path_factory: pytest.TempPathFactory,
    monkeypatch: pytest.MonkeyPatch,
    _test_operator_signer_cmd: str,
    _test_operator_pubkey: tuple[str, str],
) -> Path:
    """Isolate `RDK_HOME` + in-process system pin per test (never via production env vars)."""
    from raildeck.kernel import _system_pin

    rdk_home = tmp_path_factory.mktemp("rdk_home")
    pin_dir = tmp_path_factory.mktemp("rdk_sys_pin").resolve()
    pin_file = pin_dir / "operator.pub.json"
    kid, pub_hex = _test_operator_pubkey
    pin_file.write_text(
        json.dumps(
            {
                "alg": "ed25519",
                "key_id": kid,
                "public_key_hex": pub_hex,
                "pinned_by": "pytest_conftest",
                "schema_version": 1,
            }
        )
        + "\n",
        encoding="utf-8",
    )
    if os.name == "posix":
        os.chmod(pin_dir, 0o755)
        os.chmod(pin_file, 0o644)
    monkeypatch.setattr(_system_pin, "_SYSTEM_PIN_PATH", pin_file)
    monkeypatch.setattr(_system_pin, "_REQUIRE_ROOT_PIN_OWNER", False)
    monkeypatch.setenv("RDK_HOME", str(rdk_home))
    monkeypatch.setenv("RDK_OPERATOR_SIGNER_CMD", _test_operator_signer_cmd)
    monkeypatch.delenv("RDK_OPERATOR_SSH_KEY", raising=False)
    return rdk_home


def _is_optional_extra_mod(name: str) -> bool:
    return any(name == p or name.startswith(f"{p}.") for p in _OPTIONAL_EXTRA_PREFIXES)


@pytest.fixture(autouse=True)
def _isolate_optional_extra_modules() -> Iterator[None]:
    """Evict optional extras loaded via `syspath_prepend` from `sys.modules` on teardown."""
    before = {name for name in sys.modules if _is_optional_extra_mod(name)}
    try:
        yield
    finally:
        leaked = [
            name
            for name in list(sys.modules)
            if name not in before and _is_optional_extra_mod(name)
        ]
        for name in leaked:
            sys.modules.pop(name, None)
        if leaked:
            importlib.invalidate_caches()
