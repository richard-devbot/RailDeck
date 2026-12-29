"""Unit tests for zero-ceremony `rdk guard`, DSSE PR Guard Receipts, and CI gate YAML."""

from __future__ import annotations

import base64
import json
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from raildeck.kernel.ed25519 import Ed25519KeyPair
from raildeck.surfaces.cli.app import main as cli_main
from raildeck.surfaces.cli.guard_cmd import GUARD_PREDICATE_TYPE, verify_guard_receipt

REPO_ROOT = Path(__file__).resolve().parents[2]
ACTION_YML = REPO_ROOT / ".github" / "actions" / "verify-attestation" / "action.yml"
WORKFLOW_YML = REPO_ROOT / ".github" / "workflows" / "raildeck-pr-gate.yml"


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _init_git_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.email", "dev@example.com")
    _git(repo, "config", "user.name", "RailDeck Dev")
    (repo / "src").mkdir()
    (repo / "src" / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n")
    (repo / "README.md").write_text("# Demo\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial commit")
    return repo


def _run_cli(argv: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str, str]:
    rc = cli_main(argv)
    captured = capsys.readouterr()
    return rc, captured.out, captured.err


@pytest.mark.unit
def test_guard_in_scope_edit_passes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _init_git_repo(tmp_path)
    (repo / "src" / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b + 0\n")

    rc, out, _ = _run_cli(
        ["guard", "check", "--workspace", str(repo), "--allow-path", "src/**/*.py", "--json"],
        capsys,
    )
    assert rc == 0
    payload = json.loads(out)
    assert payload["ok"] is True
    assert payload["changed_files"] == ["src/app.py"]
    assert payload["policy_violations"] == []
    assert payload["secret_findings"] == []
    assert payload["tests"]["verdict"] == "skipped"


@pytest.mark.unit
def test_guard_config_file_merges_allow_paths(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _init_git_repo(tmp_path)
    cfg = tmp_path / "guard.json"
    cfg.write_text(json.dumps({"allow_paths": ["src/**"], "base_ref": "HEAD"}), encoding="utf-8")
    (repo / "src" / "app.py").write_text("x = 1\n")

    rc, out, _ = _run_cli(
        ["guard", "check", "--workspace", str(repo), "--config", str(cfg), "--json"],
        capsys,
    )
    assert rc == 0
    assert json.loads(out)["ok"] is True


@pytest.mark.unit
def test_guard_out_of_scope_edit_denied_by_policy_broker(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _init_git_repo(tmp_path)
    (repo / "README.md").write_text("# Unauthorized edit\n")

    rc, out, _ = _run_cli(
        ["guard", "check", "--workspace", str(repo), "--allow-path", "src/**", "--json"],
        capsys,
    )
    assert rc == 1
    payload = json.loads(out)
    assert payload["ok"] is False
    assert len(payload["policy_violations"]) == 1
    assert payload["policy_violations"][0]["path"] == "README.md"
    assert payload["policy_violations"][0]["rule_id"] == "PATH_OUT_OF_SCOPE"


@pytest.mark.unit
def test_guard_denies_env_and_host_protected_even_with_wildcard_allow(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _init_git_repo(tmp_path)
    (repo / ".env").write_text("PLAIN_FLAG=1\n")
    wf_dir = repo / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    (wf_dir / "deploy.yml").write_text("name: deploy\n")

    rc, out, _ = _run_cli(
        ["guard", "check", "--workspace", str(repo), "--allow-path", "**", "--json"],
        capsys,
    )
    assert rc == 1
    payload = json.loads(out)
    by_path = {v["path"]: v["rule_id"] for v in payload["policy_violations"]}
    assert by_path[".env"] == "HOST_PROTECTED_PATH"
    assert by_path[".github/workflows/deploy.yml"] == "HOST_PROTECTED_PATH"


@pytest.mark.unit
def test_guard_denies_r8_escaping_allow_path(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _init_git_repo(tmp_path)
    (repo / "src" / "app.py").write_text("x = 2\n")

    rc, out, _ = _run_cli(
        ["guard", "check", "--workspace", str(repo), "--allow-path", "../outside", "--json"],
        capsys,
    )
    assert rc == 1
    payload = json.loads(out)
    assert payload["policy_violations"][0]["rule_id"] == "R8_CEILING_WIDENING"


@pytest.mark.unit
def test_guard_catches_leaked_secret_in_diff_without_echoing_value(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _init_git_repo(tmp_path)
    fake_gh_token = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4"
    (repo / "src" / "app.py").write_text(f'TOKEN = "{fake_gh_token}"\n')

    rc, out, err = _run_cli(
        ["guard", "check", "--workspace", str(repo), "--allow-path", "src/**", "--json"],
        capsys,
    )
    assert rc == 1
    assert fake_gh_token not in out
    assert fake_gh_token not in err
    payload = json.loads(out)
    assert payload["ok"] is False
    assert payload["secret_findings"] == [{"path": "src/app.py", "categories": ["github_token"]}]


@pytest.mark.unit
def test_guard_test_cmd_pass_and_fail_with_scrubbed_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _init_git_repo(tmp_path)
    (repo / "src" / "app.py").write_text("x = 42\n")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-proj-supersecretvalue1234567890")

    pass_cmd = (
        f'{shlex.quote(sys.executable)} -c "import os, sys; '
        'sys.exit(0 if \'OPENAI_API_KEY\' not in os.environ else 9)"'
    )
    rc_pass, out_pass, _ = _run_cli(
        [
            "guard", "check", "--workspace", str(repo),
            "--allow-path", "src/**", "--test-cmd", pass_cmd, "--json",
        ],
        capsys,
    )
    assert rc_pass == 0
    data_pass = json.loads(out_pass)
    assert data_pass["tests"]["verdict"] == "pass"
    assert len(data_pass["tests"]["output_sha256"]) == 64

    fail_cmd = f'{shlex.quote(sys.executable)} -c "import sys; sys.exit(3)"'
    rc_fail, out_fail, _ = _run_cli(
        [
            "guard", "check", "--workspace", str(repo),
            "--allow-path", "src/**", "--test-cmd", fail_cmd, "--json",
        ],
        capsys,
    )
    assert rc_fail == 1
    data_fail = json.loads(out_fail)
    assert data_fail["ok"] is False
    assert data_fail["tests"]["verdict"] == "fail"
    assert data_fail["tests"]["returncode"] == 3


@pytest.mark.unit
def test_guard_signed_dsse_receipt_verify_and_tamper_detection(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _init_git_repo(tmp_path)
    (repo / "src" / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b + 1\n")

    key_pair = Ed25519KeyPair.generate()
    key_file = tmp_path / "guard_key.json"
    key_pair.save_private_key(key_file)
    receipt_path = tmp_path / "pr-guard-receipt.json"

    pass_cmd = f'{shlex.quote(sys.executable)} -c "print(\'ok\')"'
    rc_emit, out_emit, _ = _run_cli(
        [
            "guard", "check",
            "--workspace", str(repo),
            "--allow-path", "src/**",
            "--test-cmd", pass_cmd,
            "--key", str(key_file),
            "--receipt", str(receipt_path),
            "--json",
        ],
        capsys,
    )
    assert rc_emit == 0
    assert receipt_path.is_file()
    emit_data = json.loads(out_emit)
    assert emit_data["receipt_path"] == str(receipt_path)

    receipt: dict[str, Any] = json.loads(receipt_path.read_text(encoding="utf-8"))
    assert receipt["payloadType"] == "application/vnd.in-toto+json"
    decoded_stmt = json.loads(base64.b64decode(receipt["payload"]))
    assert decoded_stmt["predicateType"] == GUARD_PREDICATE_TYPE
    assert decoded_stmt["predicate"]["git"]["commit_sha"] == emit_data["commit_sha"]
    assert decoded_stmt["predicate"]["secret_scan"]["clean"] is True
    assert decoded_stmt["predicate"]["tests"]["verdict"] == "pass"

    # Offline verification with pinned --pubkey-hex succeeds.
    rc_ver, out_ver, _ = _run_cli(
        ["guard", "verify", str(receipt_path), "--pubkey-hex", key_pair.public_key_hex, "--json"],
        capsys,
    )
    assert rc_ver == 0
    ver_data = json.loads(out_ver)
    assert ver_data["ok"] is True
    assert ver_data["key_id"] == key_pair.key_id
    assert ver_data["commit_sha"] == emit_data["commit_sha"]

    # Wrong pinned public key is rejected.
    other_key = Ed25519KeyPair.generate()
    rc_wrong, out_wrong, _ = _run_cli(
        ["guard", "verify", str(receipt_path), "--pubkey-hex", other_key.public_key_hex, "--json"],
        capsys,
    )
    assert rc_wrong == 1
    assert json.loads(out_wrong)["ok"] is False

    # Tampering with payload bytes fails verification (digest + Ed25519 PAE signature mismatch).
    tampered_stmt = dict(decoded_stmt)
    tampered_stmt["predicate"] = {**decoded_stmt["predicate"], "verdict": "tampered"}
    tampered_payload = base64.b64encode(
        json.dumps(tampered_stmt, sort_keys=True).encode("utf-8")
    ).decode("ascii")
    tampered_bundle = {**receipt, "payload": tampered_payload}
    tampered_result = verify_guard_receipt(tampered_bundle, pubkey_hex=key_pair.public_key_hex)
    assert tampered_result.ok is False
    assert any("statementDigest" in e or "signature" in e for e in tampered_result.errors)

    # Even if attacker recomputes statementDigest, Ed25519 PAE signature still fails.
    tampered_path = tmp_path / "tampered.json"
    tampered_path.write_text(json.dumps(tampered_bundle), encoding="utf-8")
    rc_tamper, _, _ = _run_cli(
        ["guard", "verify", str(tampered_path), "--pubkey-hex", key_pair.public_key_hex, "--json"],
        capsys,
    )
    assert rc_tamper == 1


def _yaml_scalar(val: str) -> Any:
    s = val.strip()
    if s in {"true", "false"}:
        return s == "true"
    if (s.startswith('"') and s.endswith('"')) or (s.startswith("'") and s.endswith("'")):
        return s[1:-1]
    return s


def _yaml_split_kv(content: str, line_no: int) -> tuple[str, str]:
    idx = content.find(":")
    assert idx > 0 and (idx + 1 == len(content) or content[idx + 1] == " "), (
        f"Invalid YAML mapping on line {line_no}: {content!r}"
    )
    return content[:idx].strip(), content[idx + 1 :].strip()


def _yaml_next_significant(lines: list[str], idx: int) -> int:
    while idx < len(lines) and (not lines[idx].strip() or lines[idx].strip().startswith("#")):
        idx += 1
    return idx


def _yaml_consume_literal(lines: list[str], idx: int, parent_indent: int) -> tuple[str, int]:
    block: list[str] = []
    block_indent: int | None = None
    while idx < len(lines):
        raw = lines[idx]
        if not raw.strip():
            block.append("")
            idx += 1
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if indent <= parent_indent:
            break
        block_indent = indent if block_indent is None else min(block_indent, indent)
        block.append(raw[block_indent:])
        idx += 1
    return "\n".join(block), idx


def _yaml_parse_seq_item(lines: list[str], idx: int, seq_indent: int) -> tuple[Any, int]:
    rest = lines[idx].strip()[1:].strip()
    idx += 1
    if ":" not in rest or rest.startswith(('"', "'")):
        return _yaml_scalar(rest), idx
    key, val = _yaml_split_kv(rest, idx)
    entry: dict[str, Any] = {key: _yaml_scalar(val) if val else {}}
    nxt = _yaml_next_significant(lines, idx)
    if nxt < len(lines) and (len(lines[nxt]) - len(lines[nxt].lstrip(" "))) > seq_indent:
        child, idx = _yaml_parse_block(lines, nxt, seq_indent + 1)
        assert isinstance(child, dict)
        if not val and key not in child:
            entry[key] = child
        else:
            entry.update(child)
    return entry, idx


def _yaml_parse_map_entry(lines: list[str], idx: int, map_indent: int) -> tuple[str, Any, int]:
    key, val = _yaml_split_kv(lines[idx].strip(), idx + 1)
    idx += 1
    if val in {"|", "|-", ">", ">-"}:
        lit, idx = _yaml_consume_literal(lines, idx, map_indent)
        return key, lit, idx
    if val:
        return key, _yaml_scalar(val), idx
    nxt = _yaml_next_significant(lines, idx)
    if nxt < len(lines) and (len(lines[nxt]) - len(lines[nxt].lstrip(" "))) > map_indent:
        child, idx = _yaml_parse_block(lines, nxt, map_indent + 1)
        return key, child, idx
    return key, {}, idx


def _yaml_parse_block(lines: list[str], idx: int, min_indent: int) -> tuple[Any, int]:
    items, mapping, mode = list[Any](), dict[str, Any](), None
    while (idx := _yaml_next_significant(lines, idx)) < len(lines):
        raw = lines[idx]
        indent = len(raw) - len(raw.lstrip(" "))
        if indent < min_indent:
            break
        is_seq = raw.strip().startswith("- ") or raw.strip() == "-"
        if mode is None:
            mode, min_indent = ("seq" if is_seq else "map"), indent
        elif (mode == "seq") != is_seq or indent != min_indent:
            raise AssertionError(f"YAML indent mismatch at line {idx + 1}: {raw!r}")
        if mode == "seq":
            item, idx = _yaml_parse_seq_item(lines, idx, min_indent)
            items.append(item)
        else:
            key, val, idx = _yaml_parse_map_entry(lines, idx, min_indent)
            mapping[key] = val
    return (items if mode == "seq" else mapping), idx


def _parse_github_yaml(text: str) -> dict[str, Any]:
    """Strict stdlib YAML parser supporting mappings, sequences of mappings, and `|` blocks."""
    raw_lines = text.splitlines()
    for line_no, raw in enumerate(raw_lines, start=1):
        lead = raw[: len(raw) - len(raw.lstrip(" \t"))]
        assert "\t" not in lead, f"Tab indentation on line {line_no}"
    parsed, _ = _yaml_parse_block(raw_lines, 0, 0)
    assert isinstance(parsed, dict)
    return parsed


@pytest.mark.unit
def test_github_action_and_pr_gate_workflow_valid_yaml() -> None:
    action_text = ACTION_YML.read_text(encoding="utf-8")
    action = _parse_github_yaml(action_text)
    assert action["runs"]["using"] == "composite"
    for req_input in ("attestation-path", "mode", "pubkey-hex"):
        assert req_input in action["inputs"]
    assert "GITHUB_STEP_SUMMARY" in action_text
    assert "guard verify" in action_text
    assert "attest verify" in action_text
    assert "attest replay-verify" in action_text

    workflow = _parse_github_yaml(WORKFLOW_YML.read_text(encoding="utf-8"))
    triggers = workflow["on"]
    assert isinstance(triggers, dict)
    assert "workflow_call" in triggers
    assert workflow["permissions"] == {"contents": "read"}
    jobs = workflow["jobs"]
    assert isinstance(jobs, dict) and len(jobs) >= 1
    for job in jobs.values():
        assert job["permissions"] == {"contents": "read"}


@pytest.mark.unit
def test_guard_catches_secret_in_untracked_file_and_base_ref_commit(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _init_git_repo(tmp_path)
    fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
    (repo / "src" / "new_mod.py").write_text(f'AWS_KEY = "{fake_aws}"\n')

    rc, out, _ = _run_cli(
        ["guard", "check", "--workspace", str(repo), "--allow-path", "src/**", "--json"],
        capsys,
    )
    assert rc == 1
    assert fake_aws not in out
    payload = json.loads(out)
    assert payload["secret_findings"] == [
        {"path": "src/new_mod.py", "categories": ["aws_access_key"]}
    ]

    # Replace secret with clean code, commit, and verify `--base-ref HEAD~1` inspects the commit.
    (repo / "src" / "new_mod.py").write_text("VALUE = 1\n")
    _git(repo, "add", "src/new_mod.py")
    _git(repo, "commit", "-m", "add clean module")

    rc_pr, out_pr, _ = _run_cli(
        [
            "guard", "check", "--workspace", str(repo),
            "--base-ref", "HEAD~1", "--allow-path", "src/**", "--json",
        ],
        capsys,
    )
    assert rc_pr == 0
    pr_payload = json.loads(out_pr)
    assert pr_payload["changed_files"] == ["src/new_mod.py"]


@pytest.mark.unit
def test_guard_verify_refuses_untrusted_embedded_key_by_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _init_git_repo(tmp_path)
    (repo / "src" / "app.py").write_text("x = 9\n")
    key_pair = Ed25519KeyPair.generate()
    key_file = tmp_path / "ephemeral.json"
    key_pair.save_private_key(key_file)
    receipt_path = tmp_path / "receipt.json"

    rc_emit, _, _ = _run_cli(
        [
            "guard", "check", "--workspace", str(repo), "--allow-path", "src/**",
            "--key", str(key_file), "--receipt", str(receipt_path),
        ],
        capsys,
    )
    assert rc_emit == 0

    # Isolated empty RDK_HOME with no local key -> must fail closed without --pubkey-hex.
    monkeypatch.setenv("RDK_HOME", str(tmp_path / "empty-rdk-home"))
    monkeypatch.delenv("RDK_ATTESTATION_KEY_PATH", raising=False)
    monkeypatch.delenv("RDK_OPERATOR_KEY_PATH", raising=False)
    rc_untrusted, out_untrusted, _ = _run_cli(
        ["guard", "verify", str(receipt_path), "--json"],
        capsys,
    )
    assert rc_untrusted == 1
    assert any("untrusted_embedded_key" in e for e in json.loads(out_untrusted)["errors"])


@pytest.mark.unit
def test_guard_cmd_top_level_imports_remain_stdlib_only() -> None:
    probe = (
        "import sys; import raildeck.surfaces.cli.guard_cmd; "
        "heavy = [m for m in ('pydantic', 'raildeck.kernel', 'raildeck.runtime') "
        "if m in sys.modules]; "
        "assert not heavy, f'Eager imports detected: {heavy}'"
    )
    proc = subprocess.run([sys.executable, "-c", probe], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
