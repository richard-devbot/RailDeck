"""`rdk guard` zero-ceremony single-PR guardrails CLI (stdlib-only top-level)."""

from __future__ import annotations

import argparse
import asyncio
import base64
import binascii
import hmac
import json
import os
import re
import shlex
import subprocess
import sys
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

GUARD_PREDICATE_TYPE = "https://raildeck.dev/attestation/pr-guard/v1"
_WIN_DRIVE_RE = re.compile(r"^[A-Za-z]:(?:/|$)")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_GLOB_TOKEN_RE = re.compile(r"\*\*/|\*\*|\*|\?|[^*?]+")
_GLOB_MAP = {"**/": "(?:.*/)?", "**": ".*", "*": "[^/]*", "?": "[^/]"}
_SCAN_BYTE_CAP = 1_048_576


@dataclass(frozen=True)
class GuardCheckSpec:
    """Resolved inputs for a single `rdk guard check` evaluation."""

    workspace: Path
    allow_paths: tuple[str, ...]
    base_ref: str
    test_cmd: str | None
    test_timeout: float


@dataclass(frozen=True)
class GuardCheckReport:
    """Structured result of `rdk guard check`."""

    ok: bool
    commit_sha: str
    base_ref: str
    changed_files: tuple[str, ...]
    changed_files_digest: str
    allowed_paths: tuple[str, ...]
    policy_violations: tuple[dict[str, str], ...]
    secret_findings: tuple[dict[str, Any], ...]
    tests: dict[str, Any]
    receipt_path: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize report into a plain JSON-safe dictionary."""
        return {
            **asdict(self),
            "changed_files": list(self.changed_files),
            "allowed_paths": list(self.allowed_paths),
            "policy_violations": list(self.policy_violations),
            "secret_findings": list(self.secret_findings),
        }


@dataclass(frozen=True)
class GuardVerifyResult:
    """Offline verification result for an Ed25519 DSSE PR Guard Receipt."""

    ok: bool
    statement_digest: str
    key_id: str
    commit_sha: str
    verdict: str
    errors: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize verification result into a plain JSON-safe dictionary."""
        return {**asdict(self), "errors": list(self.errors)}


def _run_git(workspace: Path, git_args: tuple[str, ...]) -> tuple[int, bytes, str]:
    proc = subprocess.run(
        ["git", "-C", str(workspace), "-c", "core.quotepath=false", *git_args],
        capture_output=True, check=False,
    )
    return proc.returncode, proc.stdout, proc.stderr.decode("utf-8", errors="replace").strip()


def _norm_rel(raw: str) -> str:
    cleaned = raw.strip().replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned


def _is_escaping_pattern(pattern: str) -> bool:
    slashed = pattern.strip().replace("\\", "/")
    return (
        not slashed or "\x00" in slashed or slashed.startswith(("/", "~"))
        or bool(_WIN_DRIVE_RE.match(slashed)) or ".." in slashed.split("/")
    )


def _matches_any_glob(rel_path: str, patterns: tuple[str, ...]) -> bool:
    candidate = _norm_rel(rel_path)
    for pat in patterns:
        norm = _norm_rel(pat)
        if not norm:
            continue
        if not any(ch in norm for ch in "*?["):
            rx = re.compile(f"^{re.escape(norm.rstrip('/'))}(?:/.*)?$")
        else:
            src = f"{norm}**" if norm.endswith("/") else norm
            sub = lambda m: _GLOB_MAP.get(m.group(0), re.escape(m.group(0)))  # noqa: E731
            rx = re.compile(f"^{_GLOB_TOKEN_RE.sub(sub, src)}$")
        if rx.match(candidate) is not None:
            return True
    return False


def _collect_git_state(
    workspace: Path, base_ref: str
) -> tuple[str, tuple[str, ...], tuple[str, ...]]:
    rc_wt, out_wt, err_wt = _run_git(workspace, ("rev-parse", "--is-inside-work-tree"))
    if rc_wt != 0 or out_wt.strip() != b"true":
        raise RuntimeError(f"Workspace {workspace} is not a git repository: {err_wt}")
    rc_head, out_head, _ = _run_git(workspace, ("rev-parse", "HEAD"))
    commit_sha = out_head.decode("utf-8", errors="replace").strip() if rc_head == 0 else "UNBORN"
    rc_st, out_st, err_st = _run_git(workspace, ("status", "--porcelain", "-z", "-uall"))
    if rc_st != 0:
        raise RuntimeError(f"git status failed: {err_st}")
    changed, untracked, tokens, idx = set[str](), set[str](), out_st.split(b"\x00"), 0
    while idx < len(tokens):
        entry = tokens[idx].decode("utf-8", errors="replace")
        idx += 1
        if len(entry) >= 4 and (path := _norm_rel(entry[3:])):
            changed.add(path)
            if entry[:2] == "??":
                untracked.add(path)
            elif ("R" in entry[:2] or "C" in entry[:2]) and idx < len(tokens):
                if old := _norm_rel(tokens[idx].decode("utf-8", errors="replace")):
                    changed.add(old)
                idx += 1
    rc_diff, out_diff, err_diff = _run_git(workspace, ("diff", "--name-only", "-z", base_ref))
    if rc_diff == 0:
        changed.update(
            rel for tok in out_diff.split(b"\x00")
            if (rel := _norm_rel(tok.decode("utf-8", errors="replace")))
        )
    elif not (base_ref == "HEAD" and commit_sha == "UNBORN"):
        raise RuntimeError(f"git diff against base ref {base_ref!r} failed: {err_diff}")
    return commit_sha, tuple(sorted(changed)), tuple(sorted(untracked))


def _evaluate_policy(
    workspace: Path, changed_files: tuple[str, ...], allow_paths: tuple[str, ...]
) -> tuple[dict[str, str], ...]:
    from raildeck.contracts import (
        AgentRole,
        AutonomyLevel,
        BudgetCeiling,
        EnforcementTier,
        PolicyContext,
        ToolAction,
        ToolEffect,
    )
    from raildeck.governance.broker import PolicyBroker

    broker, ws_str = PolicyBroker(), str(workspace.resolve())
    effects = frozenset({ToolEffect.READ, ToolEffect.WRITE})
    parent = BudgetCeiling(allowed_effects=effects, allowed_paths=(ws_str,))
    escaping = tuple(p for p in allow_paths if _is_escaping_pattern(p))
    targets = changed_files if changed_files else ((".",) if escaping else ())
    violations: list[dict[str, str]] = []
    for rel_path in targets:
        if escaping:
            bpaths = escaping
        elif not allow_paths:
            bpaths = (ws_str,)
        elif _matches_any_glob(rel_path, allow_paths):
            bpaths = (str(workspace.resolve() / rel_path),)
        else:
            bpaths = (str(workspace.resolve() / ".rdk-guard-scope-deny"),)
        ctx = PolicyContext(
            run_id="rdk-guard", stage="pr-guard", actor_id="rdk-guard", role=AgentRole.BUILDER,
            autonomy_level=AutonomyLevel.AUTO_PILOT, enforcement_tier=EnforcementTier.TIER_1_KERNEL,
            budget_ceiling=BudgetCeiling(allowed_effects=effects, allowed_paths=bpaths),
            parent_ceiling=parent, workspace_root=ws_str,
            registered_tools=frozenset({"guard.write"}),
        )
        action = ToolAction(
            tool_name="guard.write", effect=ToolEffect.WRITE, arguments={"path": rel_path},
            target_paths=(rel_path,), call_id=f"guard:{rel_path}",
        )
        decision = broker.decide(action, ctx)
        if not decision.is_allowed:
            violations.append(
                {"path": rel_path, "rule_id": decision.rule_id, "reason": decision.reason}
            )
    return tuple(violations)


def _scan_secrets(
    workspace: Path, base_ref: str, untracked: tuple[str, ...]
) -> tuple[dict[str, Any], ...]:
    from raildeck.governance.secrets import SecretRedactor

    redactor, findings, seen = SecretRedactor(), list[dict[str, Any]](), set[str]()
    rc, diff_bytes, _ = _run_git(workspace, ("diff", "-U0", "--no-color", base_ref))
    if rc == 0 and diff_bytes:
        added, cur = dict[str, list[str]](), None
        for line in diff_bytes.decode("utf-8", errors="replace").splitlines():
            if line.startswith("+++ b/"):
                cur = _norm_rel(line[6:])
            elif line.startswith("+++ /dev/null"):
                cur = None
            elif line.startswith("+") and not line.startswith("+++ ") and cur is not None:
                added.setdefault(cur, []).append(line[1:])
        for fpath, lines in sorted(added.items()):
            _, cats = redactor.redact_with_matches("\n".join(lines))
            if cats:
                findings.append({"path": fpath, "categories": list(cats)})
                seen.add(fpath)
    for rel in untracked:
        full = workspace / rel
        if rel in seen or full.is_symlink() or not full.is_file():
            continue
        try:
            if full.stat().st_size > _SCAN_BYTE_CAP or b"\x00" in (raw := full.read_bytes()):
                continue
        except OSError:
            continue
        _, cats = redactor.redact_with_matches(raw.decode("utf-8", errors="replace"))
        if cats:
            findings.append({"path": rel, "categories": list(cats)})
    return tuple(findings)


def _run_test_command(workspace: Path, test_cmd: str | None, timeout: float) -> dict[str, Any]:
    if not test_cmd or not test_cmd.strip():
        return {"verdict": "skipped", "command": "", "returncode": None, "timed_out": False,
                "output_sha256": "", "detail": ""}
    from raildeck.contracts import sha256_hex
    from raildeck.governance.secrets import SecretRedactor
    from raildeck.runtime.process_tree import run_process_tree

    try:
        argv = shlex.split(test_cmd)
        if not argv:
            raise ValueError("Empty --test-cmd")
        res = asyncio.run(run_process_tree(argv, cwd=workspace, timeout_seconds=timeout))
    except (ValueError, OSError) as exc:
        return {"verdict": "fail", "command": test_cmd, "returncode": None, "timed_out": False,
                "output_sha256": "", "detail": str(exc)}
    redactor = SecretRedactor()
    digest = sha256_hex(f"{redactor.redact(res.stdout)}\n{redactor.redact(res.stderr)}".encode())
    ok = not res.timed_out and res.returncode == 0
    return {"verdict": "pass" if ok else "fail", "command": test_cmd, "returncode": res.returncode,
            "timed_out": res.timed_out, "output_sha256": digest,
            "detail": "timed out" if res.timed_out else ""}


def _build_guard_receipt(
    report: GuardCheckReport, workspace: Path, key_path: Path | None
) -> dict[str, Any]:
    from raildeck.contracts import canonical_json_bytes, sha256_hex
    from raildeck.kernel.attestation import DSSE_PAYLOAD_TYPE, IN_TOTO_STATEMENT_TYPE, dsse_pae
    from raildeck.kernel.ed25519 import load_or_create_attestation_key

    key = load_or_create_attestation_key(key_path)
    stmt = {
        "_type": IN_TOTO_STATEMENT_TYPE,
        "subject": [{"name": f"raildeck:pr-guard/{workspace.resolve().name}",
                     "digest": {"sha256": report.changed_files_digest,
                                "gitCommit": report.commit_sha}}],
        "predicateType": GUARD_PREDICATE_TYPE,
        "predicate": {
            "schema_version": "1.0",
            "generated_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            "git": {"commit_sha": report.commit_sha, "base_ref": report.base_ref,
                    "changed_files": list(report.changed_files),
                    "changed_files_digest": report.changed_files_digest},
            "policy": {"allowed_paths": list(report.allowed_paths),
                       "enforcement_tier": "tier_1_kernel",
                       "all_allowed": not report.policy_violations},
            "secret_scan": {"clean": not report.secret_findings,
                            "findings_count": len(report.secret_findings)},
            "tests": {"verdict": report.tests["verdict"], "command": report.tests["command"],
                      "output_sha256": report.tests["output_sha256"]},
            "verdict": "pass" if report.ok else "fail",
        },
    }
    payload_bytes = canonical_json_bytes(stmt)
    sig_bytes = key.sign(dsse_pae(DSSE_PAYLOAD_TYPE, payload_bytes))
    return {
        "payloadType": DSSE_PAYLOAD_TYPE,
        "payload": base64.b64encode(payload_bytes).decode("ascii"),
        "signatures": [{"keyid": key.key_id, "sig": base64.b64encode(sig_bytes).decode("ascii"),
                        "alg": "ed25519", "publicKeyHex": key.public_key_hex}],
        "statementDigest": sha256_hex(payload_bytes),
    }


def _b64_strict(raw: Any, field: str) -> tuple[bytes | None, str | None]:
    if not isinstance(raw, str) or not raw:
        return None, f"DSSE field '{field}' must be a non-empty base64 string"
    try:
        dec = base64.b64decode(raw.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError):
        return None, f"DSSE field '{field}' contains invalid base64"
    return (dec, None) if base64.b64encode(dec).decode("ascii") == raw else (
        None, f"DSSE field '{field}' is non-canonical base64"
    )


def _validate_guard_statement(payload_bytes: bytes) -> tuple[str, str, list[str]]:
    from raildeck.kernel.attestation import IN_TOTO_STATEMENT_TYPE

    try:
        stmt = json.loads(payload_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return "", "", [f"Guard receipt payload is not valid UTF-8 JSON: {exc}"]
    if not isinstance(stmt, dict) or not isinstance(stmt.get("predicate"), dict):
        return "", "", ["Guard receipt payload and predicate must be JSON objects"]
    errs: list[str] = []
    if stmt.get("_type") != IN_TOTO_STATEMENT_TYPE:
        errs.append(f"Invalid in-toto _type: expected {IN_TOTO_STATEMENT_TYPE!r}")
    if stmt.get("predicateType") != GUARD_PREDICATE_TYPE:
        errs.append(f"Invalid predicateType: expected {GUARD_PREDICATE_TYPE!r}")
    pred = stmt["predicate"]
    git_o = pred.get("git") if isinstance(pred.get("git"), dict) else {}
    pol_o = pred.get("policy") if isinstance(pred.get("policy"), dict) else {}
    sec_o = pred.get("secret_scan") if isinstance(pred.get("secret_scan"), dict) else {}
    tst_o = pred.get("tests") if isinstance(pred.get("tests"), dict) else {}
    sha, verdict = str(git_o.get("commit_sha", "")), str(pred.get("verdict", ""))
    if not sha or not _HEX64_RE.match(str(git_o.get("changed_files_digest", ""))):
        errs.append("predicate.git requires non-empty commit_sha and 64-hex changed_files_digest")
    if pol_o.get("all_allowed") is not True or not isinstance(pol_o.get("allowed_paths"), list):
        errs.append("predicate.policy must record all_allowed=true and allowed_paths list")
    if sec_o.get("clean") is not True or sec_o.get("findings_count") != 0:
        errs.append("predicate.secret_scan must record clean=true and findings_count=0")
    if tst_o.get("verdict") not in {"pass", "skipped"} or verdict != "pass":
        errs.append(f"Guard receipt verdict/tests not passing: verdict={verdict!r}")
    return sha, verdict, errs


def _verify_guard_sig(
    entry: Any, pae: bytes, expected_pub: str | None, crypto_fns: tuple[Any, Any]
) -> tuple[str, list[str]]:
    key_id_fn, verify_fn = crypto_fns
    if not isinstance(entry, dict):
        return "", ["DSSE signature entry must be an object"]
    kid, alg, pub = entry.get("keyid"), entry.get("alg"), entry.get("publicKeyHex")
    if not isinstance(kid, str) or not kid or alg != "ed25519":
        return str(kid or ""), ["DSSE signature requires keyid and alg='ed25519'"]
    if not isinstance(pub, str) or not _HEX64_RE.match(pub.lower()):
        return kid, ["DSSE signature missing valid 64-hex publicKeyHex"]
    if not hmac.compare_digest(kid, key_id_fn(bytes.fromhex(pub))):
        return kid, ["DSSE keyid does not match publicKeyHex fingerprint"]
    verify_pub = pub.lower()
    if expected_pub is not None and not hmac.compare_digest(
        verify_pub, expected_pub.strip().lower()
    ):
        return kid, ["DSSE public key does not match pinned --pubkey-hex"]
    sig_bytes, err = _b64_strict(entry.get("sig"), "signatures[].sig")
    if err is not None or sig_bytes is None:
        return kid, [err or "Invalid signature base64"]
    if not verify_fn(verify_pub, pae, sig_bytes):
        return kid, ["Ed25519 DSSE PAE signature verification failed"]
    return kid, []


def verify_guard_receipt(
    bundle: dict[str, Any], *, pubkey_hex: str | None = None, allow_self_signed: bool = False
) -> GuardVerifyResult:
    """Verify a PR Guard DSSE Ed25519 receipt offline."""
    from raildeck.contracts import sha256_hex
    from raildeck.kernel.attestation import DSSE_PAYLOAD_TYPE, MAX_DSSE_SIGNATURES, dsse_pae
    from raildeck.kernel.ed25519 import key_id_from_public_bytes, verify_signature

    raw: Any = bundle
    if not isinstance(raw, dict):
        return GuardVerifyResult(False, "", "", "", "", ("Receipt must be a JSON object",))
    errs: list[str] = []
    if bundle.get("payloadType") != DSSE_PAYLOAD_TYPE:
        errs.append(f"Invalid payloadType: expected {DSSE_PAYLOAD_TYPE!r}")
    payload_bytes, b64_err = _b64_strict(bundle.get("payload"), "payload")
    if b64_err is not None or payload_bytes is None:
        return GuardVerifyResult(False, "", "", "", "", (*errs, b64_err or "Invalid payload"))
    digest = sha256_hex(payload_bytes)
    declared = bundle.get("statementDigest")
    if not isinstance(declared, str) or not hmac.compare_digest(declared, digest):
        errs.append("statementDigest mismatch or missing")
    sha, verdict, stmt_errs = _validate_guard_statement(payload_bytes)
    errs.extend(stmt_errs)
    if pubkey_hex is None and not allow_self_signed:
        errs.append("untrusted_embedded_key: trusted --pubkey-hex is required")
    sigs, key_id = bundle.get("signatures"), ""
    if not isinstance(sigs, list) or not sigs or len(sigs) > MAX_DSSE_SIGNATURES:
        errs.append("DSSE envelope must contain 1..16 signatures")
    else:
        pae = dsse_pae(DSSE_PAYLOAD_TYPE, payload_bytes)
        for entry in sigs:
            ekid, sig_errs = _verify_guard_sig(
                entry, pae, pubkey_hex, (key_id_from_public_bytes, verify_signature)
            )
            key_id = key_id or ekid
            errs.extend(sig_errs)
    return GuardVerifyResult(not errs, digest, key_id, sha, verdict, tuple(errs))


def _resolve_spec(args: argparse.Namespace) -> GuardCheckSpec:
    cfg: dict[str, Any] = {}
    if args.config is not None:
        raw = json.loads(args.config.read_text(encoding="utf-8"))
        if not isinstance(raw, dict) or not isinstance(raw.get("allow_paths", []), list):
            raise ValueError(f"Invalid guard config {args.config}")
        cfg = raw
    allow = tuple(dict.fromkeys([*(str(p) for p in cfg.get("allow_paths", [])),
                                 *(args.allow_paths or [])]))
    test_cmd = args.test_cmd if args.test_cmd is not None else cfg.get("test_cmd")
    return GuardCheckSpec(
        args.workspace.resolve(), allow, str(args.base_ref or cfg.get("base_ref") or "HEAD"),
        str(test_cmd) if test_cmd is not None else None, float(args.test_timeout),
    )


def _handle_check(args: argparse.Namespace) -> int:
    from raildeck.contracts import canonical_json_bytes, sha256_hex

    try:
        spec = _resolve_spec(args)
        sha, changed, untracked = _collect_git_state(spec.workspace, spec.base_ref)
        violations = _evaluate_policy(spec.workspace, changed, spec.allow_paths)
        secrets = _scan_secrets(spec.workspace, spec.base_ref, untracked)
        tests = _run_test_command(spec.workspace, spec.test_cmd, spec.test_timeout)
        fmap = {
            r: (f"symlink:{os.readlink(p)}" if (p := spec.workspace / r).is_symlink()
                else (sha256_hex(p.read_bytes()) if p.is_file() else "deleted"))
            for r in changed
        }
        digest = sha256_hex(canonical_json_bytes(fmap))
    except Exception as exc:
        msg = json.dumps({"ok": False, "error": str(exc)}, indent=2) if args.as_json else (
            f"[FAIL] guard check error: {exc}"
        )
        print(msg, file=sys.stdout if args.as_json else sys.stderr)
        return 1
    ok = not violations and not secrets and tests["verdict"] != "fail"
    report = GuardCheckReport(
        ok, sha, spec.base_ref, changed, digest, spec.allow_paths, violations, secrets, tests, None
    )
    if ok and args.receipt is not None:
        receipt = _build_guard_receipt(report, spec.workspace, args.key)
        args.receipt.parent.mkdir(parents=True, exist_ok=True)
        args.receipt.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", "utf-8")
        report = GuardCheckReport(
            ok, sha, spec.base_ref, changed, digest, spec.allow_paths,
            violations, secrets, tests, str(args.receipt),
        )
    if args.as_json:
        print(json.dumps(report.to_dict(), indent=2, sort_keys=True))
    elif ok:
        print(f"[OK] guard passed commit={sha[:12]} files={len(changed)} tests={tests['verdict']}")
    else:
        print(f"[FAIL] guard blocked commit={sha[:12]} violations={len(violations)} "
              f"secrets={len(secrets)} tests={tests['verdict']}")
        for v in violations:
            print(f"  - policy [{v['rule_id']}] {v['path']}: {v['reason']}")
        for s in secrets:
            print(f"  - secret {s['path']}: {', '.join(s['categories'])}")
    return 0 if ok else 1


def _read_pubkey_path(path: Path) -> str:
    raw = path.read_bytes()
    if len(raw) == 32:
        return raw.hex()
    text = raw.decode("utf-8").strip()
    if text.startswith("{"):
        parsed = json.loads(text)
        if not isinstance(parsed, dict) or not isinstance(parsed.get("public_key_hex"), str):
            raise ValueError(f"Key JSON {path} missing 'public_key_hex'")
        return str(parsed["public_key_hex"]).strip().lower()
    return text.lower()


def _resolve_pubkey(args: argparse.Namespace) -> tuple[str | None, str | None]:
    if args.pubkey_hex and args.pubkey_file is not None:
        return None, "Specify either --pubkey-hex or --pubkey-file, not both"
    if args.pubkey_file is not None:
        try:
            return _read_pubkey_path(args.pubkey_file), None
        except (OSError, UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
            return None, f"Failed to read public key file {args.pubkey_file}: {exc}"
    if args.pubkey_hex is not None or bool(args.allow_self_signed):
        return (str(args.pubkey_hex).strip() if args.pubkey_hex else None), None
    from raildeck.kernel.ed25519 import default_attestation_key_path, default_operator_key_path

    for key_path in (default_attestation_key_path(), default_operator_key_path()):
        if key_path.exists():
            try:
                return _read_pubkey_path(key_path), None
            except (OSError, UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
                return None, f"Failed to read local key {key_path}: {exc}"
    return None, None


def _handle_verify(args: argparse.Namespace) -> int:
    pub_hex, pub_err = _resolve_pubkey(args)
    if pub_err is not None:
        result = GuardVerifyResult(False, "", "", "", "", (pub_err,))
    else:
        try:
            loaded = json.loads(args.receipt.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            result = GuardVerifyResult(False, "", "", "", "", (f"Failed to read receipt: {exc}",))
        else:
            result = verify_guard_receipt(
                loaded, pubkey_hex=pub_hex, allow_self_signed=bool(args.allow_self_signed)
            )
    if args.as_json:
        print(json.dumps(result.to_dict(), indent=2, sort_keys=True))
    elif result.ok:
        print(f"[OK] guard receipt verified commit={result.commit_sha[:12]} key={result.key_id}")
    else:
        print(f"[FAIL] guard receipt invalid: {'; '.join(result.errors)}")
    return 0 if result.ok else 1


def _handle_help(args: argparse.Namespace) -> int:
    args._guard_parser.print_help()
    return 0


def register(subparsers: Any) -> None:
    """Register the `guard` zero-ceremony PR guardrails subcommand on `rdk`."""
    parser: argparse.ArgumentParser = subparsers.add_parser(
        "guard", help="Zero-ceremony single-PR path, secret, test, and signed-receipt guardrails."
    )
    guard_sub = parser.add_subparsers(dest="guard_action", metavar="<action>")

    check_p: argparse.ArgumentParser = guard_sub.add_parser(
        "check", help="Evaluate git diff against PolicyBroker, SecretRedactor, and optional tests."
    )
    check_p.add_argument("--workspace", type=Path, default=Path("."), help="Git repository root.")
    check_p.add_argument("--allow-path", action="append", dest="allow_paths", default=None)
    check_p.add_argument("--config", type=Path, default=None, help="Optional guard.json config.")
    check_p.add_argument("--base-ref", default=None, help="Git base ref to diff (default: HEAD).")
    check_p.add_argument("--test-cmd", default=None, help="Optional test command to execute.")
    check_p.add_argument("--test-timeout", type=float, default=300.0, help="Test timeout seconds.")
    check_p.add_argument("--receipt", type=Path, default=None, help="Output DSSE receipt path.")
    check_p.add_argument("--key", type=Path, default=None, help="Optional Ed25519 private key.")
    check_p.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")
    check_p.set_defaults(handler=_handle_check)

    verify_p: argparse.ArgumentParser = guard_sub.add_parser(
        "verify", help="Offline-verify an Ed25519 DSSE PR Guard Receipt."
    )
    verify_p.add_argument("receipt", type=Path, help="Path to signed PR guard receipt JSON.")
    verify_p.add_argument("--pubkey-hex", "--pubkey", "--public-key", dest="pubkey_hex")
    verify_p.add_argument("--pubkey-file", type=Path, default=None, help="Trusted public key file.")
    verify_p.add_argument("--allow-self-signed", action="store_true")
    verify_p.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")
    verify_p.set_defaults(handler=_handle_verify)
    parser.set_defaults(handler=_handle_help, _guard_parser=parser)
