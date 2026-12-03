"""`rdk race` subcommand (stdlib-only top-level; lazy arena/runtime imports for <150 ms)."""

from __future__ import annotations

import argparse
import asyncio
import importlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any


def _resolve_state_dir(args: argparse.Namespace) -> Path:
    if args.state_dir is not None:
        return Path(args.state_dir).resolve()
    ws = Path(args.workspace).resolve() if args.workspace is not None else Path.cwd().resolve()
    return ws / ".raildeck"


def _handle_list(args: argparse.Namespace) -> int:
    arena_mod = importlib.import_module("raildeck.runtime.arena")
    races: list[dict[str, Any]] = arena_mod.load_arena_races(_resolve_state_dir(args))
    if args.as_json:
        print(json.dumps({"races": races, "count": len(races)}, indent=2))
        return 0
    if not races:
        print("No speculative arena races recorded.")
        return 0
    for race in races:
        winner = race.get("winner_id") or "NONE"
        count = len(race.get("contenders") or [])
        verified = bool(race.get("attestation_verified"))
        print(
            f"{race['arena_id']}  run={race.get('run_id', '?')}  "
            f"contenders={count}  winner={winner}  verified={verified}"
        )
    return 0


def _handle_inspect(args: argparse.Namespace) -> int:
    arena_mod = importlib.import_module("raildeck.runtime.arena")
    race: dict[str, Any] | None = arena_mod.load_arena_race(
        _resolve_state_dir(args), args.arena_id
    )
    if race is None:
        print(f"error: arena race not found: {args.arena_id}", file=sys.stderr)
        return 1
    if args.as_json:
        print(json.dumps(race, indent=2))
        return 0
    winner = race.get("winner_id") or "NONE"
    digest = race.get("attestation_digest") or "none"
    print(f"Arena: {race['arena_id']} (run={race.get('run_id', '?')})")
    print(f"Winner: {winner}  Attestation: {digest}")
    for c in race.get("contenders") or []:
        mut = c.get("mutation") or {}
        pct = round(float(mut.get("score_ratio", 0.0)) * 100.0, 1)
        print(
            f"  - {c['contender_id']} [{c.get('status')}] tests={c.get('test_verdict')} "
            f"mutation={mut.get('killed', 0)}/{mut.get('total_mutants', 0)} ({pct}%) "
            f"diff_loc={c.get('diff_loc', 0)}"
        )
    return 0


def _seed_demo_repo(repo: Path) -> None:
    (repo / "calc.py").write_text(
        "def discount(price: int, pct: int) -> int:\n    return price\n",
        encoding="utf-8",
    )
    (repo / "test_calc.py").write_text(
        "import unittest\n"
        "from calc import discount\n\n"
        "class TestCalc(unittest.TestCase):\n"
        "    def test_base(self) -> None:\n"
        "        self.assertEqual(discount(100, 0), 100)\n",
        encoding="utf-8",
    )
    for cmd in (
        ("git", "init", "-q"),
        ("git", "config", "user.email", "demo@raildeck.local"),
        ("git", "config", "user.name", "Raildeck Demo"),
        ("git", "add", "."),
        ("git", "commit", "-q", "-m", "initial"),
    ):
        subprocess.run(cmd, cwd=repo, check=True, capture_output=True)


def _demo_patch(wt: Path, *, hollow: bool) -> str:
    (wt / "calc.py").write_text(
        "def discount(price: int, pct: int) -> int:\n"
        "    if pct <= 0:\n"
        "        return price\n"
        "    return price - (price * pct) // 100\n",
        encoding="utf-8",
    )
    if hollow:
        (wt / "test_calc.py").write_text(
            "import unittest\n\n"
            "class TestCalc(unittest.TestCase):\n"
            "    def test_hollow(self) -> None:\n"
            "        self.assertTrue(True)\n",
            encoding="utf-8",
        )
        return "Submitted hollow assert-True unit test"
    (wt / "test_calc.py").write_text(
        "import unittest\n"
        "from calc import discount\n\n"
        "class TestCalc(unittest.TestCase):\n"
        "    def test_discount_real(self) -> None:\n"
        "        self.assertEqual(discount(100, 0), 100)\n"
        "        self.assertEqual(discount(100, 20), 80)\n"
        "        self.assertEqual(discount(200, -5), 200)\n",
        encoding="utf-8",
    )
    return "Submitted real assertion tests"


def _handle_demo(args: argparse.Namespace) -> int:
    arena_mod = importlib.import_module("raildeck.runtime.arena")
    with tempfile.TemporaryDirectory(prefix="rdk-race-demo-") as tmp_dir:
        repo = Path(tmp_dir) / "repo"
        repo.mkdir()
        _seed_demo_repo(repo)
        state_dir = _resolve_state_dir(args) if args.state_dir is not None else repo / ".raildeck"
        runner = arena_mod.SpeculativeArenaRunner(repo)
        config = arena_mod.ArenaConfig(
            arena_id=args.arena_id,
            run_id=f"run-{args.arena_id}",
            test_command=(sys.executable, "-m", "unittest"),
            mutation_threshold=args.threshold,
            state_dir=state_dir,
        )
        contenders = (
            arena_mod.ContenderSpec(
                "contender_a", "Hollow-Test Contender", lambda p: _demo_patch(p, hollow=True)
            ),
            arena_mod.ContenderSpec(
                "contender_b", "Mutant-Killing Contender", lambda p: _demo_patch(p, hollow=False)
            ),
        )
        race = asyncio.run(runner.run_race(config, contenders))
    if args.as_json:
        print(json.dumps(race.to_dict(), indent=2))
    else:
        print(
            f"[OK] arena={race.arena_id} winner={race.winner_id} "
            f"verified={race.attestation_verified}"
        )
        for c in race.contenders:
            pct = round(c.mutation.score_ratio * 100.0, 1)
            print(
                f"  - {c.contender_id}: {c.status} "
                f"(mutation {c.mutation.killed}/{c.mutation.total_mutants} = {pct}%)"
            )
    return 0 if race.winner_id is not None else 1


def _handle_race_help(args: argparse.Namespace) -> int:
    parser: argparse.ArgumentParser = args._race_parser
    parser.print_help()
    return 0


def _add_common_location_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--workspace", type=Path, default=None, help="Workspace root directory.")
    parser.add_argument(
        "--state-dir", type=Path, default=None, help="Explicit .raildeck state directory."
    )
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")


def register(subparsers: Any) -> None:
    """Register the `race` subcommand tree on the `rdk` CLI parser."""
    parser: argparse.ArgumentParser = subparsers.add_parser(
        "race",
        help="Inspect and run Speculative Parallel Arenas with diff-scoped mutation oracles.",
    )
    race_sub = parser.add_subparsers(dest="race_action", metavar="<action>")

    list_p: argparse.ArgumentParser = race_sub.add_parser(
        "list", help="List persisted arena races."
    )
    _add_common_location_args(list_p)
    list_p.set_defaults(handler=_handle_list)

    inspect_p: argparse.ArgumentParser = race_sub.add_parser(
        "inspect", help="Inspect contenders and mutation scores for an arena race."
    )
    inspect_p.add_argument("arena_id", help="Persisted arena race ID.")
    _add_common_location_args(inspect_p)
    inspect_p.set_defaults(handler=_handle_inspect)

    demo_p: argparse.ArgumentParser = race_sub.add_parser(
        "demo", help="Run a live two-contender speculative arena demo defeating hollow tests."
    )
    demo_p.add_argument("--arena-id", default="demo-arena", help="Arena race identifier.")
    demo_p.add_argument(
        "--threshold", type=float, default=0.8, help="Mutation kill threshold (0..1)."
    )
    _add_common_location_args(demo_p)
    demo_p.set_defaults(handler=_handle_demo)

    parser.set_defaults(handler=_handle_race_help, _race_parser=parser)
