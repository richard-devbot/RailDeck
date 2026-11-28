"""Governed 5-step Perceive-Propose-Authorize-Act-Verify computer-use loop (Layer 4)."""

from __future__ import annotations

import asyncio
import base64
import inspect
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

from raildeck.contracts import (
    ComputerAuthorization,
    ComputerProposal,
    Decision,
    DecisionOutcome,
    DesktopObservation,
    EffectJournalEntry,
    PolicyContext,
    canonical_json_bytes,
    utc_now,
)
from raildeck.governance.computer_policy import evaluate_computer_proposal
from raildeck.kernel.evidence import EvidenceStore
from raildeck.runtime.computer_use.desktop import (
    AsyncVirtualDesktopBackend,
    PipFrameStore,
    PipSessionSnapshot,
    VirtualDesktopBackend,
    VirtualDesktopSnapshot,
)
from raildeck.runtime.computer_use.journal import EffectJournal

AuthorizationCallback = Callable[
    [ComputerProposal, DesktopObservation, Decision],
    Awaitable[ComputerAuthorization] | ComputerAuthorization,
]
ProposalBuilder = Callable[[DesktopObservation], ComputerProposal]


@dataclass(frozen=True)
class ComputerUseConfig:
    """Configuration bundle for `GovernedComputerUseRunner` (keeps constructor <=4 params)."""

    desk_id: str = "desk-virtual-1"
    evidence_store: EvidenceStore | None = None
    pip_store: PipFrameStore | None = None
    authorize_cb: AuthorizationCallback | None = None


@dataclass(frozen=True)
class ComputerStepResult:
    """Complete immutable audit outcome for one 5-step computer-use cycle."""

    observation: DesktopObservation
    proposal: ComputerProposal
    decision: Decision
    authorization: ComputerAuthorization
    journal_entry: EffectJournalEntry | None
    post_observation: DesktopObservation | None
    pre_evidence_id: str | None
    post_evidence_id: str | None
    receipt_evidence_id: str | None


class GovernedComputerUseRunner:
    """Executes the fail-closed 5-step Perceive->Propose->Authorize->Act->Verify loop."""

    def __init__(
        self,
        backend: VirtualDesktopBackend | AsyncVirtualDesktopBackend,
        journal: EffectJournal,
        *,
        config: ComputerUseConfig | None = None,
    ) -> None:
        self._backend = backend
        self._journal = journal
        self._config = ComputerUseConfig() if config is None else config

    async def _observe(self) -> VirtualDesktopSnapshot:
        if isinstance(self._backend, AsyncVirtualDesktopBackend):
            return await self._backend.aobserve()
        return await asyncio.to_thread(self._backend.observe)

    async def _execute(self, proposal: ComputerProposal) -> None:
        if isinstance(self._backend, AsyncVirtualDesktopBackend):
            await self._backend.aexecute(proposal)
            return
        await asyncio.to_thread(self._backend.execute, proposal)

    async def _store_bytes(self, data: bytes, run_id: str, kind: str) -> str | None:
        store = self._config.evidence_store
        if store is None:
            return None
        return await asyncio.to_thread(
            store.put_bytes,
            data,
            run_id=run_id,
            metadata={"computer_use_kind": kind},
        )

    async def _publish_pip(
        self,
        snap: VirtualDesktopSnapshot,
        proposal: ComputerProposal | None,
        status: str,
        ambiguous_entry_id: str | None = None,
    ) -> None:
        pip_store = self._config.pip_store
        if pip_store is None:
            return
        obs = snap.observation
        pip_snap = PipSessionSnapshot(
            desk_id=self._config.desk_id,
            run_id="" if proposal is None else proposal.run_id,
            task_id="" if proposal is None else proposal.task_id,
            display_backend=obs.display_backend,
            active_app=obs.active_app,
            window_title=obs.window_title,
            current_url=snap.current_url,
            step_status=status,
            frame_sha256=obs.frame_sha256,
            frame_mime=snap.frame_mime,
            frame_b64=base64.b64encode(snap.frame_bytes).decode("ascii"),
            updated_at=utc_now().isoformat(),
            ambiguous_entry_id=ambiguous_entry_id,
        )
        await asyncio.to_thread(pip_store.update, pip_snap)

    async def _authorize(
        self,
        proposal: ComputerProposal,
        observation: DesktopObservation,
        decision: Decision,
    ) -> ComputerAuthorization:
        if decision.is_denied:
            return ComputerAuthorization(
                proposal_id=proposal.proposal_id,
                decision=DecisionOutcome.DENY,
                approver_id=None,
                reason=decision.reason,
                rule_id=decision.rule_id,
            )
        if decision.is_allowed:
            return ComputerAuthorization(
                proposal_id=proposal.proposal_id,
                decision=DecisionOutcome.ALLOW,
                approver_id="tier4-preauthorized",
                reason=decision.reason,
                rule_id=decision.rule_id,
            )
        cb = self._config.authorize_cb
        if cb is None:
            return ComputerAuthorization(
                proposal_id=proposal.proposal_id,
                decision=DecisionOutcome.DENY,
                approver_id=None,
                reason="Fail-closed: human approval required and no authorize_cb configured.",
                rule_id="AUTHORIZATION_CALLBACK_MISSING",
            )
        raw = cb(proposal, observation, decision)
        auth = await raw if inspect.isawaitable(raw) else raw
        if auth.proposal_id != proposal.proposal_id or not auth.approver_id:
            return ComputerAuthorization(
                proposal_id=proposal.proposal_id,
                decision=DecisionOutcome.DENY,
                approver_id=auth.approver_id,
                reason="Fail-closed: authorization mismatched proposal_id or missing approver_id.",
                rule_id="AUTHORIZATION_INVALID",
            )
        return auth

    async def _persist_receipt(
        self,
        proposal: ComputerProposal,
        decision: Decision,
        authorization: ComputerAuthorization,
        entry: EffectJournalEntry | None,
    ) -> str | None:
        receipt_bytes = canonical_json_bytes(
            {
                "proposal": proposal.model_dump(mode="json"),
                "decision": decision.model_dump(mode="json"),
                "authorization": authorization.model_dump(mode="json"),
                "journal_entry": None if entry is None else entry.model_dump(mode="json"),
            }
        )
        return await self._store_bytes(receipt_bytes, proposal.run_id, "receipt")

    async def perceive(self) -> VirtualDesktopSnapshot:
        """Step 1 (Perceive): check journal safety and capture current virtual desktop snapshot."""
        await asyncio.to_thread(self._journal.assert_clear)
        snap = await self._observe()
        await self._publish_pip(snap, None, "perceive")
        return snap

    async def execute_proposal(
        self,
        proposal: ComputerProposal,
        ctx: PolicyContext,
        *,
        pre_snapshot: VirtualDesktopSnapshot | None = None,
    ) -> ComputerStepResult:
        """Run Authorize -> Act (fsynced) -> Verify for an already-constructed proposal."""
        await asyncio.to_thread(self._journal.assert_clear)
        pre_snap = await self._observe() if pre_snapshot is None else pre_snapshot
        pre_ev_id = await self._store_bytes(pre_snap.frame_bytes, proposal.run_id, "pre_frame")
        await self._publish_pip(pre_snap, proposal, "authorize")

        decision = evaluate_computer_proposal(proposal, pre_snap.observation, ctx)
        auth = await self._authorize(proposal, pre_snap.observation, decision)
        if auth.decision is not DecisionOutcome.ALLOW:
            receipt_id = await self._persist_receipt(proposal, decision, auth, None)
            await self._publish_pip(pre_snap, proposal, "denied")
            return ComputerStepResult(
                observation=pre_snap.observation,
                proposal=proposal,
                decision=decision,
                authorization=auth,
                journal_entry=None,
                post_observation=None,
                pre_evidence_id=pre_ev_id,
                post_evidence_id=None,
                receipt_evidence_id=receipt_id,
            )

        entry_id = f"eff_{proposal.proposal_id}"
        await asyncio.to_thread(
            self._journal.record_proposed,
            entry_id,
            proposal.proposal_id,
            pre_snap.observation.frame_sha256,
        )
        await asyncio.to_thread(
            self._journal.record_dispatched,
            entry_id,
            proposal.proposal_id,
            pre_snap.observation.frame_sha256,
        )
        await self._publish_pip(pre_snap, proposal, "act")

        try:
            await self._execute(proposal)
            post_snap = await self._observe()
        except Exception as exc:
            await asyncio.to_thread(self._journal.mark_ambiguous, entry_id, str(exc))
            await self._publish_pip(pre_snap, proposal, "ambiguous", ambiguous_entry_id=entry_id)
            raise

        verified = await asyncio.to_thread(
            self._journal.record_verified,
            entry_id,
            post_snap.observation.frame_sha256,
        )
        post_ev_id = await self._store_bytes(post_snap.frame_bytes, proposal.run_id, "post_frame")
        receipt_id = await self._persist_receipt(proposal, decision, auth, verified)
        await self._publish_pip(post_snap, proposal, "verified")
        return ComputerStepResult(
            observation=pre_snap.observation,
            proposal=proposal,
            decision=decision,
            authorization=auth,
            journal_entry=verified,
            post_observation=post_snap.observation,
            pre_evidence_id=pre_ev_id,
            post_evidence_id=post_ev_id,
            receipt_evidence_id=receipt_id,
        )

    async def run_step(
        self,
        proposer: ProposalBuilder,
        ctx: PolicyContext,
    ) -> ComputerStepResult:
        """Execute one full 5-step Perceive -> Propose -> Authorize -> Act -> Verify cycle."""
        pre_snap = await self.perceive()
        proposal = proposer(pre_snap.observation)
        await self._publish_pip(pre_snap, proposal, "propose")
        return await self.execute_proposal(proposal, ctx, pre_snapshot=pre_snap)
