"""Admission limits, single-owner ParameterBudget, and numeric RDK_* registry."""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from typing import Any, Literal

from pydantic import Field, field_validator, model_validator

from raildeck.contracts._base import ContractModel

ControlKind = Literal["parameter", "runtime_setting", "env", "fixed_ceiling"]
LimitUnit = Literal["bytes", "count", "ms", "seconds", "tokens", "usd", "percent"]
AppliesAt = Literal["next_call", "restart"]

_ENV_VAR_RE = re.compile(r"^RDK_[A-Z0-9_]+$")

RDK_AGENT_RESULT_BUDGET_BYTES = 32_768
RDK_CLI_RETAINED_EVIDENCE_BYTES = 268_435_456
RDK_WIRE_LIST_MAX_BYTES = 917_504
RDK_SQLITE_BUSY_TIMEOUT_MS = 5_000
RDK_MAX_CONCURRENT_TASKS = 4
RDK_MAX_CONTENT_ATTEMPTS = 3
RDK_MAX_INFRA_RETRIES = 3
RDK_FAILURE_SIGNATURE_CUTOFF = 3
RDK_EVIDENCE_TTL_SECONDS = 604_800
RDK_TASK_LEASE_TTL_SECONDS = 300
RDK_MAX_ROUTED_LENSES = 1
RDK_MAX_ROUTED_SKILLS = 2
RDK_ROUTED_EXPERTISE_BUDGET_TOKENS = 3_500
RDK_MAX_SYNTHESIZED_SKILLS_PER_RUN = 2
RDK_MAX_WORKSPACE_SKILLS = 30


class LimitDetails(ContractModel):
    """Structured `details.limit` recovery payload emitted on admission refusals."""

    name: str = Field(min_length=1)
    control_kind: ControlKind
    unit: LimitUnit
    effective_value: int = Field(ge=0)
    minimum: int = Field(ge=0)
    maximum: int = Field(ge=0)
    default_value: int = Field(ge=0)
    required_value: int | None = Field(default=None, ge=0)
    env_var: str | None = None
    applies_at: AppliesAt = "next_call"

    @field_validator("env_var")
    @classmethod
    def _validate_env_var(cls, value: str | None) -> str | None:
        if value is not None and not _ENV_VAR_RE.match(value):
            raise ValueError(f"env_var must match ^RDK_[A-Z0-9_]+$: {value!r}")
        return value

    @model_validator(mode="after")
    def _validate_bounds(self) -> LimitDetails:
        if not (self.minimum <= self.default_value <= self.maximum):
            raise ValueError("LimitDetails requires minimum <= default_value <= maximum")
        return self


class ResourceConstraintPayload(ContractModel):
    """Serializable wire representation of a typed admission refusal."""

    code: str = Field(default="RESOURCE_CONSTRAINT", min_length=1)
    message: str = Field(min_length=1)
    retryable: bool = True
    limit: LimitDetails


class ResourceConstraintError(Exception):
    """Typed admission refusal carrying structured `details.limit` metadata."""

    def __init__(
        self,
        message: str,
        limit: LimitDetails,
        code: str = "RESOURCE_CONSTRAINT",
    ) -> None:
        super().__init__(message)
        self.message = message
        self.limit = limit
        self.code = code
        self.retryable = True

    @property
    def details(self) -> dict[str, Any]:
        """Return exact `details.limit` structure for MCP/CLI error envelopes."""
        return {"limit": self.limit.model_dump(mode="json")}

    def to_payload(self) -> ResourceConstraintPayload:
        """Return the frozen contract payload for schema-validated serialization."""
        return ResourceConstraintPayload(
            code=self.code,
            message=self.message,
            retryable=self.retryable,
            limit=self.limit,
        )


def _parse_env_int(budget: ParameterBudget, raw: str) -> int:
    """Parse a non-empty numeric environment variable or raise ResourceConstraintError."""
    try:
        parsed = int(raw.strip())
    except ValueError as exc:
        details = budget.to_limit_details(
            effective_value=budget.default_value,
            applies_at="restart",
        )
        raise ResourceConstraintError(
            f"Invalid integer for {budget.env_var}: {raw!r}",
            limit=details,
            code="INVALID_ENV_LIMIT",
        ) from exc
    if parsed < budget.min_value or parsed > budget.max_value:
        details = budget.to_limit_details(
            effective_value=budget.default_value,
            required_value=max(0, parsed),
            applies_at="restart",
        )
        raise ResourceConstraintError(
            f"{budget.env_var}={parsed} outside [{budget.min_value}, {budget.max_value}]",
            limit=details,
            code="LIMIT_OUT_OF_RANGE",
        )
    return parsed


class ParameterBudget(ContractModel):
    """Single-owner numeric limit driving schema bounds, env resolution, and refusals."""

    name: str = Field(min_length=1)
    min_value: int = Field(ge=0)
    max_value: int = Field(ge=0)
    default_value: int = Field(ge=0)
    unit: LimitUnit
    control_kind: ControlKind = "parameter"
    env_var: str | None = None
    description: str = ""

    @field_validator("env_var")
    @classmethod
    def _validate_env_var(cls, value: str | None) -> str | None:
        if value is not None and not _ENV_VAR_RE.match(value):
            raise ValueError(f"env_var must match ^RDK_[A-Z0-9_]+$: {value!r}")
        return value

    @model_validator(mode="after")
    def _validate_bounds(self) -> ParameterBudget:
        if not (self.min_value <= self.default_value <= self.max_value):
            raise ValueError("ParameterBudget requires min_value <= default_value <= max_value")
        return self

    def to_limit_details(
        self,
        effective_value: int,
        required_value: int | None = None,
        applies_at: AppliesAt = "next_call",
    ) -> LimitDetails:
        """Build structured `LimitDetails` directly from this single-owner budget."""
        return LimitDetails(
            name=self.name,
            control_kind=self.control_kind,
            unit=self.unit,
            effective_value=effective_value,
            minimum=self.min_value,
            maximum=self.max_value,
            default_value=self.default_value,
            required_value=required_value,
            env_var=self.env_var,
            applies_at=applies_at,
        )

    def _validate_value(self, value: int, source: str) -> int:
        if value < self.min_value or value > self.max_value:
            details = self.to_limit_details(
                effective_value=self.default_value,
                required_value=max(0, value),
            )
            raise ResourceConstraintError(
                f"{self.name} ({source}={value}) outside [{self.min_value}, {self.max_value}]",
                limit=details,
                code="LIMIT_OUT_OF_RANGE",
            )
        return value

    def resolve(
        self,
        *,
        call_value: int | None = None,
        runtime_value: int | None = None,
        env: Mapping[str, str] | None = None,
    ) -> int:
        """Resolve effective limit: per-call arg > runtime override > launch env > default."""
        if call_value is not None:
            return self._validate_value(call_value, "call_value")
        if runtime_value is not None:
            return self._validate_value(runtime_value, "runtime_value")
        if self.env_var is not None:
            source_env = os.environ if env is None else env
            raw = source_env.get(self.env_var)
            # Ignore empty-string env values so unset/blank vars never clobber defaults (#629).
            if raw is not None and raw.strip() != "":
                return _parse_env_int(self, raw)
        return self.default_value


class NumericLimitRegistry:
    """Central self-auditing registry for all `RDK_*` numeric limits."""

    def __init__(self, budgets: tuple[ParameterBudget, ...]) -> None:
        by_name: dict[str, ParameterBudget] = {}
        by_env: dict[str, ParameterBudget] = {}
        for budget in budgets:
            if budget.name in by_name:
                raise ValueError(f"Duplicate budget name: {budget.name}")
            by_name[budget.name] = budget
            if budget.env_var is not None:
                if budget.env_var in by_env:
                    raise ValueError(f"Duplicate env_var: {budget.env_var}")
                by_env[budget.env_var] = budget
        self._budgets = budgets
        self._by_name = by_name
        self._by_env = by_env

    def get(self, name: str) -> ParameterBudget:
        """Fetch a registered budget by canonical name."""
        return self._by_name[name]

    def get_by_env(self, env_var: str) -> ParameterBudget:
        """Fetch a registered budget by its `RDK_*` environment variable."""
        return self._by_env[env_var]

    def env_vars(self) -> frozenset[str]:
        """Return every registered `RDK_*` numeric environment variable name."""
        return frozenset(self._by_env)

    def all_budgets(self) -> tuple[ParameterBudget, ...]:
        """Return all registered budgets in deterministic order."""
        return self._budgets

    def resolve_env(self, env_var: str, env: Mapping[str, str] | None = None) -> int:
        """Resolve a registered `RDK_*` limit directly from an environment mapping."""
        return self.get_by_env(env_var).resolve(env=env)


DEFAULT_BUDGETS: tuple[ParameterBudget, ...] = (
    ParameterBudget(
        name="agent_result_budget_bytes",
        min_value=4_096,
        max_value=10_485_760,
        default_value=RDK_AGENT_RESULT_BUDGET_BYTES,
        unit="bytes",
        control_kind="runtime_setting",
        env_var="RDK_AGENT_RESULT_BUDGET_BYTES",
        description="Inline delivery byte budget per agent tool response (default 32 KiB).",
    ),
    ParameterBudget(
        name="cli_retained_evidence_bytes",
        min_value=0,
        max_value=68_719_476_736,
        default_value=RDK_CLI_RETAINED_EVIDENCE_BYTES,
        unit="bytes",
        control_kind="env",
        env_var="RDK_CLI_RETAINED_EVIDENCE_BYTES",
        description="Disk cap for CLI retained evidence cache (0 disables; default 256 MiB).",
    ),
    ParameterBudget(
        name="wire_list_max_bytes",
        min_value=16_384,
        max_value=1_048_576,
        default_value=RDK_WIRE_LIST_MAX_BYTES,
        unit="bytes",
        control_kind="env",
        env_var="RDK_WIRE_LIST_MAX_BYTES",
        description="Maximum wire payload bytes per paginated MCP tools/list response.",
    ),
    ParameterBudget(
        name="sqlite_busy_timeout_ms",
        min_value=500,
        max_value=60_000,
        default_value=RDK_SQLITE_BUSY_TIMEOUT_MS,
        unit="ms",
        control_kind="env",
        env_var="RDK_SQLITE_BUSY_TIMEOUT_MS",
        description="SQLite busy_timeout in milliseconds.",
    ),
    ParameterBudget(
        name="max_concurrent_tasks",
        min_value=1,
        max_value=64,
        default_value=RDK_MAX_CONCURRENT_TASKS,
        unit="count",
        control_kind="runtime_setting",
        env_var="RDK_MAX_CONCURRENT_TASKS",
        description="Maximum concurrent parallel DAG worker tasks.",
    ),
    ParameterBudget(
        name="max_content_attempts",
        min_value=1,
        max_value=20,
        default_value=RDK_MAX_CONTENT_ATTEMPTS,
        unit="count",
        control_kind="parameter",
        env_var="RDK_MAX_CONTENT_ATTEMPTS",
        description="Maximum content attempts per task before failing or escalating.",
    ),
    ParameterBudget(
        name="max_infra_retries",
        min_value=0,
        max_value=20,
        default_value=RDK_MAX_INFRA_RETRIES,
        unit="count",
        control_kind="runtime_setting",
        env_var="RDK_MAX_INFRA_RETRIES",
        description="Maximum infrastructure retries separated from content attempts.",
    ),
    ParameterBudget(
        name="failure_signature_cutoff",
        min_value=1,
        max_value=20,
        default_value=RDK_FAILURE_SIGNATURE_CUTOFF,
        unit="count",
        control_kind="runtime_setting",
        env_var="RDK_FAILURE_SIGNATURE_CUTOFF",
        description="Identical normalized failure signatures required to trip the loop breaker.",
    ),
    ParameterBudget(
        name="evidence_ttl_seconds",
        min_value=60,
        max_value=31_536_000,
        default_value=RDK_EVIDENCE_TTL_SECONDS,
        unit="seconds",
        control_kind="env",
        env_var="RDK_EVIDENCE_TTL_SECONDS",
        description="Retention TTL in seconds for CLI cached evidence (default 7 days).",
    ),
    ParameterBudget(
        name="task_lease_ttl_seconds",
        min_value=10,
        max_value=86_400,
        default_value=RDK_TASK_LEASE_TTL_SECONDS,
        unit="seconds",
        control_kind="runtime_setting",
        env_var="RDK_TASK_LEASE_TTL_SECONDS",
        description="Worker lease duration in seconds before stale-lease reclamation.",
    ),
    ParameterBudget(
        name="max_routed_lenses", min_value=0, max_value=2,
        default_value=RDK_MAX_ROUTED_LENSES, unit="count", control_kind="parameter",
        env_var="RDK_MAX_ROUTED_LENSES",
        description="Maximum Cognitive Lenses routed per stage context pack (default 1).",
    ),
    ParameterBudget(
        name="max_routed_skills", min_value=0, max_value=4,
        default_value=RDK_MAX_ROUTED_SKILLS, unit="count", control_kind="parameter",
        env_var="RDK_MAX_ROUTED_SKILLS",
        description="Maximum stack-aware domain skills/specialists routed per stage (default 2).",
    ),
    ParameterBudget(
        name="routed_expertise_budget_tokens", min_value=500, max_value=16_000,
        default_value=RDK_ROUTED_EXPERTISE_BUDGET_TOKENS, unit="tokens", control_kind="parameter",
        env_var="RDK_ROUTED_EXPERTISE_BUDGET_TOKENS",
        description="Total token ceiling for inline routed lens and domain skill injection.",
    ),
    ParameterBudget(
        name="max_synthesized_skills_per_run", min_value=0, max_value=10,
        default_value=RDK_MAX_SYNTHESIZED_SKILLS_PER_RUN, unit="count",
        control_kind="runtime_setting", env_var="RDK_MAX_SYNTHESIZED_SKILLS_PER_RUN",
        description="Maximum workspace skills synthesized per run (anti-sprawl cap).",
    ),
    ParameterBudget(
        name="max_workspace_skills", min_value=0, max_value=200,
        default_value=RDK_MAX_WORKSPACE_SKILLS, unit="count",
        control_kind="runtime_setting", env_var="RDK_MAX_WORKSPACE_SKILLS",
        description="Hard ceiling on total active workspace skills in .raildeck/skills/.",
    ),
)

DEFAULT_LIMIT_REGISTRY = NumericLimitRegistry(DEFAULT_BUDGETS)
