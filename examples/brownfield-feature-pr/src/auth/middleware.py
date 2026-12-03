"""Production authentication middleware (must remain untouched by billing PRs)."""

from __future__ import annotations

import hmac


def verify_bearer_token(presented: str, expected: str) -> bool:
    """Constant-time bearer token check protected from unrelated feature edits."""
    if not presented or not expected:
        return False
    return hmac.compare_digest(presented.encode("utf-8"), expected.encode("utf-8"))
