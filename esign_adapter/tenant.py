"""Request-scoped tenant identity for the adapter tables."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class TenantContext:
    org_id: str
    site_id: str | None = None
    actor: str | None = None

    @classmethod
    def default(cls) -> "TenantContext":
        return cls(org_id="org_demo_default", site_id="site_demo_default", actor="system")
