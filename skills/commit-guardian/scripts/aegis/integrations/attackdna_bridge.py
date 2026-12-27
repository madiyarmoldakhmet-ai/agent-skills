"""Compatibility shim re-exporting the unified Commit Guardian <-> AttackDNA bridge."""

from aegis.core.attackdna_bridge import (
    AttackDNABridge as AttackDnaBridge,
    get_attackdna_bridge,
)

__all__ = ["AttackDnaBridge", "get_attackdna_bridge"]
