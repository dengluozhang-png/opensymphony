"""Optional lazy adapters for external ecosystem packages (agora-governance, hippo).

Standalone ``opensymphony`` has zero hard dependencies on either package.
Third-party imports happen strictly inside adapter constructors.
"""

from __future__ import annotations

from .agora import AgoraPrecedentBackend
from .hippo import HippoMemoryRecallProvider

__all__ = ["AgoraPrecedentBackend", "HippoMemoryRecallProvider"]
