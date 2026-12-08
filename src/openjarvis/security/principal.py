"""Request principal — *who* (which paired device) is driving the current call.

The server authenticates every API request either with the master API key
(full admin) or with a per-device token issued by the device registry
(:mod:`openjarvis.server.devices`). The resolved :class:`Principal` is stored
in a :class:`~contextvars.ContextVar` for the duration of the request so that
deep layers — most importantly :class:`openjarvis.tools._stubs.ToolExecutor` —
can enforce the device's role without every call site threading it through.

``contextvars`` are copied into ``asyncio.to_thread`` workers, tasks created
with ``asyncio.create_task`` and the managed-agent worker threads (which run
under ``contextvars.copy_context()``), so a guest's restrictions follow the
request into the agent loop.

No principal (``None``) means the call did not originate from an authenticated
device request — CLI use, scheduled agents, keyless local servers — and is not
restricted by this layer (the agent-level capability policy still applies).
"""

from __future__ import annotations

import contextvars
from dataclasses import dataclass, field
from typing import Optional, Tuple


def _glob_match(pattern: str, text: str) -> bool:
    from openjarvis.security.capabilities import _glob_match as _match

    return _match(pattern, text)


@dataclass(frozen=True, slots=True)
class Principal:
    """An authenticated caller and the permissions of its role."""

    device_id: str
    name: str
    role: str
    #: API areas the role may reach (``"*"`` = all).
    areas: Tuple[str, ...] = field(default_factory=tuple)
    #: Capability grants: ``"memory:read"`` or ``"network:fetch@web_*"``
    #: (capability glob, optionally ``@`` tool-name glob). ``"*"`` = all.
    capabilities: Tuple[str, ...] = field(default_factory=tuple)
    is_admin: bool = False

    @classmethod
    def master_key(cls) -> "Principal":
        """The holder of the server's master API key."""
        return cls(
            device_id="master-key",
            name="Master API key",
            role="admin",
            areas=("*",),
            capabilities=("*",),
            is_admin=True,
        )

    def allows_area(self, area: Optional[str]) -> bool:
        """Return whether the role may reach API *area* (``None`` = open)."""
        if area is None or self.is_admin:
            return True
        return "*" in self.areas or area in self.areas

    def allows_capability(self, capability: str, tool_name: str = "") -> bool:
        """Return whether the role grants *capability* for *tool_name*."""
        if self.is_admin:
            return True
        for grant in self.capabilities:
            cap_pattern, sep, tool_pattern = grant.partition("@")
            if not _glob_match(cap_pattern, capability):
                continue
            if not sep or not tool_pattern or tool_pattern == "*":
                return True
            if tool_name and _glob_match(tool_pattern, tool_name):
                return True
        return False


_current_principal: contextvars.ContextVar[Optional[Principal]] = (
    contextvars.ContextVar("openjarvis_principal", default=None)
)


def get_current_principal() -> Optional[Principal]:
    """Return the principal of the request being served, if any."""
    return _current_principal.get()


def set_current_principal(principal: Optional[Principal]) -> contextvars.Token:
    """Bind *principal* to the current context; pass the token to reset."""
    return _current_principal.set(principal)


def reset_current_principal(token: contextvars.Token) -> None:
    """Undo :func:`set_current_principal`."""
    _current_principal.reset(token)


__all__ = [
    "Principal",
    "get_current_principal",
    "reset_current_principal",
    "set_current_principal",
]
