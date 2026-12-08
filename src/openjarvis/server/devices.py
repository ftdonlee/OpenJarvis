"""Paired devices, roles and API areas.

Each device gets its own bearer token (``oj_dev_<id>.<secret>``) and a role.
A role lists the *areas* of the API it may reach and the tool *capabilities*
its requests may use. The master API key stays the owner's admin credential;
device tokens are additional, narrower credentials that can expire and be
revoked individually.

Pairing: an admin creates a short-lived, single-use pairing code (CLI
``jarvis devices pair`` or ``POST /v1/devices/pairing-codes``). The new device
redeems it at ``POST /v1/devices/pair`` and receives its token once. Only
SHA-256 hashes of tokens and codes are stored.
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import sqlite3
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from openjarvis.security.principal import Principal

# ---------------------------------------------------------------------------
# Areas
# ---------------------------------------------------------------------------

#: Area name -> human description.
AREAS: Dict[str, str] = {
    "chat": "Chat with the assistant, list models, sessions, speech, feedback",
    "memory": "Memory / knowledge base, connectors and uploads, research, digest",
    "agents": "Managed agents, agent templates, tool list, agent event stream",
    "channels": "Messaging channels (send messages, channel status)",
    "analytics": "Analytics, telemetry, traces, savings, budget, metrics",
    "system": (
        "Administration: pull/delete models, cloud and security settings, "
        "learning, optimize, skills, tool approvals, device management, API docs"
    ),
}

# (method or "*", path prefix, area or None for "any authenticated caller").
# The first matching rule wins, so more specific prefixes come first. Paths
# that match no rule fall into "system" (deny-by-default for non-admins).
_AREA_RULES: Tuple[Tuple[str, str, Optional[str]], ...] = (
    ("*", "/v1/devices/me", None),
    ("*", "/v1/devices", "system"),
    ("GET", "/v1/models", "chat"),
    ("*", "/v1/models", "system"),
    ("*", "/v1/chat/", "chat"),
    ("*", "/v1/info", "chat"),
    ("*", "/v1/sessions", "chat"),
    ("*", "/v1/speech", "chat"),
    ("*", "/v1/feedback", "chat"),
    ("*", "/v1/memory", "memory"),
    ("*", "/v1/connectors", "memory"),
    ("*", "/api/", "memory"),
    ("*", "/v1/agents", "agents"),
    ("*", "/v1/managed-agents", "agents"),
    ("*", "/v1/templates", "agents"),
    ("*", "/v1/tools", "agents"),
    ("*", "/v1/channels", "channels"),
    ("POST", "/v1/telemetry/reset", "system"),
    ("*", "/v1/analytics", "analytics"),
    ("*", "/v1/telemetry", "analytics"),
    ("*", "/v1/traces", "analytics"),
    ("*", "/v1/savings", "analytics"),
    ("*", "/v1/budget", "analytics"),
    ("*", "/metrics", "analytics"),
)


def area_for_path(path: str, method: str = "GET") -> Optional[str]:
    """Return the API area of *path* (``None`` = any authenticated caller)."""
    method = method.upper()
    for rule_method, prefix, area in _AREA_RULES:
        if rule_method != "*" and rule_method != method:
            continue
        if path == prefix.rstrip("/") or path.startswith(prefix):
            # Avoid "/v1/infoX" style accidental prefix matches.
            if not prefix.endswith("/") and len(path) > len(prefix):
                if path[len(prefix)] not in "/?":
                    continue
            return area
    return "system"


# ---------------------------------------------------------------------------
# Roles
# ---------------------------------------------------------------------------

_ROLE_NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")


@dataclass(slots=True)
class Role:
    name: str
    areas: List[str] = field(default_factory=list)
    capabilities: List[str] = field(default_factory=list)
    description: str = ""
    builtin: bool = False

    @property
    def is_admin(self) -> bool:
        return self.name == "admin"

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "areas": list(self.areas),
            "capabilities": list(self.capabilities),
            "description": self.description,
            "builtin": self.builtin,
        }


BUILTIN_ROLES: Dict[str, Role] = {
    "admin": Role(
        name="admin",
        areas=["*"],
        capabilities=["*"],
        description="Full access, like the master API key.",
        builtin=True,
    ),
    "guest": Role(
        name="guest",
        areas=["chat"],
        capabilities=[],
        description="Chat only; tools that need any capability are blocked.",
        builtin=True,
    ),
}


def _validate_role(role: Role) -> None:
    if not _ROLE_NAME_RE.match(role.name):
        raise ValueError(
            "Role names must be 1-32 chars: lowercase letters, digits, '-' or '_'"
        )
    for area in role.areas:
        if area != "*" and area not in AREAS:
            raise ValueError(
                f"Unknown area '{area}'. Known areas: {', '.join(sorted(AREAS))}"
            )
    for cap in role.capabilities:
        if not isinstance(cap, str) or not cap.strip() or cap.startswith("@"):
            raise ValueError(f"Invalid capability grant: {cap!r}")


# ---------------------------------------------------------------------------
# Devices
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Device:
    id: str
    name: str
    role: str
    created_at: float
    expires_at: Optional[float] = None
    last_seen: Optional[float] = None
    revoked: bool = False

    def is_active(self, now: Optional[float] = None) -> bool:
        now = time.time() if now is None else now
        if self.revoked:
            return False
        return self.expires_at is None or now < self.expires_at

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "role": self.role,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "last_seen": self.last_seen,
            "revoked": self.revoked,
            "active": self.is_active(),
        }


@dataclass(slots=True)
class PairingCode:
    code: str
    name: str
    role: str
    expires_at: float
    token_ttl: Optional[float]


TOKEN_PREFIX = "oj_dev_"
_CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # no 0/O/1/I
DEFAULT_CODE_TTL = 10 * 60.0
MAX_NAME_LEN = 64
# Global brute-force brake for pairing-code redemption.
_PAIR_FAIL_WINDOW = 15 * 60.0
_PAIR_FAIL_LIMIT = 20
_LAST_SEEN_INTERVAL = 60.0


class PairingThrottled(Exception):
    """Too many failed pairing attempts recently."""


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _normalize_code(code: str) -> str:
    return re.sub(r"[^A-Z0-9]", "", code.upper())


def parse_duration(text: str) -> Optional[float]:
    """Parse ``30m``, ``2h``, ``7d``, ``90s`` (or ``never``/empty) to seconds."""
    text = (text or "").strip().lower()
    if text in ("", "never", "none", "0"):
        return None
    m = re.fullmatch(r"(\d+)\s*([smhdw]?)", text)
    if not m:
        raise ValueError(f"Invalid duration '{text}' (use e.g. 30m, 2h, 7d)")
    value = int(m.group(1))
    unit = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}[m.group(2)]
    seconds = float(value * unit)
    if seconds <= 0:
        return None
    return seconds


class DeviceRegistry:
    """SQLite-backed store of paired devices, roles and pairing codes."""

    def __init__(self, db_path: str | Path) -> None:
        self._path = Path(db_path)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self._path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._pair_failures: List[float] = []
        with self._lock, self._conn:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS devices (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    role TEXT NOT NULL,
                    token_hash TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    expires_at REAL,
                    last_seen REAL,
                    revoked INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS roles (
                    name TEXT PRIMARY KEY,
                    areas TEXT NOT NULL,
                    capabilities TEXT NOT NULL,
                    description TEXT NOT NULL DEFAULT ''
                );
                CREATE TABLE IF NOT EXISTS pairing_codes (
                    code_hash TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    role TEXT NOT NULL,
                    expires_at REAL NOT NULL,
                    token_ttl REAL
                );
                """
            )
        try:
            self._path.chmod(0o600)
        except OSError:
            pass

    @classmethod
    def default(cls) -> "DeviceRegistry":
        from openjarvis.core.config import get_config_dir

        return cls(get_config_dir() / "devices.db")

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # -- roles -----------------------------------------------------------

    def list_roles(self) -> List[Role]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM roles ORDER BY name").fetchall()
        stored = {r["name"]: self._row_to_role(r) for r in rows}
        roles: Dict[str, Role] = dict(BUILTIN_ROLES)
        for name, role in stored.items():
            if name == "admin":
                continue  # admin is immutable
            roles[name] = role
        return [roles[n] for n in sorted(roles)]

    def get_role(self, name: str) -> Optional[Role]:
        if name == "admin":
            return BUILTIN_ROLES["admin"]
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM roles WHERE name = ?", (name,)
            ).fetchone()
        if row is not None:
            return self._row_to_role(row)
        return BUILTIN_ROLES.get(name)

    def save_role(self, role: Role) -> Role:
        if role.name == "admin":
            raise ValueError("The built-in 'admin' role cannot be changed")
        _validate_role(role)
        role.builtin = role.name in BUILTIN_ROLES
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO roles (name, areas, capabilities, description) "
                "VALUES (?, ?, ?, ?) ON CONFLICT(name) DO UPDATE SET "
                "areas=excluded.areas, capabilities=excluded.capabilities, "
                "description=excluded.description",
                (
                    role.name,
                    json.dumps(list(role.areas)),
                    json.dumps(list(role.capabilities)),
                    role.description,
                ),
            )
        return role

    def delete_role(self, name: str) -> bool:
        """Delete a custom role (or reset an edited built-in one)."""
        if name == "admin":
            raise ValueError("The built-in 'admin' role cannot be deleted")
        with self._lock:
            in_use = self._conn.execute(
                "SELECT COUNT(*) FROM devices WHERE role = ? AND revoked = 0",
                (name,),
            ).fetchone()[0]
        if in_use and name not in BUILTIN_ROLES:
            raise ValueError(f"Role '{name}' is still assigned to {in_use} device(s)")
        with self._lock, self._conn:
            cur = self._conn.execute("DELETE FROM roles WHERE name = ?", (name,))
        return cur.rowcount > 0

    @staticmethod
    def _row_to_role(row: sqlite3.Row) -> Role:
        return Role(
            name=row["name"],
            areas=list(json.loads(row["areas"])),
            capabilities=list(json.loads(row["capabilities"])),
            description=row["description"] or "",
            builtin=row["name"] in BUILTIN_ROLES,
        )

    def _require_role(self, name: str) -> Role:
        role = self.get_role(name)
        if role is None:
            raise ValueError(f"Unknown role '{name}'")
        return role

    # -- pairing ---------------------------------------------------------

    def create_pairing_code(
        self,
        name: str,
        role: str = "guest",
        *,
        token_ttl: Optional[float] = None,
        code_ttl: float = DEFAULT_CODE_TTL,
    ) -> PairingCode:
        """Create a single-use code that a new device redeems for a token."""
        name = (name or "").strip()[:MAX_NAME_LEN] or "Unnamed device"
        self._require_role(role)
        raw = "".join(secrets.choice(_CODE_ALPHABET) for _ in range(8))
        code = f"{raw[:4]}-{raw[4:]}"
        expires_at = time.time() + code_ttl
        with self._lock, self._conn:
            self._conn.execute(
                "DELETE FROM pairing_codes WHERE expires_at < ?", (time.time(),)
            )
            self._conn.execute(
                "INSERT INTO pairing_codes (code_hash, name, role, expires_at, "
                "token_ttl) VALUES (?, ?, ?, ?, ?)",
                (_sha256(raw), name, role, expires_at, token_ttl),
            )
        return PairingCode(
            code=code, name=name, role=role, expires_at=expires_at, token_ttl=token_ttl
        )

    def redeem_pairing_code(
        self, code: str, name: Optional[str] = None
    ) -> Tuple[Device, str]:
        """Exchange a pairing code for a new device and its bearer token.

        Raises :class:`PairingThrottled` after too many failures and
        :class:`ValueError` for an unknown or expired code.
        """
        now = time.time()
        with self._lock:
            self._pair_failures = [
                t for t in self._pair_failures if now - t < _PAIR_FAIL_WINDOW
            ]
            if len(self._pair_failures) >= _PAIR_FAIL_LIMIT:
                raise PairingThrottled("Too many failed pairing attempts")
            normalized = _normalize_code(code or "")
            with self._conn:
                row = self._conn.execute(
                    "SELECT * FROM pairing_codes WHERE code_hash = ?",
                    (_sha256(normalized),),
                ).fetchone()
                if row is not None:
                    # Single use: delete before anything else can fail.
                    self._conn.execute(
                        "DELETE FROM pairing_codes WHERE code_hash = ?",
                        (row["code_hash"],),
                    )
            if row is None or row["expires_at"] < now:
                self._pair_failures.append(now)
                raise ValueError("Invalid or expired pairing code")
        device_name = (name or "").strip()[:MAX_NAME_LEN] or row["name"]
        ttl = row["token_ttl"]
        return self._create_device(
            device_name, row["role"], expires_at=(now + ttl) if ttl else None
        )

    def _create_device(
        self, name: str, role: str, *, expires_at: Optional[float]
    ) -> Tuple[Device, str]:
        self._require_role(role)
        device_id = secrets.token_hex(6)
        secret = secrets.token_urlsafe(32)
        token = f"{TOKEN_PREFIX}{device_id}.{secret}"
        device = Device(
            id=device_id,
            name=name,
            role=role,
            created_at=time.time(),
            expires_at=expires_at,
        )
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO devices (id, name, role, token_hash, created_at, "
                "expires_at) VALUES (?, ?, ?, ?, ?, ?)",
                (
                    device.id,
                    device.name,
                    device.role,
                    _sha256(secret),
                    device.created_at,
                    device.expires_at,
                ),
            )
        return device, token

    # -- devices ---------------------------------------------------------

    def list_devices(self, include_revoked: bool = False) -> List[Device]:
        sql = "SELECT * FROM devices"
        if not include_revoked:
            sql += " WHERE revoked = 0"
        sql += " ORDER BY created_at"
        with self._lock:
            rows = self._conn.execute(sql).fetchall()
        return [self._row_to_device(r) for r in rows]

    def get_device(self, device_id: str) -> Optional[Device]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM devices WHERE id = ?", (device_id,)
            ).fetchone()
        return self._row_to_device(row) if row else None

    def revoke(self, device_id: str) -> bool:
        with self._lock, self._conn:
            cur = self._conn.execute(
                "UPDATE devices SET revoked = 1 WHERE id = ? AND revoked = 0",
                (device_id,),
            )
        return cur.rowcount > 0

    def update_device(
        self,
        device_id: str,
        *,
        role: Optional[str] = None,
        name: Optional[str] = None,
        expires_at: Optional[float] = ...,  # type: ignore[assignment]
    ) -> Device:
        device = self.get_device(device_id)
        if device is None:
            raise KeyError(device_id)
        if role is not None:
            self._require_role(role)
            device.role = role
        if name is not None:
            device.name = name.strip()[:MAX_NAME_LEN] or device.name
        if expires_at is not ...:
            device.expires_at = expires_at
        with self._lock, self._conn:
            self._conn.execute(
                "UPDATE devices SET role = ?, name = ?, expires_at = ? WHERE id = ?",
                (device.role, device.name, device.expires_at, device.id),
            )
        return device

    @staticmethod
    def _row_to_device(row: sqlite3.Row) -> Device:
        return Device(
            id=row["id"],
            name=row["name"],
            role=row["role"],
            created_at=row["created_at"],
            expires_at=row["expires_at"],
            last_seen=row["last_seen"],
            revoked=bool(row["revoked"]),
        )

    # -- authentication --------------------------------------------------

    def authenticate(self, token: str) -> Optional[Principal]:
        """Resolve a device bearer token to a :class:`Principal`."""
        if not token or not token.startswith(TOKEN_PREFIX):
            return None
        device_id, sep, secret = token[len(TOKEN_PREFIX) :].partition(".")
        if not sep or not device_id or not secret:
            return None
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM devices WHERE id = ?", (device_id,)
            ).fetchone()
        if row is None:
            # Burn comparable time so unknown ids are not distinguishable.
            secrets.compare_digest(_sha256(secret), "0" * 64)
            return None
        if not secrets.compare_digest(_sha256(secret), row["token_hash"]):
            return None
        device = self._row_to_device(row)
        now = time.time()
        if not device.is_active(now):
            return None
        role = self.get_role(device.role)
        if role is None:
            return None
        if device.last_seen is None or now - device.last_seen > _LAST_SEEN_INTERVAL:
            with self._lock, self._conn:
                self._conn.execute(
                    "UPDATE devices SET last_seen = ? WHERE id = ?", (now, device.id)
                )
        return Principal(
            device_id=device.id,
            name=device.name,
            role=role.name,
            areas=tuple(role.areas),
            capabilities=tuple(role.capabilities),
            is_admin=role.is_admin,
        )


__all__ = [
    "AREAS",
    "BUILTIN_ROLES",
    "Device",
    "DeviceRegistry",
    "PairingCode",
    "PairingThrottled",
    "Role",
    "TOKEN_PREFIX",
    "area_for_path",
    "parse_duration",
]
