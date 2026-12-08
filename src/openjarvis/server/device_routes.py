"""HTTP routes for pairing devices and managing their roles.

``/v1/devices/pair`` is public (a new device has no credentials yet; the
one-time code is the credential). ``/v1/devices/me*`` is open to every
authenticated caller. Everything else under ``/v1/devices`` belongs to the
``system`` area, i.e. admins only (enforced by ``AuthMiddleware``).
"""

from __future__ import annotations

import time
from typing import List, Optional

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from openjarvis.server.devices import (
    AREAS,
    DeviceRegistry,
    PairingThrottled,
    Role,
    parse_duration,
)

router = APIRouter(prefix="/v1/devices", tags=["devices"])


def _registry(request: Request) -> DeviceRegistry:
    registry = getattr(request.app.state, "device_registry", None)
    if registry is None:
        raise HTTPException(
            status_code=503,
            detail=(
                "Device pairing is not enabled. Set an API key "
                "(jarvis auth create-key) and restart the server."
            ),
        )
    return registry


def _ttl(value: Optional[str]) -> Optional[float]:
    try:
        return parse_duration(value or "")
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


class PairRequest(BaseModel):
    code: str = Field(..., min_length=4, max_length=32)
    name: Optional[str] = Field(default=None, max_length=64)


class PairingCodeRequest(BaseModel):
    name: str = Field(default="", max_length=64)
    role: str = "guest"
    #: How long the device token stays valid, e.g. "2h", "7d"; empty = forever.
    ttl: Optional[str] = None


class DeviceUpdateRequest(BaseModel):
    name: Optional[str] = Field(default=None, max_length=64)
    role: Optional[str] = None
    #: New lifetime from now ("2h", "7d") or "never".
    ttl: Optional[str] = None


class RoleRequest(BaseModel):
    areas: List[str] = Field(default_factory=list)
    capabilities: List[str] = Field(default_factory=list)
    description: str = Field(default="", max_length=200)


@router.post("/pair")
async def pair_device(req: PairRequest, request: Request):
    """Redeem a one-time pairing code for this device's bearer token."""
    registry = _registry(request)
    try:
        device, token = registry.redeem_pairing_code(req.code, req.name)
    except PairingThrottled as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {
        "device": device.to_dict(),
        "token": token,
        "note": "Store this token now; it is shown only once.",
    }


@router.get("/me")
async def who_am_i(request: Request):
    """Describe the calling device, its role and what it may access."""
    principal = getattr(request.state, "principal", None)
    if principal is None:
        return {"authenticated": False, "auth_enabled": False, "role": "admin"}
    device = None
    registry = getattr(request.app.state, "device_registry", None)
    if registry is not None and principal.device_id != "master-key":
        found = registry.get_device(principal.device_id)
        device = found.to_dict() if found else None
    return {
        "authenticated": True,
        "device_id": principal.device_id,
        "name": principal.name,
        "role": principal.role,
        "is_admin": principal.is_admin,
        "areas": sorted(AREAS) if principal.is_admin else list(principal.areas),
        "capabilities": list(principal.capabilities),
        "device": device,
    }


@router.post("/me/logout")
async def logout(request: Request):
    """Revoke the calling device's own token (e.g. on a friend's computer)."""
    principal = getattr(request.state, "principal", None)
    if principal is None or principal.device_id == "master-key":
        raise HTTPException(status_code=400, detail="Only paired devices can log out")
    _registry(request).revoke(principal.device_id)
    return {"revoked": principal.device_id}


@router.get("/areas")
async def list_areas():
    return {"areas": [{"name": k, "description": v} for k, v in AREAS.items()]}


@router.get("/roles")
async def list_roles(request: Request):
    return {"roles": [r.to_dict() for r in _registry(request).list_roles()]}


@router.put("/roles/{name}")
async def save_role(name: str, req: RoleRequest, request: Request):
    role = Role(
        name=name,
        areas=req.areas,
        capabilities=req.capabilities,
        description=req.description,
    )
    try:
        saved = _registry(request).save_role(role)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return saved.to_dict()


@router.delete("/roles/{name}")
async def delete_role(name: str, request: Request):
    try:
        deleted = _registry(request).delete_role(name)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    if not deleted:
        raise HTTPException(status_code=404, detail=f"No stored role '{name}'")
    return {"deleted": name}


@router.get("")
async def list_devices(request: Request, include_revoked: bool = False):
    devices = _registry(request).list_devices(include_revoked=include_revoked)
    return {"devices": [d.to_dict() for d in devices]}


@router.post("/pairing-codes")
async def create_pairing_code(req: PairingCodeRequest, request: Request):
    """Create a single-use code (valid 10 minutes) for a new device."""
    try:
        code = _registry(request).create_pairing_code(
            req.name, req.role, token_ttl=_ttl(req.ttl)
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return {
        "code": code.code,
        "name": code.name,
        "role": code.role,
        "expires_at": code.expires_at,
        "token_ttl_seconds": code.token_ttl,
    }


@router.patch("/{device_id}")
async def update_device(device_id: str, req: DeviceUpdateRequest, request: Request):
    registry = _registry(request)
    kwargs = {"role": req.role, "name": req.name}
    if req.ttl is not None:
        ttl = _ttl(req.ttl)
        kwargs["expires_at"] = (time.time() + ttl) if ttl else None
    try:
        device = registry.update_device(device_id, **kwargs)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Unknown device") from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return device.to_dict()


@router.delete("/{device_id}")
async def revoke_device(device_id: str, request: Request):
    if not _registry(request).revoke(device_id):
        raise HTTPException(status_code=404, detail="Unknown or already revoked")
    return {"revoked": device_id}


__all__ = ["router"]
