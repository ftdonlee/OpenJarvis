"""Tests for paired devices, roles and per-device access control."""

from __future__ import annotations

import time

import pytest

pytest.importorskip("fastapi", reason="openjarvis[server] not installed")

from fastapi import FastAPI, WebSocket
from fastapi.testclient import TestClient

from openjarvis.core.types import ToolCall, ToolResult
from openjarvis.security.principal import (
    Principal,
    get_current_principal,
    reset_current_principal,
    set_current_principal,
)
from openjarvis.server.auth_middleware import AuthMiddleware
from openjarvis.server.device_routes import router as device_router
from openjarvis.server.devices import (
    DeviceRegistry,
    PairingThrottled,
    Role,
    area_for_path,
    parse_duration,
)
from openjarvis.tools._stubs import BaseTool, ToolExecutor, ToolSpec

MASTER = "oj_sk_master"


@pytest.fixture
def registry(tmp_path):
    reg = DeviceRegistry(tmp_path / "devices.db")
    yield reg
    reg.close()


def _app(registry: DeviceRegistry) -> FastAPI:
    app = FastAPI()
    app.state.device_registry = registry
    app.add_middleware(AuthMiddleware, api_key=MASTER, device_registry=registry)
    app.include_router(device_router)

    @app.post("/v1/chat/completions")
    async def chat():
        p = get_current_principal()
        return {"role": p.role if p else None}

    @app.get("/v1/memory/search")
    async def memory():
        return {"ok": True}

    @app.post("/v1/models/pull")
    async def pull():
        return {"ok": True}

    @app.get("/v1/models")
    async def models():
        return {"models": []}

    @app.get("/v1/unmapped-thing")
    async def unmapped():
        return {"ok": True}

    return app


def _pair(client: TestClient, registry: DeviceRegistry, role: str, **kw) -> str:
    code = registry.create_pairing_code("dev", role, **kw)
    resp = client.post("/v1/devices/pair", json={"code": code.code})
    assert resp.status_code == 200, resp.text
    return resp.json()["token"]


def _auth(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


class TestAreas:
    def test_mapping(self):
        assert area_for_path("/v1/chat/completions", "POST") == "chat"
        assert area_for_path("/v1/models", "GET") == "chat"
        assert area_for_path("/v1/models/pull", "POST") == "system"
        assert area_for_path("/v1/memory/search") == "memory"
        assert area_for_path("/v1/devices/me") is None
        assert area_for_path("/v1/devices/me/logout", "POST") is None
        assert area_for_path("/v1/devices") == "system"
        assert area_for_path("/v1/devicesX") == "system"
        assert area_for_path("/v1/infoX") == "system"
        assert area_for_path("/v1/whatever") == "system"

    def test_parse_duration(self):
        assert parse_duration("2h") == 7200
        assert parse_duration("7d") == 7 * 86400
        assert parse_duration("") is None
        assert parse_duration("never") is None
        with pytest.raises(ValueError):
            parse_duration("soon")


class TestPairing:
    def test_pair_and_use_token(self, registry):
        client = TestClient(_app(registry))
        token = _pair(client, registry, "guest")
        assert token.startswith("oj_dev_")
        resp = client.post("/v1/chat/completions", headers=_auth(token))
        assert resp.status_code == 200
        assert resp.json()["role"] == "guest"

    def test_code_is_single_use(self, registry):
        client = TestClient(_app(registry))
        code = registry.create_pairing_code("x", "guest").code
        assert client.post("/v1/devices/pair", json={"code": code}).status_code == 200
        assert client.post("/v1/devices/pair", json={"code": code}).status_code == 400

    def test_code_is_case_and_dash_insensitive(self, registry):
        code = registry.create_pairing_code("x", "guest").code
        device, _ = registry.redeem_pairing_code(code.lower().replace("-", " "))
        assert device.role == "guest"

    def test_expired_code_rejected(self, registry):
        code = registry.create_pairing_code("x", "guest", code_ttl=-1).code
        with pytest.raises(ValueError):
            registry.redeem_pairing_code(code)

    def test_bruteforce_throttled(self, registry):
        for _ in range(20):
            with pytest.raises(ValueError):
                registry.redeem_pairing_code("AAAA-AAAA")
        good = registry.create_pairing_code("x", "guest").code
        with pytest.raises(PairingThrottled):
            registry.redeem_pairing_code(good)

    def test_unknown_role_rejected(self, registry):
        with pytest.raises(ValueError):
            registry.create_pairing_code("x", "nope")

    def test_token_hash_only_stored(self, registry):
        _, token = registry.redeem_pairing_code(
            registry.create_pairing_code("x", "guest").code
        )
        secret = token.split(".", 1)[1]
        raw = (registry._path).read_bytes()
        assert secret.encode() not in raw


class TestAccessControl:
    def test_guest_limited_to_chat(self, registry):
        client = TestClient(_app(registry))
        token = _pair(client, registry, "guest")
        assert client.get("/v1/models", headers=_auth(token)).status_code == 200
        assert client.get("/v1/memory/search", headers=_auth(token)).status_code == 403
        assert client.post("/v1/models/pull", headers=_auth(token)).status_code == 403
        assert client.get("/v1/unmapped-thing", headers=_auth(token)).status_code == 403
        assert client.get("/v1/devices", headers=_auth(token)).status_code == 403

    def test_custom_role(self, registry):
        registry.save_role(Role(name="friend", areas=["chat", "memory"]))
        client = TestClient(_app(registry))
        token = _pair(client, registry, "friend")
        assert client.get("/v1/memory/search", headers=_auth(token)).status_code == 200
        assert client.post("/v1/models/pull", headers=_auth(token)).status_code == 403

    def test_admin_device_full_access(self, registry):
        client = TestClient(_app(registry))
        token = _pair(client, registry, "admin")
        assert client.post("/v1/models/pull", headers=_auth(token)).status_code == 200
        assert client.get("/v1/devices", headers=_auth(token)).status_code == 200

    def test_master_key_full_access(self, registry):
        client = TestClient(_app(registry))
        assert client.post("/v1/models/pull", headers=_auth(MASTER)).status_code == 200

    def test_expired_device_rejected(self, registry):
        client = TestClient(_app(registry))
        token = _pair(client, registry, "admin", token_ttl=60)
        device_id = token[len("oj_dev_") :].split(".")[0]
        registry.update_device(device_id, expires_at=time.time() - 1)
        assert client.get("/v1/models", headers=_auth(token)).status_code == 401

    def test_revoked_device_rejected(self, registry):
        client = TestClient(_app(registry))
        token = _pair(client, registry, "guest")
        device_id = token[len("oj_dev_") :].split(".")[0]
        resp = client.delete(f"/v1/devices/{device_id}", headers=_auth(MASTER))
        assert resp.status_code == 200
        assert client.get("/v1/models", headers=_auth(token)).status_code == 401

    def test_tampered_secret_rejected(self, registry):
        client = TestClient(_app(registry))
        token = _pair(client, registry, "admin")
        assert client.get("/v1/models", headers=_auth(token + "x")).status_code == 401

    def test_role_change_applies_immediately(self, registry):
        client = TestClient(_app(registry))
        token = _pair(client, registry, "guest")
        device_id = token[len("oj_dev_") :].split(".")[0]
        assert client.get("/v1/devices", headers=_auth(token)).status_code == 403
        resp = client.patch(
            f"/v1/devices/{device_id}", json={"role": "admin"}, headers=_auth(MASTER)
        )
        assert resp.status_code == 200
        assert client.get("/v1/devices", headers=_auth(token)).status_code == 200

    def test_me_and_logout(self, registry):
        client = TestClient(_app(registry))
        token = _pair(client, registry, "guest")
        me = client.get("/v1/devices/me", headers=_auth(token)).json()
        assert me["role"] == "guest" and me["areas"] == ["chat"]
        assert (
            client.post("/v1/devices/me/logout", headers=_auth(token)).status_code
            == 200
        )
        assert client.get("/v1/devices/me", headers=_auth(token)).status_code == 401

    def test_admin_api_creates_code(self, registry):
        client = TestClient(_app(registry))
        resp = client.post(
            "/v1/devices/pairing-codes",
            json={"name": "Phone", "role": "guest", "ttl": "2h"},
            headers=_auth(MASTER),
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["token_ttl_seconds"] == 7200
        paired = client.post("/v1/devices/pair", json={"code": body["code"]})
        assert paired.json()["device"]["expires_at"] is not None

    def test_role_api_validates_area(self, registry):
        client = TestClient(_app(registry))
        resp = client.put(
            "/v1/devices/roles/kid", json={"areas": ["bogus"]}, headers=_auth(MASTER)
        )
        assert resp.status_code == 422
        resp = client.put(
            "/v1/devices/roles/admin", json={"areas": ["chat"]}, headers=_auth(MASTER)
        )
        assert resp.status_code == 422

    def test_cannot_delete_role_in_use(self, registry):
        registry.save_role(Role(name="friend", areas=["chat"]))
        registry.create_pairing_code("x", "friend")
        client = TestClient(_app(registry))
        _pair(client, registry, "friend")
        with pytest.raises(ValueError):
            registry.delete_role("friend")


class _Tool(BaseTool):
    def __init__(self, name: str, caps: list[str]):
        self._spec = ToolSpec(
            name=name, description="t", parameters={}, required_capabilities=caps
        )

    @property
    def spec(self):
        return self._spec

    tool_id = "t"

    def execute(self, **params):
        return ToolResult(tool_name=self._spec.name, content="ran")


class TestToolEnforcement:
    def _run(self, principal, tool):
        executor = ToolExecutor([tool])
        token = set_current_principal(principal)
        try:
            return executor.execute(
                ToolCall(id="1", name=tool.spec.name, arguments="{}")
            )
        finally:
            reset_current_principal(token)

    def test_guest_blocked_from_capability_tool(self):
        guest = Principal("d1", "Phone", "guest", areas=("chat",))
        result = self._run(guest, _Tool("my_reader", ["file:read"]))
        assert not result.success
        assert "denied for device" in result.content

    def test_guest_may_run_capability_free_tool(self):
        guest = Principal("d1", "Phone", "guest", areas=("chat",))
        result = self._run(guest, _Tool("my_calc", []))
        assert result.success

    def test_tool_scoped_grant(self):
        p = Principal("d1", "Phone", "friend", capabilities=("network:fetch@web_*",))
        assert self._run(p, _Tool("web_search_x", ["network:fetch"])).success
        assert not self._run(p, _Tool("http_request_x", ["network:fetch"])).success

    def test_no_principal_unrestricted(self):
        result = self._run(None, _Tool("my_reader", ["file:read"]))
        assert result.success

    def test_admin_unrestricted(self):
        result = self._run(Principal.master_key(), _Tool("my_reader", ["file:read"]))
        assert result.success


class TestContextPropagation:
    def test_principal_reaches_worker_threads(self, registry):
        import asyncio

        app = _app(registry)

        @app.post("/v1/chat/threaded")
        async def threaded():
            p = await asyncio.to_thread(get_current_principal)
            return {"role": p.role if p else None}

        client = TestClient(app)
        token = _pair(client, registry, "guest")
        resp = client.post("/v1/chat/threaded", headers=_auth(token))
        assert resp.json()["role"] == "guest"


class TestWebSocket:
    def _ws_app(self, registry):
        from openjarvis.server.auth_middleware import (
            authenticate_websocket_principal,
            websocket_area_allowed,
        )

        app = FastAPI()

        @app.websocket("/v1/agents/events")
        async def ws(websocket: WebSocket):
            ok, sub, principal = authenticate_websocket_principal(
                websocket, MASTER, registry
            )
            if ok and not websocket_area_allowed(principal, "/v1/agents/events"):
                ok = False
            if not ok:
                await websocket.close(code=1008)
                return
            await websocket.accept(subprotocol=sub)
            await websocket.send_json({"role": principal.role})
            await websocket.close()

        return app

    def test_device_token_and_area(self, registry):
        from starlette.websockets import WebSocketDisconnect

        registry.save_role(Role(name="agentuser", areas=["agents"]))
        client = TestClient(self._ws_app(registry))
        _, agent_token = registry.redeem_pairing_code(
            registry.create_pairing_code("a", "agentuser").code
        )
        with client.websocket_connect(
            "/v1/agents/events", headers=_auth(agent_token)
        ) as ws:
            assert ws.receive_json()["role"] == "agentuser"

        _, guest_token = registry.redeem_pairing_code(
            registry.create_pairing_code("g", "guest").code
        )
        with pytest.raises(WebSocketDisconnect):
            with client.websocket_connect(
                "/v1/agents/events", headers=_auth(guest_token)
            ) as ws:
                ws.receive_json()
