"""``jarvis devices`` — pair devices and control what each one may do."""

from __future__ import annotations

import datetime as _dt
import time

import click

from openjarvis.server.devices import (
    AREAS,
    DeviceRegistry,
    Role,
    parse_duration,
)


def _registry() -> DeviceRegistry:
    return DeviceRegistry.default()


def _fmt_time(ts: float | None, never: str = "never") -> str:
    if ts is None:
        return never
    return _dt.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M")


def _duration(value: str | None) -> float | None:
    try:
        return parse_duration(value or "")
    except ValueError as exc:
        raise click.BadParameter(str(exc)) from exc


def _split(values: tuple[str, ...]) -> list[str]:
    out: list[str] = []
    for value in values:
        out.extend(v.strip() for v in value.split(",") if v.strip())
    return out


@click.group("devices")
def devices() -> None:
    """Pair devices and give each one a role (admin, guest, custom).

    \b
    Typical flow:
      jarvis devices pair --name "Anna's laptop" --role guest --ttl 1d
      # On Anna's laptop: open the web UI and enter the pairing code,
      # or POST /v1/devices/pair {"code": "ABCD-EFGH"}
      jarvis devices list
      jarvis devices revoke <id>
    """


@devices.command("pair")
@click.option("--name", default="", help="Label for the new device.")
@click.option("--role", default="guest", show_default=True, help="Role to assign.")
@click.option(
    "--ttl",
    default="",
    help="How long the device stays logged in (e.g. 2h, 1d, 7d). Default: forever.",
)
def pair(name: str, role: str, ttl: str) -> None:
    """Create a one-time pairing code (valid 10 minutes)."""
    try:
        code = _registry().create_pairing_code(name, role, token_ttl=_duration(ttl))
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(f"Pairing code: {code.code}")
    click.echo(f"  Device: {code.name}  Role: {code.role}")
    lifetime = f"{int(code.token_ttl // 60)} min" if code.token_ttl else "until revoked"
    click.echo(f"  Login lasts: {lifetime}")
    click.echo(f"  Code expires: {_fmt_time(code.expires_at)} (single use)")
    click.echo(
        f'Redeem it on the new device: POST /v1/devices/pair {{"code": "{code.code}"}}'
    )


@devices.command("list")
@click.option("--all", "include_revoked", is_flag=True, help="Include revoked.")
def list_cmd(include_revoked: bool) -> None:
    """List paired devices."""
    items = _registry().list_devices(include_revoked=include_revoked)
    if not items:
        click.echo("No paired devices.")
        return
    now = time.time()
    click.echo(f"{'ID':<14}{'NAME':<26}{'ROLE':<12}{'EXPIRES':<18}{'LAST SEEN':<18}")
    for d in items:
        status = (
            "" if d.is_active(now) else (" (revoked)" if d.revoked else " (expired)")
        )
        click.echo(
            f"{d.id:<14}{d.name[:24]:<26}{d.role:<12}"
            f"{_fmt_time(d.expires_at):<18}{_fmt_time(d.last_seen, '-'):<18}{status}"
        )


@devices.command("revoke")
@click.argument("device_id")
def revoke(device_id: str) -> None:
    """Log a device out immediately."""
    if _registry().revoke(device_id):
        click.echo(f"Device {device_id} revoked.")
    else:
        raise click.ClickException(f"No active device '{device_id}'.")


@devices.command("set")
@click.argument("device_id")
@click.option("--role", default=None, help="New role.")
@click.option("--name", default=None, help="New label.")
@click.option("--ttl", default=None, help="New lifetime from now (2h, 7d, never).")
def set_cmd(device_id: str, role: str | None, name: str | None, ttl: str | None):
    """Change a device's role, label or lifetime."""
    kwargs: dict = {"role": role, "name": name}
    if ttl is not None:
        seconds = _duration(ttl)
        kwargs["expires_at"] = (time.time() + seconds) if seconds else None
    try:
        d = _registry().update_device(device_id, **kwargs)
    except KeyError as exc:
        raise click.ClickException(f"No device '{device_id}'.") from exc
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(f"{d.id}: {d.name} role={d.role} expires={_fmt_time(d.expires_at)}")


@devices.group("roles")
def roles() -> None:
    """Manage roles (which areas and capabilities a device gets)."""


@roles.command("list")
def roles_list() -> None:
    for r in _registry().list_roles():
        tag = " (built-in)" if r.builtin else ""
        click.echo(f"{r.name}{tag}")
        click.echo(f"  areas:        {', '.join(r.areas) or '-'}")
        click.echo(f"  capabilities: {', '.join(r.capabilities) or '-'}")
        if r.description:
            click.echo(f"  {r.description}")


@roles.command("set")
@click.argument("name")
@click.option(
    "--area",
    "areas",
    multiple=True,
    help=f"Allowed area (repeat or comma-separate): {', '.join(AREAS)}.",
)
@click.option(
    "--cap",
    "caps",
    multiple=True,
    help="Capability grant, e.g. memory:read or network:fetch@web_search.",
)
@click.option("--description", default="", help="Free-text description.")
def roles_set(name: str, areas: tuple, caps: tuple, description: str) -> None:
    """Create or replace a role."""
    role = Role(
        name=name,
        areas=_split(areas),
        capabilities=_split(caps),
        description=description,
    )
    try:
        _registry().save_role(role)
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(f"Role '{name}' saved.")


@roles.command("delete")
@click.argument("name")
def roles_delete(name: str) -> None:
    """Delete a custom role (or reset an edited built-in role)."""
    try:
        deleted = _registry().delete_role(name)
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(f"Role '{name}' deleted." if deleted else f"No stored role '{name}'.")


@devices.command("areas")
def areas_cmd() -> None:
    """Show the API areas a role can be given."""
    for name, desc in AREAS.items():
        click.echo(f"{name:<10} {desc}")
