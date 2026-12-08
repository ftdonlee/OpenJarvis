// Client for the paired-devices API (/v1/devices). See docs/user-guide/devices.md.
import { apiFetch } from './api';

export interface DeviceIdentity {
  authenticated: boolean;
  auth_enabled?: boolean;
  device_id?: string;
  name?: string;
  role: string;
  is_admin?: boolean;
  areas?: string[];
  capabilities?: string[];
  device?: PairedDevice | null;
}

export interface PairedDevice {
  id: string;
  name: string;
  role: string;
  created_at: number;
  expires_at: number | null;
  last_seen: number | null;
  revoked: boolean;
  active: boolean;
}

export interface DeviceRole {
  name: string;
  areas: string[];
  capabilities: string[];
  description: string;
  builtin: boolean;
}

export interface DeviceArea {
  name: string;
  description: string;
}

export interface PairingCode {
  code: string;
  name: string;
  role: string;
  expires_at: number;
  token_ttl_seconds: number | null;
}

/** Error carrying the HTTP status so the UI can tell 403/503 apart. */
export class DevicesApiError extends Error {
  constructor(message: string, readonly status: number) {
    super(message);
    this.name = 'DevicesApiError';
  }
}

async function call<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers: Record<string, string> = init.body
    ? { 'Content-Type': 'application/json' }
    : {};
  const res = await apiFetch(path, { ...init, headers });
  if (!res.ok) {
    let detail = `HTTP ${res.status}`;
    try {
      const body = await res.json();
      if (typeof body?.detail === 'string') detail = body.detail;
    } catch {}
    throw new DevicesApiError(detail, res.status);
  }
  return (await res.json()) as T;
}

const json = (body: unknown): RequestInit => ({
  method: 'POST',
  body: JSON.stringify(body),
});

export const getDeviceIdentity = () => call<DeviceIdentity>('/v1/devices/me');

export const logoutThisDevice = () =>
  call<{ revoked: string }>('/v1/devices/me/logout', { method: 'POST' });

/** Redeem a pairing code. Public endpoint: works before any key is stored. */
export const redeemPairingCode = (code: string, name?: string) =>
  call<{ device: PairedDevice; token: string }>(
    '/v1/devices/pair',
    json({ code: code.trim(), name: name?.trim() || undefined }),
  );

export const listDevices = async (includeRevoked = false) =>
  (
    await call<{ devices: PairedDevice[] }>(
      `/v1/devices${includeRevoked ? '?include_revoked=true' : ''}`,
    )
  ).devices;

export const createPairingCode = (name: string, role: string, ttl: string) =>
  call<PairingCode>(
    '/v1/devices/pairing-codes',
    json({ name, role, ttl: ttl || undefined }),
  );

export const updateDevice = (
  id: string,
  patch: { name?: string; role?: string; ttl?: string },
) =>
  call<PairedDevice>(`/v1/devices/${encodeURIComponent(id)}`, {
    method: 'PATCH',
    body: JSON.stringify(patch),
  });

export const revokeDevice = (id: string) =>
  call<{ revoked: string }>(`/v1/devices/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  });

export const listRoles = async () =>
  (await call<{ roles: DeviceRole[] }>('/v1/devices/roles')).roles;

export const listAreas = async () =>
  (await call<{ areas: DeviceArea[] }>('/v1/devices/areas')).areas;

export const saveRole = (
  name: string,
  role: { areas: string[]; capabilities: string[]; description: string },
) =>
  call<DeviceRole>(`/v1/devices/roles/${encodeURIComponent(name)}`, {
    method: 'PUT',
    body: JSON.stringify(role),
  });

export const deleteRole = (name: string) =>
  call<{ deleted: string }>(`/v1/devices/roles/${encodeURIComponent(name)}`, {
    method: 'DELETE',
  });

/** Link that opens Settings on another device with the code pre-filled. */
export function pairingLink(code: string, origin: string): string {
  return `${origin.replace(/\/+$/, '')}/settings?pair=${encodeURIComponent(code)}`;
}

/** Read and strip a `?pair=` code from the current URL, if present. */
export function takePairCodeFromUrl(): string {
  if (typeof window === 'undefined') return '';
  const url = new URL(window.location.href);
  const code = url.searchParams.get('pair') || '';
  if (code) {
    url.searchParams.delete('pair');
    window.history.replaceState(window.history.state, '', url.toString());
  }
  return code.replace(/[^A-Za-z0-9-]/g, '').slice(0, 16);
}

export function formatExpiry(ts: number | null, now = Date.now() / 1000): string {
  if (ts === null) return 'never';
  const left = ts - now;
  if (left <= 0) return 'expired';
  if (left < 3600) return `in ${Math.max(1, Math.round(left / 60))} min`;
  if (left < 86400 * 2) return `in ${Math.round(left / 3600)} h`;
  return `in ${Math.round(left / 86400)} days`;
}
