import { useCallback, useEffect, useState } from 'react';
import { Check, Copy, LogOut, Plus, Smartphone, Trash2 } from 'lucide-react';
import { getBase, isTauri } from '../lib/api';
import {
  DevicesApiError,
  createPairingCode,
  deleteRole,
  formatExpiry,
  getDeviceIdentity,
  listAreas,
  listDevices,
  listRoles,
  logoutThisDevice,
  pairingLink,
  redeemPairingCode,
  revokeDevice,
  saveRole,
  takePairCodeFromUrl,
  updateDevice,
  type DeviceArea,
  type DeviceIdentity,
  type DeviceRole,
  type PairedDevice,
  type PairingCode,
} from '../lib/devices-api';

// ---------------------------------------------------------------------------
// Shared styling (matches the Settings page)
// ---------------------------------------------------------------------------

const inputStyle = {
  background: 'var(--color-bg-secondary)',
  color: 'var(--color-text)',
  border: '1px solid var(--color-border)',
} as const;
const inputCls = 'text-sm px-3 py-1.5 rounded-lg outline-none';
const buttonStyle = {
  background: 'var(--color-bg-tertiary)',
  border: '1px solid var(--color-border)',
  color: 'var(--color-text)',
  cursor: 'pointer',
} as const;
const buttonCls =
  'flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium transition-colors disabled:opacity-50';
const muted = { color: 'var(--color-text-tertiary)' } as const;

export const LOGIN_DURATIONS: Array<{ value: string; label: string }> = [
  { value: '1h', label: '1 hour' },
  { value: '1d', label: '1 day' },
  { value: '7d', label: '7 days' },
  { value: '30d', label: '30 days' },
  { value: '', label: 'Until revoked' },
];

function SubHeading({ children }: { children: React.ReactNode }) {
  return (
    <div className="text-xs font-semibold uppercase tracking-wide mt-5 mb-2" style={muted}>
      {children}
    </div>
  );
}

function ErrorText({ message }: { message: string }) {
  if (!message) return null;
  return (
    <div className="text-xs mt-2" role="alert" style={{ color: 'var(--color-error)' }}>
      {message}
    </div>
  );
}

const errMsg = (e: unknown) => (e instanceof Error ? e.message : String(e));

// ---------------------------------------------------------------------------
// Presentational pieces (exported for tests)
// ---------------------------------------------------------------------------

export type IdentityState =
  | { kind: 'loading' }
  | { kind: 'ready'; identity: DeviceIdentity }
  | { kind: 'logged-out' }
  | { kind: 'error'; message: string };

export function DeviceIdentitySummary({ state }: { state: IdentityState }) {
  let text: string;
  let detail = '';
  if (state.kind === 'loading') text = 'Checking…';
  else if (state.kind === 'logged-out') {
    text = 'Not logged in';
    detail = 'Enter a pairing code from the owner, or the master API key above.';
  } else if (state.kind === 'error') text = state.message;
  else if (!state.identity.authenticated) {
    text = 'Device logins are off';
    detail =
      'This server runs without an API key, so every device has full access. ' +
      'Run "jarvis auth create-key" and restart the server to use device logins.';
  } else if (state.identity.device_id === 'master-key') {
    text = 'Master API key — full access';
  } else {
    const id = state.identity;
    text = `${id.name} · role "${id.role}"`;
    const areas = id.is_admin ? 'all areas' : (id.areas ?? []).join(', ') || 'no areas';
    detail = `Access: ${areas}. Login ends: ${formatExpiry(id.device?.expires_at ?? null)}.`;
  }
  return (
    <div>
      <div className="text-sm" style={{ color: 'var(--color-text)' }}>{text}</div>
      {detail && <div className="text-xs mt-0.5" style={muted}>{detail}</div>}
    </div>
  );
}

export function PairingCodeCard({ code, link }: { code: PairingCode; link: string }) {
  const [copied, setCopied] = useState('');
  const copy = (what: string, value: string) => {
    navigator.clipboard?.writeText(value).then(
      () => { setCopied(what); setTimeout(() => setCopied(''), 1500); },
      () => {},
    );
  };
  const lifetime = code.token_ttl_seconds
    ? LOGIN_DURATIONS.find((d) => d.value && parseTtl(d.value) === code.token_ttl_seconds)?.label
      ?? `${Math.round(code.token_ttl_seconds / 60)} min`
    : 'until revoked';
  return (
    <div className="rounded-lg p-4 mt-3" style={{ background: 'var(--color-bg-secondary)', border: '1px solid var(--color-border)' }}>
      <div className="text-xs" style={muted}>Pairing code for “{code.name}” (role {code.role})</div>
      <div className="flex items-center gap-3 mt-1">
        <span className="font-mono text-2xl tracking-widest" style={{ color: 'var(--color-text)' }} data-testid="pairing-code">
          {code.code}
        </span>
        <button className={buttonCls} style={buttonStyle} onClick={() => copy('code', code.code)}>
          {copied === 'code' ? <Check size={12} /> : <Copy size={12} />} Code
        </button>
        <button className={buttonCls} style={buttonStyle} onClick={() => copy('link', link)}>
          {copied === 'link' ? <Check size={12} /> : <Copy size={12} />} Link
        </button>
      </div>
      <div className="text-xs mt-2" style={muted}>
        Single use, valid {formatExpiry(code.expires_at)}. Login lasts {lifetime}. On the other
        device open Settings → Devices and enter the code, or open: <span className="break-all">{link}</span>
      </div>
    </div>
  );
}

function parseTtl(value: string): number | null {
  const m = /^(\d+)([smhdw]?)$/.exec(value);
  if (!m) return null;
  const unit: Record<string, number> = { '': 1, s: 1, m: 60, h: 3600, d: 86400, w: 604800 };
  return Number(m[1]) * unit[m[2]];
}

export function DeviceRow({
  device,
  roles,
  isSelf,
  onRoleChange,
  onRevoke,
}: {
  device: PairedDevice;
  roles: DeviceRole[];
  isSelf: boolean;
  onRoleChange: (role: string) => void;
  onRevoke: () => void;
}) {
  const [confirm, setConfirm] = useState(false);
  const lastSeen = device.last_seen ? new Date(device.last_seen * 1000).toLocaleString() : 'never';
  return (
    <div className="flex items-center justify-between gap-3 py-2.5" style={{ borderBottom: '1px solid var(--color-border-subtle)' }}>
      <div className="min-w-0">
        <div className="text-sm flex items-center gap-1.5" style={{ color: 'var(--color-text)' }}>
          <Smartphone size={13} /> {device.name}
          {isSelf && <span className="text-[10px] px-1.5 rounded" style={{ background: 'var(--color-bg-tertiary)' }}>this device</span>}
          {!device.active && <span className="text-[10px]" style={{ color: 'var(--color-error)' }}>{device.revoked ? 'revoked' : 'expired'}</span>}
        </div>
        <div className="text-xs" style={muted}>
          Login ends {formatExpiry(device.expires_at)} · last seen {lastSeen}
        </div>
      </div>
      <div className="flex items-center gap-2 shrink-0">
        <select
          aria-label={`Role of ${device.name}`}
          value={device.role}
          disabled={!device.active}
          onChange={(e) => onRoleChange(e.target.value)}
          className={`${inputCls} cursor-pointer`}
          style={inputStyle}
        >
          {roles.map((r) => <option key={r.name} value={r.name}>{r.name}</option>)}
          {!roles.some((r) => r.name === device.role) && <option value={device.role}>{device.role}</option>}
        </select>
        {device.active && (
          <button
            className={buttonCls}
            style={{ ...buttonStyle, color: confirm ? 'var(--color-error)' : buttonStyle.color }}
            onClick={() => { if (confirm) { onRevoke(); setConfirm(false); } else { setConfirm(true); } }}
            onBlur={() => setConfirm(false)}
          >
            <LogOut size={12} /> {confirm ? 'Confirm' : 'Log out'}
          </button>
        )}
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Role editor
// ---------------------------------------------------------------------------

export function RoleEditor({
  role,
  areas,
  onSave,
  onDelete,
}: {
  role: DeviceRole;
  areas: DeviceArea[];
  onSave: (r: { areas: string[]; capabilities: string[]; description: string }) => Promise<void>;
  onDelete?: () => Promise<void>;
}) {
  const readOnly = role.name === 'admin';
  const [selected, setSelected] = useState<string[]>(role.areas);
  const [caps, setCaps] = useState(role.capabilities.join(', '));
  const [description, setDescription] = useState(role.description);
  const [status, setStatus] = useState('');

  useEffect(() => {
    setSelected(role.areas);
    setCaps(role.capabilities.join(', '));
    setDescription(role.description);
  }, [role]);

  const toggle = (name: string) =>
    setSelected((cur) => (cur.includes(name) ? cur.filter((a) => a !== name) : [...cur, name]));

  const submit = async () => {
    setStatus('');
    try {
      await onSave({
        areas: selected,
        capabilities: caps.split(',').map((c) => c.trim()).filter(Boolean),
        description: description.trim(),
      });
      setStatus('Saved');
      setTimeout(() => setStatus(''), 1500);
    } catch (e) {
      setStatus(errMsg(e));
    }
  };

  return (
    <div className="py-3" style={{ borderBottom: '1px solid var(--color-border-subtle)' }}>
      <div className="text-sm font-medium" style={{ color: 'var(--color-text)' }}>
        {role.name} {role.builtin && <span className="text-xs font-normal" style={muted}>(built-in)</span>}
      </div>
      {readOnly ? (
        <div className="text-xs mt-1" style={muted}>Full access to every area and tool. Cannot be changed.</div>
      ) : (
        <>
          <div className="flex flex-wrap gap-x-4 gap-y-1 mt-2">
            {areas.map((a) => (
              <label key={a.name} className="text-xs flex items-center gap-1.5 cursor-pointer" title={a.description} style={{ color: 'var(--color-text-secondary)' }}>
                <input type="checkbox" checked={selected.includes(a.name) || selected.includes('*')} disabled={selected.includes('*')} onChange={() => toggle(a.name)} />
                {a.name}
              </label>
            ))}
          </div>
          <input
            aria-label={`Tool capabilities of ${role.name}`}
            value={caps}
            onChange={(e) => setCaps(e.target.value)}
            placeholder="Tool capabilities, e.g. memory:read, network:fetch@web_search"
            className={`${inputCls} w-full mt-2`}
            style={inputStyle}
          />
          <input
            aria-label={`Description of ${role.name}`}
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            placeholder="Description"
            className={`${inputCls} w-full mt-2`}
            style={inputStyle}
          />
          <div className="flex items-center gap-2 mt-2">
            <button className={buttonCls} style={buttonStyle} onClick={submit}><Check size={12} /> Save</button>
            {onDelete && !role.builtin && (
              <button className={buttonCls} style={buttonStyle} onClick={() => onDelete().catch((e) => setStatus(errMsg(e)))}>
                <Trash2 size={12} /> Delete
              </button>
            )}
            {status && <span className="text-xs" style={status === 'Saved' ? { color: 'var(--color-success)' } : { color: 'var(--color-error)' }}>{status}</span>}
          </div>
        </>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Admin view
// ---------------------------------------------------------------------------

function AdminDevices({ selfId, linkOrigin }: { selfId?: string; linkOrigin: string }) {
  const [devices, setDevices] = useState<PairedDevice[]>([]);
  const [roles, setRoles] = useState<DeviceRole[]>([]);
  const [areas, setAreas] = useState<DeviceArea[]>([]);
  const [error, setError] = useState('');
  const [name, setName] = useState('');
  const [role, setRole] = useState('guest');
  const [ttl, setTtl] = useState('1d');
  const [code, setCode] = useState<PairingCode | null>(null);
  const [newRole, setNewRole] = useState('');
  const [showRoles, setShowRoles] = useState(false);

  const reload = useCallback(async () => {
    try {
      const [d, r, a] = await Promise.all([listDevices(), listRoles(), listAreas()]);
      setDevices(d);
      setRoles(r);
      setAreas(a);
      setError('');
    } catch (e) {
      setError(errMsg(e));
    }
  }, []);

  useEffect(() => { void reload(); }, [reload]);

  const run = (fn: () => Promise<unknown>) => async () => {
    setError('');
    try { await fn(); await reload(); } catch (e) { setError(errMsg(e)); }
  };

  return (
    <div>
      <SubHeading>Add a device</SubHeading>
      <div className="flex flex-wrap items-center gap-2">
        <input aria-label="New device name" value={name} onChange={(e) => setName(e.target.value)} placeholder="Name, e.g. Anna's phone" className={`${inputCls} w-48`} style={inputStyle} />
        <select aria-label="Role for new device" value={role} onChange={(e) => setRole(e.target.value)} className={`${inputCls} cursor-pointer`} style={inputStyle}>
          {roles.map((r) => <option key={r.name} value={r.name}>{r.name}</option>)}
        </select>
        <select aria-label="Login duration" value={ttl} onChange={(e) => setTtl(e.target.value)} className={`${inputCls} cursor-pointer`} style={inputStyle}>
          {LOGIN_DURATIONS.map((d) => <option key={d.value} value={d.value}>{d.label}</option>)}
        </select>
        <button className={buttonCls} style={buttonStyle} onClick={run(async () => setCode(await createPairingCode(name, role, ttl)))}>
          <Plus size={12} /> Create code
        </button>
      </div>
      {code && <PairingCodeCard code={code} link={pairingLink(code.code, linkOrigin)} />}

      <SubHeading>Paired devices</SubHeading>
      {devices.length === 0 ? (
        <div className="text-xs" style={muted}>No paired devices yet.</div>
      ) : (
        devices.map((d) => (
          <DeviceRow
            key={d.id}
            device={d}
            roles={roles}
            isSelf={d.id === selfId}
            onRoleChange={(r) => void run(() => updateDevice(d.id, { role: r }))()}
            onRevoke={() => void run(() => revokeDevice(d.id))()}
          />
        ))
      )}

      <SubHeading>
        <button className="uppercase" style={{ ...muted, cursor: 'pointer' }} onClick={() => setShowRoles((v) => !v)}>
          Roles & permissions {showRoles ? '▾' : '▸'}
        </button>
      </SubHeading>
      {showRoles && (
        <div>
          {roles.map((r) => (
            <RoleEditor
              key={r.name}
              role={r}
              areas={areas}
              onSave={async (body) => { await saveRole(r.name, body); await reload(); }}
              onDelete={async () => { await deleteRole(r.name); await reload(); }}
            />
          ))}
          <div className="flex items-center gap-2 mt-3">
            <input aria-label="New role name" value={newRole} onChange={(e) => setNewRole(e.target.value.toLowerCase())} placeholder="new role, e.g. friend" className={`${inputCls} w-48`} style={inputStyle} />
            <button
              className={buttonCls}
              style={buttonStyle}
              disabled={!newRole.trim()}
              onClick={run(async () => { await saveRole(newRole.trim(), { areas: ['chat'], capabilities: [], description: '' }); setNewRole(''); })}
            >
              <Plus size={12} /> Add role
            </button>
          </div>
        </div>
      )}
      <ErrorText message={error} />
    </div>
  );
}

// ---------------------------------------------------------------------------
// Panel
// ---------------------------------------------------------------------------

export function DevicesPanel({
  apiKey,
  apiUrl,
  onTokenChange,
}: {
  apiKey: string;
  apiUrl: string;
  onTokenChange: (token: string) => void;
}) {
  const [state, setState] = useState<IdentityState>({ kind: 'loading' });
  const [code, setCode] = useState('');
  const [deviceName, setDeviceName] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    const fromUrl = takePairCodeFromUrl();
    if (fromUrl) setCode(fromUrl);
  }, []);

  const load = useCallback(async () => {
    try {
      setState({ kind: 'ready', identity: await getDeviceIdentity() });
    } catch (e) {
      if (e instanceof DevicesApiError && e.status === 401) setState({ kind: 'logged-out' });
      else setState({ kind: 'error', message: errMsg(e) });
    }
  }, []);

  useEffect(() => { void load(); }, [load, apiKey, apiUrl]);

  const pair = async () => {
    setBusy(true);
    setError('');
    try {
      const { token } = await redeemPairingCode(code, deviceName);
      setCode('');
      onTokenChange(token);
    } catch (e) {
      setError(errMsg(e));
    } finally {
      setBusy(false);
    }
  };

  const logout = async () => {
    setError('');
    try {
      await logoutThisDevice();
    } catch (e) {
      // Already revoked/expired server-side: forgetting the token is still right.
      if (!(e instanceof DevicesApiError && e.status === 401)) { setError(errMsg(e)); return; }
    }
    onTokenChange('');
  };

  const identity = state.kind === 'ready' ? state.identity : null;
  const isPairedDevice = !!identity?.authenticated && identity.device_id !== 'master-key';
  const authOff = !!identity && !identity.authenticated;
  // The link must point at the server's web UI. In the desktop app the page's
  // own origin (tauri://localhost) is useless to another device.
  const linkOrigin = apiUrl
    || (isTauri() ? getBase() : (typeof window !== 'undefined' ? window.location.origin : ''));

  return (
    <div>
      <div className="flex items-center justify-between gap-3 py-3" style={{ borderBottom: '1px solid var(--color-border-subtle)' }}>
        <DeviceIdentitySummary state={state} />
        {isPairedDevice && (
          <button className={buttonCls} style={buttonStyle} onClick={logout}>
            <LogOut size={12} /> Log out this device
          </button>
        )}
      </div>

      {!isPairedDevice && !authOff && identity?.device_id !== 'master-key' && (
        <div className="py-3">
          <div className="text-sm" style={{ color: 'var(--color-text)' }}>Pair this device</div>
          <div className="flex flex-wrap items-center gap-2 mt-2">
            <input aria-label="Pairing code" value={code} onChange={(e) => setCode(e.target.value.toUpperCase())} placeholder="ABCD-EFGH" className={`${inputCls} w-32 font-mono`} style={inputStyle} />
            <input aria-label="This device's name" value={deviceName} onChange={(e) => setDeviceName(e.target.value)} placeholder="Device name (optional)" className={`${inputCls} w-48`} style={inputStyle} />
            <button className={buttonCls} style={buttonStyle} disabled={busy || code.replace(/[^A-Z0-9]/gi, '').length < 8} onClick={pair}>
              <Smartphone size={12} /> Pair
            </button>
          </div>
        </div>
      )}
      <ErrorText message={error} />

      {identity?.is_admin && identity.authenticated && (
        <AdminDevices selfId={identity.device_id} linkOrigin={linkOrigin} />
      )}
    </div>
  );
}
