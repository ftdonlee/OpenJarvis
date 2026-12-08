import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';
import { DeviceIdentitySummary, DeviceRow, PairingCodeCard, RoleEditor } from './DevicesPanel';

const now = Date.now() / 1000;

describe('DevicesPanel pieces', () => {
  it('explains each identity state', () => {
    expect(renderToStaticMarkup(<DeviceIdentitySummary state={{ kind: 'logged-out' }} />)).toContain('Not logged in');
    expect(
      renderToStaticMarkup(<DeviceIdentitySummary state={{ kind: 'ready', identity: { authenticated: false, role: 'admin' } }} />),
    ).toContain('jarvis auth create-key');
    expect(
      renderToStaticMarkup(
        <DeviceIdentitySummary state={{ kind: 'ready', identity: { authenticated: true, device_id: 'master-key', role: 'admin', is_admin: true } }} />,
      ),
    ).toContain('Master API key');
    const guest = renderToStaticMarkup(
      <DeviceIdentitySummary
        state={{
          kind: 'ready',
          identity: {
            authenticated: true, device_id: 'd1', name: 'Anna', role: 'guest', areas: ['chat'],
            device: { id: 'd1', name: 'Anna', role: 'guest', created_at: now, expires_at: now + 7200, last_seen: null, revoked: false, active: true },
          },
        }}
      />,
    );
    expect(guest).toContain('Anna · role &quot;guest&quot;');
    expect(guest).toContain('Access: chat');
    expect(guest).toContain('in 2 h');
  });

  it('shows the pairing code, link and login lifetime', () => {
    const html = renderToStaticMarkup(
      <PairingCodeCard
        code={{ code: 'ABCD-EFGH', name: 'Phone', role: 'guest', expires_at: now + 600, token_ttl_seconds: 86400 }}
        link="https://j.example/settings?pair=ABCD-EFGH"
      />,
    );
    expect(html).toContain('ABCD-EFGH');
    expect(html).toContain('1 day');
    expect(html).toContain('https://j.example/settings?pair=ABCD-EFGH');
  });

  it('marks revoked devices and disables their role select', () => {
    const html = renderToStaticMarkup(
      <DeviceRow
        device={{ id: 'd1', name: 'Old', role: 'guest', created_at: now, expires_at: null, last_seen: null, revoked: true, active: false }}
        roles={[{ name: 'guest', areas: ['chat'], capabilities: [], description: '', builtin: true }]}
        isSelf={false}
        onRoleChange={vi.fn()}
        onRevoke={vi.fn()}
      />,
    );
    expect(html).toContain('revoked');
    expect(html).toContain('disabled');
    expect(html).not.toContain('Log out');
  });

  it('keeps the admin role read-only', () => {
    const html = renderToStaticMarkup(
      <RoleEditor
        role={{ name: 'admin', areas: ['*'], capabilities: ['*'], description: '', builtin: true }}
        areas={[{ name: 'chat', description: '' }]}
        onSave={vi.fn()}
      />,
    );
    expect(html).toContain('Cannot be changed');
    expect(html).not.toContain('Save');
  });
});
