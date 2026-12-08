import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const fetchMock = vi.fn<typeof fetch>();

class MemoryStorage {
  private store = new Map<string, string>();
  getItem(k: string) { return this.store.has(k) ? (this.store.get(k) as string) : null; }
  setItem(k: string, v: string) { this.store.set(k, String(v)); }
  removeItem(k: string) { this.store.delete(k); }
  clear() { this.store.clear(); }
}

beforeEach(() => {
  vi.resetModules();
  vi.stubEnv('VITE_SUPABASE_ANON_KEY', 'test-anon-key');
  fetchMock.mockReset();
  globalThis.fetch = fetchMock;
  (globalThis as unknown as { localStorage: MemoryStorage }).localStorage = new MemoryStorage();
  localStorage.setItem('openjarvis-settings', JSON.stringify({ apiUrl: 'https://jarvis.example', apiKey: 'oj_dev_abc.secret' }));
});

afterEach(() => {
  vi.unstubAllEnvs();
  (globalThis as unknown as { localStorage?: MemoryStorage }).localStorage = undefined;
});

const ok = (body: unknown) => new Response(JSON.stringify(body), { status: 200 });

describe('devices api', () => {
  it('redeems a pairing code with JSON body on the configured server', async () => {
    const api = await import('./devices-api');
    fetchMock.mockResolvedValue(ok({ token: 'oj_dev_new.s', device: { id: 'new' } }));
    const res = await api.redeemPairingCode(' ABCD-EFGH ', ' Laptop ');
    expect(res.token).toBe('oj_dev_new.s');
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe('https://jarvis.example/v1/devices/pair');
    expect(init?.method).toBe('POST');
    expect(JSON.parse(String(init?.body))).toEqual({ code: 'ABCD-EFGH', name: 'Laptop' });
    expect((init?.headers as Record<string, string>)['Content-Type']).toBe('application/json');
  });

  it('sends the device token and surfaces server detail with status', async () => {
    const api = await import('./devices-api');
    fetchMock.mockResolvedValue(new Response(JSON.stringify({ detail: 'no access to system' }), { status: 403 }));
    const err = await api.listDevices().catch((e) => e);
    expect(err).toBeInstanceOf(api.DevicesApiError);
    expect(err.status).toBe(403);
    expect(err.message).toBe('no access to system');
    const [, init] = fetchMock.mock.calls[0];
    expect((init?.headers as Record<string, string>).Authorization).toBe('Bearer oj_dev_abc.secret');
  });

  it('encodes ids and omits an empty ttl', async () => {
    const api = await import('./devices-api');
    fetchMock.mockResolvedValue(ok({ code: 'X' }));
    await api.createPairingCode('Phone', 'guest', '');
    expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body))).toEqual({ name: 'Phone', role: 'guest' });
    fetchMock.mockResolvedValue(ok({}));
    await api.revokeDevice('a/b');
    expect(fetchMock.mock.calls[1][0]).toBe('https://jarvis.example/v1/devices/a%2Fb');
    expect(fetchMock.mock.calls[1][1]?.method).toBe('DELETE');
  });

  it('builds pairing links and formats expiry', async () => {
    const api = await import('./devices-api');
    expect(api.pairingLink('ABCD-EFGH', 'https://j.example/')).toBe('https://j.example/settings?pair=ABCD-EFGH');
    expect(api.formatExpiry(null)).toBe('never');
    expect(api.formatExpiry(100, 200)).toBe('expired');
    expect(api.formatExpiry(1000 + 1800, 1000)).toBe('in 30 min');
    expect(api.formatExpiry(1000 + 7200, 1000)).toBe('in 2 h');
    expect(api.formatExpiry(1000 + 86400 * 7, 1000)).toBe('in 7 days');
  });
});
