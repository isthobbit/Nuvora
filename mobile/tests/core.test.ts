import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { test } from 'node:test';
import {
  Api, CHUNK, OVERHEAD, OfflineError, RevokedError, decryptStream, encryptStream, leaseState, parsePairingUrl,
  type Cipher,
} from '../src/lib/core.ts';

const TOKEN = 'a'.repeat(43);

test('pairing links: only https with a pair token', () => {
  assert.deepEqual(parsePairingUrl(`https://Laptop.tail1.ts.net/#pair=${TOKEN}`), {
    server: 'https://laptop.tail1.ts.net',
    token: TOKEN,
  });
  for (const bad of [
    `http://laptop.ts.net/#pair=${TOKEN}`,
    `https://good.ts.net@evil.com/#pair=${TOKEN}`,
    `https://laptop.ts.net/x#pair=${TOKEN}`,
    `https://laptop.ts.net/?pair=${TOKEN}`,
    'https://laptop.ts.net/#pair=short',
    'hello',
  ]) assert.equal(parsePairingUrl(bad), null, bad);
});

test('offline lease', () => {
  const day = 86_400;
  const t = 1_800_000_000;
  assert.equal(leaseState(t, 30, t + 29 * day), 'valid');
  assert.equal(leaseState(t, 30, t + 31 * day), 'expired');
  assert.equal(leaseState(t, 30, t - 3600), 'valid');
  assert.equal(leaseState(t, 30, t - 5 * day), 'clock');
});

const reply = (status: number, body: unknown) => ({
  status,
  headers: new Headers(),
  arrayBuffer: async () => new TextEncoder().encode(JSON.stringify(body)).buffer,
});
const unlocked = (token: string) =>
  reply(200, { access_token: token, expires_at: Date.now() / 1000 + 3600, username: 'a', device_name: 'p', offline_days: 30 });

test('only an explicit answer from the server means wipe', async () => {
  const outcome = (r: () => any) => new Api('https://x', 's', async () => r()).unlock();
  await assert.rejects(outcome(() => reply(401, { detail: 'device_revoked' })), RevokedError);
  await assert.rejects(outcome(() => reply(401, { detail: 'device_unknown' })), RevokedError);
  for (const [status, detail] of [[401, 'Not signed in'], [403, 'device_revoked'], [429, 'slow down'], [404, 'x']] as const) {
    await assert.rejects(outcome(() => reply(status, { detail })), (e) => !(e instanceof RevokedError));
  }
  await assert.rejects(outcome(() => reply(502, {})), OfflineError);
  await assert.rejects(outcome(() => { throw new TypeError('network'); }), OfflineError);
});

test('parallel requests with an expired token renew it only once', async () => {
  let unlocks = 0;
  let live = '';
  const api = new Api('https://x', 's', async (url, init) => {
    if (url.endsWith('/unlock')) {
      live = `t${++unlocks}`;
      return unlocked(live);
    }
    return init.headers.Authorization === `Bearer ${live}` ? reply(200, []) : reply(401, { detail: 'Session expired' });
  });
  await api.roots();
  live = 'expired-on-server';
  await Promise.all([api.roots(), api.roots(), api.roots()]);
  assert.equal(unlocks, 2);
});

test('a closed client cannot sign in again', async () => {
  const api = new Api('https://x', 's', async () => unlocked('t'));
  await api.unlock();
  api.close();
  assert.deepEqual(api.headers(), {});
  await assert.rejects(api.roots(), /Locked/);
});

// Same primitive and record layout as expo-crypto on the phone.
async function testCipher(): Promise<Cipher> {
  const key = await webcrypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  return {
    async seal(plain, additionalData) {
      const iv = webcrypto.getRandomValues(new Uint8Array(12));
      const ct = await webcrypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData }, key, plain);
      return Uint8Array.from(Buffer.concat([iv, new Uint8Array(ct)]));
    },
    async open(rec, additionalData) {
      return new Uint8Array(
        await webcrypto.subtle.decrypt({ name: 'AES-GCM', iv: rec.subarray(0, 12), additionalData }, key, rec.subarray(12)),
      );
    },
  };
}

async function encrypt(c: Cipher, id: string, data: Uint8Array) {
  const out: Uint8Array[] = [];
  await encryptStream(c, id, data.length, async (s, n) => data.subarray(s, s + n), async (r) => void out.push(r));
  return out;
}

async function decrypt(c: Cipher, id: string, size: number, records: Uint8Array[]) {
  const all = Buffer.concat(records);
  let pos = 0;
  const out: Uint8Array[] = [];
  await decryptStream(c, id, size, async (n) => new Uint8Array(all.subarray(pos, (pos += n))), async (p) => void out.push(p));
  return Buffer.concat(out);
}

test('encrypted files: round trip at the size boundaries', async () => {
  const c = await testCipher();
  for (const size of [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 2 * CHUNK + 5]) {
    const data = new Uint8Array(size).map((_, i) => i % 251);
    const recs = await encrypt(c, 'f', data);
    assert.equal(Buffer.concat(recs).length, size + recs.length * OVERHEAD);
    assert.ok((await decrypt(c, 'f', size, recs)).equals(Buffer.from(data)), `size ${size}`);
  }
});

test('encrypted files: tampering is detected', async () => {
  const c = await testCipher();
  const size = 2 * CHUNK;
  const [a, b] = await encrypt(c, 'f', new Uint8Array(size));
  await assert.rejects(decrypt(c, 'f', size, [b, a]), undefined, 'reordered');
  await assert.rejects(decrypt(c, 'other', size, [a, b]), undefined, 'another file');
  await assert.rejects(decrypt(c, 'f', CHUNK, [a]), undefined, 'truncated');
  await assert.rejects(decrypt(c, 'f', size, [a]), /damaged/);
  const flipped = Uint8Array.from(a);
  flipped[100] ^= 1;
  await assert.rejects(decrypt(c, 'f', size, [flipped, b]), undefined, 'bit flip');
});
