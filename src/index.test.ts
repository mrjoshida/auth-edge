import { describe, it, expect } from 'vitest';
import {
  signJWT,
  verifyJWT,
  verifyMemberJWT,
  verifyGuestJWT,
  hasAudience,
  parseCookies,
  getCookie,
  extractAuthToken,
  resolveTrustedReturnTo,
} from './index';

const SECRET = 'unit-test-high-entropy-hmac-secret-256bits';

function encodeB64Url(obj: unknown): string {
  return Buffer.from(JSON.stringify(obj))
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
}

describe('@mrjoshida/auth-edge', () => {
  it('signs and verifies UTF-8/emoji payloads faithfully', async () => {
    const now = Math.floor(Date.now() / 1000);
    const token = await signJWT(
      {
        iss: 'idp',
        aud: 'app-user',
        email: 'artist@example.com',
        name: 'Łukasz 🎛️ José',
        exp: now + 3600,
      },
      SECRET
    );

    const payload = await verifyJWT(token, SECRET);
    expect(payload?.email).toBe('artist@example.com');
    expect(payload?.name).toBe('Łukasz 🎛️ José');
  });

  it('rejects invalid secrets, malformed/CRLF/alg:none tokens, invalid exp, and future nbf', async () => {
    await expect(signJWT({ exp: 9999999999 }, '')).rejects.toThrow();
    await expect(signJWT({ exp: 9999999999 }, '   ')).rejects.toThrow();

    const now = Math.floor(Date.now() / 1000);
    const valid = await signJWT({ email: 'a@example.com', exp: now + 600 }, SECRET);

    expect(await verifyJWT(null, SECRET)).toBeNull();
    expect(await verifyJWT(valid, '')).toBeNull();
    expect(await verifyJWT(`${valid}\r\nSet-Cookie: evil=1`, SECRET)).toBeNull();
    expect(await verifyJWT(` ${valid}`, SECRET)).toBeNull();

    const algNone = `${encodeB64Url({ alg: 'none', typ: 'JWT' })}.${encodeB64Url({ email: 'a@example.com', exp: now + 600 })}.`;
    expect(await verifyJWT(algNone, SECRET)).toBeNull();

    const missingExp = await signJWT({ email: 'a@example.com' }, SECRET);
    expect(await verifyJWT(missingExp, SECRET)).toBeNull();

    const nanExp = await signJWT({ email: 'a@example.com', exp: 'never' }, SECRET);
    expect(await verifyJWT(nanExp, SECRET)).toBeNull();

    const expired = await signJWT({ email: 'a@example.com', exp: 1000 }, SECRET);
    expect(await verifyJWT(expired, SECRET, { nowSeconds: 1005 })).toBeNull();
    expect(await verifyJWT(expired, SECRET, { nowSeconds: 1005, leewaySeconds: 60 })).not.toBeNull();

    const futureNbf = await signJWT({ email: 'a@example.com', nbf: 2000, exp: 3000 }, SECRET);
    expect(await verifyJWT(futureNbf, SECRET, { nowSeconds: 1900 })).toBeNull();
    expect(await verifyJWT(futureNbf, SECRET, { nowSeconds: 1950, leewaySeconds: 60 })).not.toBeNull();
    expect(await verifyJWT(futureNbf, SECRET, { nowSeconds: 2000 })).not.toBeNull();

    const badNbf = await signJWT({ email: 'a@example.com', nbf: 'later', exp: 3000 }, SECRET);
    expect(await verifyJWT(badNbf, SECRET, { nowSeconds: 2000 })).toBeNull();
  });

  it('strips prototype-colliding keys from parsed JWT payloads', async () => {
    const header = encodeB64Url({ alg: 'HS256', typ: 'JWT' });
    const rawPayload = '{"email":"u@example.com","exp":9999999999,"__proto__":{"polluted":true}}';
    const payloadB64 = Buffer.from(rawPayload).toString('base64url');
    const tempSig = (await signJWT({ email: 'tmp', exp: 1 }, SECRET)).split('.')[2];
    expect(tempSig.length).toBeGreaterThan(0);

    // Sign exact raw JSON containing __proto__
    const key = await crypto.subtle.importKey(
      'raw',
      new TextEncoder().encode(SECRET),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign']
    );
    const sigBuf = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(`${header}.${payloadB64}`));
    const sigB64 = Buffer.from(sigBuf).toString('base64url');
    const token = `${header}.${payloadB64}.${sigB64}`;

    const verified = await verifyJWT(token, SECRET);
    expect(verified?.email).toBe('u@example.com');
    expect(Object.prototype.hasOwnProperty.call(verified, '__proto__')).toBe(false);
  });

  it('supports optional padded secret compatibility only when explicitly enabled', async () => {
    const shortSecret = 'short-secret';
    const paddedToken = await signJWT({ email: 'sso@example.com', exp: 2000 }, shortSecret.padEnd(32, '0'));

    expect(await verifyJWT(paddedToken, shortSecret, { nowSeconds: 1500 })).toBeNull();
    expect(
      await verifyJWT(paddedToken, shortSecret, { nowSeconds: 1500, allowPaddedSecret: true })
    ).not.toBeNull();
  });

  it('enforces member JWT claim boundaries including requireAudience, scalar/array aud, guest/sso, iss, and email', async () => {
    const exp = Math.floor(Date.now() / 1000) + 3600;
    const opts = {
      allowedIssuers: ['idp'],
      allowedAudiences: ['app-user'],
      forbiddenAudiences: ['chat-service', 'viewer-pass'],
    };

    const valid = await signJWT({ iss: 'idp', aud: 'app-user', email: 'u@example.com', exp }, SECRET);
    expect((await verifyMemberJWT(valid, SECRET, opts))?.email).toBe('u@example.com');

    const guest = await signJWT({ type: 'guest', email: 'u@example.com', exp }, SECRET);
    expect(await verifyMemberJWT(guest, SECRET, opts)).toBeNull();

    const forbiddenScalar = await signJWT({ aud: 'chat-service', email: 'u@example.com', exp }, SECRET);
    expect(await verifyMemberJWT(forbiddenScalar, SECRET, opts)).toBeNull();

    const forbiddenArray = await signJWT({ aud: ['app-user', 'chat-service'], email: 'u@example.com', exp }, SECRET);
    expect(await verifyMemberJWT(forbiddenArray, SECRET, opts)).toBeNull();
    expect(hasAudience({ aud: ['app-user', 'chat-service'] }, 'chat-service')).toBe(true);

    const ssoToken = await signJWT({ sso: true, email: 'u@example.com', exp }, SECRET);
    expect(await verifyMemberJWT(ssoToken, SECRET, opts)).toBeNull();
    expect(await verifyMemberJWT(ssoToken, SECRET, { ...opts, allowSso: true })).not.toBeNull();

    const wrongIssuer = await signJWT({ iss: 'evil', aud: 'app-user', email: 'u@example.com', exp }, SECRET);
    expect(await verifyMemberJWT(wrongIssuer, SECRET, opts)).toBeNull();

    const noEmail = await signJWT({ iss: 'idp', aud: 'app-user', sub: 'user-1', exp }, SECRET);
    expect(await verifyMemberJWT(noEmail, SECRET, opts)).toBeNull();
    expect(await verifyMemberJWT(noEmail, SECRET, { ...opts, requireEmail: false })).not.toBeNull();

    // requireAudience rejects undefined, [], "", and blank-string audiences even without allowedAudiences
    for (const emptyAud of [undefined, [], ['   '], '', '   ', null]) {
      const tok = await signJWT(
        emptyAud === undefined ? { email: 'u@example.com', exp } : { aud: emptyAud, email: 'u@example.com', exp },
        SECRET
      );
      expect(await verifyMemberJWT(tok, SECRET, { requireAudience: true })).toBeNull();
    }
  });

  it('enforces guest JWT scope, requireAudience, and safe option validation', async () => {
    const exp = Math.floor(Date.now() / 1000) + 3600;
    const guest = await signJWT({ type: 'guest', aud: 'viewer-pass', scopeId: 'Room_01', exp }, SECRET);
    const guestNoAud = await signJWT({ type: 'guest', scopeId: 'Room_01', exp }, SECRET);

    expect(
      await verifyGuestJWT(guest, SECRET, {
        forbiddenAudiences: ['chat-service'],
        allowedAudiences: ['viewer-pass'],
        requireAudience: true,
        requiredScopeClaim: { key: 'scopeId', value: 'room_01', caseInsensitive: true },
      })
    ).not.toBeNull();

    expect(
      await verifyGuestJWT(guestNoAud, SECRET, {
        allowedAudiences: ['viewer-pass'],
        requireAudience: true,
      })
    ).toBeNull();

    expect(
      await verifyGuestJWT(guest, SECRET, {
        requiredScopeClaim: { key: 'scopeId', value: undefined as unknown as string },
      })
    ).toBeNull();

    const forbiddenGuest = await signJWT({ type: 'guest', aud: ['chat-service'], scopeId: 'room_01', exp }, SECRET);
    expect(await verifyGuestJWT(forbiddenGuest, SECRET, { forbiddenAudiences: ['chat-service'] })).toBeNull();
  });

  it('parses cookies safely and extracts bearer tokens case-insensitively', () => {
    const req = new Request('https://app.example.com/api/me', {
      headers: {
        Cookie: 'foo=bar=baz; __proto__=evil; constructor=bad; auth_jwt=cookie%2Djwt; empty=',
        Authorization: 'bearer   header-jwt  ',
      },
    });

    const parsed = parseCookies(req.headers.get('Cookie'));
    expect(parsed).toEqual({
      foo: 'bar=baz',
      auth_jwt: 'cookie%2Djwt',
      empty: '',
    });
    expect(Object.prototype.hasOwnProperty.call(parsed, '__proto__')).toBe(false);
    expect(Object.prototype.hasOwnProperty.call(parsed, 'constructor')).toBe(false);
    expect(getCookie(req, 'auth_jwt')).toBe('cookie-jwt');
    expect(getCookie(req, '__proto__')).toBeNull();
    expect(extractAuthToken(req)).toBe('cookie-jwt');
    expect(extractAuthToken(req, { preferHeader: true })).toBe('header-jwt');
  });

  it('validates returnTo URLs against host allowlists and blocks open-redirect tricks', () => {
    const allowed = ['example.com', '*.example.com'];
    const base = 'https://auth.example.com';

    expect(resolveTrustedReturnTo('https://studio.example.com/home', null, allowed, { baseOrigin: base })).toBe(
      'https://studio.example.com/home'
    );
    expect(resolveTrustedReturnTo('/dashboard', null, allowed, { baseOrigin: base })).toBe(
      'https://auth.example.com/dashboard'
    );
    expect(resolveTrustedReturnTo('https://evil.com', null, allowed, { baseOrigin: base })).toBeNull();
    expect(resolveTrustedReturnTo('https://example.com.evil.com', null, allowed, { baseOrigin: base })).toBeNull();
    expect(resolveTrustedReturnTo('https://user@studio.example.com/', null, allowed, { baseOrigin: base })).toBeNull();
    expect(resolveTrustedReturnTo('https://evil.com\\@example.com/', null, allowed, { baseOrigin: base })).toBeNull();
    expect(resolveTrustedReturnTo('//evil.com/phish', null, allowed, { baseOrigin: base })).toBeNull();
    expect(resolveTrustedReturnTo('javascript:alert(1)', 'https://example.com/', allowed, { baseOrigin: base })).toBe(
      'https://example.com/'
    );
    expect(resolveTrustedReturnTo('http://studio.example.com', null, allowed, { baseOrigin: base })).toBeNull();
    expect(
      resolveTrustedReturnTo('http://localhost:5173/cb', null, [...allowed, 'localhost'], {
        baseOrigin: base,
        allowHttpLocalhost: true,
      })
    ).toBe('http://localhost:5173/cb');
  });
});
