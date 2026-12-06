const BASE64URL_JWT_RE = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;
// eslint-disable-next-line no-control-regex
const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f]/;
const POISONOUS_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export interface JWTPayload extends Record<string, unknown> {
  iss?: string;
  aud?: string | string[];
  sub?: string;
  email?: string;
  type?: string;
  sso?: boolean;
  iat?: number;
  nbf?: number;
  exp?: number;
}

export interface VerifyJWTOptions {
  /** Clock-skew tolerance in seconds. Defaults to 0. */
  leewaySeconds?: number;
  /** Legacy fallback for secrets shorter than 32 chars padded with '0'. Defaults to false. */
  allowPaddedSecret?: boolean;
  /** Override current timestamp (epoch seconds) for deterministic testing. */
  nowSeconds?: number;
}

export interface AudiencePolicyOptions {
  allowedAudiences?: readonly string[];
  forbiddenAudiences?: readonly string[];
  /** Reject tokens missing a valid non-empty `aud` claim. Defaults to false (validates `aud` if present). */
  requireAudience?: boolean;
}

export interface VerifyMemberJWTOptions extends VerifyJWTOptions, AudiencePolicyOptions {
  allowedIssuers?: readonly string[];
  /** Reject tokens missing `iss`. Defaults to false (validates `iss` if present). */
  requireIssuer?: boolean;
  /** Require a non-empty string `email` claim. Defaults to true. */
  requireEmail?: boolean;
  /** Allow short-lived SSO handoff tokens (`sso: true`). Defaults to false. */
  allowSso?: boolean;
}

export interface VerifyGuestJWTOptions extends VerifyJWTOptions, AudiencePolicyOptions {
  requiredScopeClaim?: {
    key: string;
    value: string;
    caseInsensitive?: boolean;
  };
}

export interface ExtractAuthTokenOptions {
  cookieName?: string;
  preferHeader?: boolean;
}

export interface ResolveReturnToOptions {
  baseOrigin?: string;
  /** Allow `http:` for any host in `allowedHosts` (useful in local development). Defaults to false. */
  allowHttp?: boolean;
  /** Allow `http:` specifically for `localhost` / `127.0.0.1` when also listed in `allowedHosts`. Defaults to false. */
  allowHttpLocalhost?: boolean;
}

function encodeBase64Url(input: string | ArrayBuffer | Uint8Array): string {
  const bytes = typeof input === 'string' ? new TextEncoder().encode(input) : new Uint8Array(input);
  const CHUNK_SIZE = 4096;
  const chunks: string[] = [];
  for (let i = 0; i < bytes.length; i += CHUNK_SIZE) {
    chunks.push(String.fromCharCode(...bytes.subarray(i, i + CHUNK_SIZE)));
  }
  return btoa(chunks.join('')).replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_');
}

function base64UrlToBytes(base64url: string): Uint8Array<ArrayBuffer> {
  const base64 = base64url
    .replace(/-/g, '+')
    .replace(/_/g, '/')
    .padEnd(base64url.length + ((4 - (base64url.length % 4)) % 4), '=');
  const binary = atob(base64);
  const buffer = new ArrayBuffer(binary.length);
  const bytes = new Uint8Array(buffer);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function sanitizeObject(raw: Record<string, unknown>): Record<string, unknown> {
  const clean: Record<string, unknown> = {};
  for (const key of Object.keys(raw)) {
    if (!POISONOUS_KEYS.has(key)) {
      clean[key] = raw[key];
    }
  }
  return clean;
}

async function importHmacKey(secret: string, usage: 'sign' | 'verify'): Promise<CryptoKey> {
  const secretBytes = new TextEncoder().encode(secret);
  return crypto.subtle.importKey(
    'raw',
    secretBytes,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    [usage]
  );
}

function isNonEmptyAudienceClaim(aud: unknown): boolean {
  if (typeof aud === 'string') return aud.trim().length > 0;
  if (Array.isArray(aud) && aud.length > 0) {
    return aud.every((entry) => typeof entry === 'string' && entry.trim().length > 0);
  }
  return false;
}

function audiencesMatchAllowlist(aud: unknown, allowed: readonly string[]): boolean {
  if (typeof aud === 'string') return allowed.includes(aud);
  if (Array.isArray(aud) && aud.length > 0) {
    return aud.every((entry) => typeof entry === 'string' && allowed.includes(entry));
  }
  return false;
}

function passesAudiencePolicy(payload: JWTPayload, policy: AudiencePolicyOptions): boolean {
  if (policy.forbiddenAudiences) {
    for (const forbidden of policy.forbiddenAudiences) {
      if (hasAudience(payload, forbidden)) return false;
    }
  }
  if (policy.requireAudience && !isNonEmptyAudienceClaim(payload.aud)) {
    return false;
  }
  if (policy.allowedAudiences && payload.aud !== undefined) {
    if (!audiencesMatchAllowlist(payload.aud, policy.allowedAudiences)) {
      return false;
    }
  }
  return true;
}

/**
 * Checks whether a JWT payload carries a specific audience (supports RFC 7519 string or string[]).
 */
export function hasAudience(
  payload: Record<string, unknown> | null | undefined,
  targetAud: string
): boolean {
  if (!payload || typeof payload !== 'object') return false;
  const aud = payload.aud;
  if (typeof aud === 'string') return aud === targetAud;
  if (Array.isArray(aud)) return aud.includes(targetAud);
  return false;
}

/**
 * Signs a JSON payload using HS256 (HMAC-SHA256) with Web Crypto.
 */
export async function signJWT(
  payload: Record<string, unknown>,
  secret: string
): Promise<string> {
  if (typeof secret !== 'string' || secret.trim().length === 0) {
    throw new Error('JWT secret must be a non-empty string');
  }
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    throw new Error('JWT payload must be a plain object');
  }

  const header = { alg: 'HS256', typ: 'JWT' };
  const encodedHeader = encodeBase64Url(JSON.stringify(header));
  const encodedPayload = encodeBase64Url(JSON.stringify(payload));
  const signingInput = `${encodedHeader}.${encodedPayload}`;

  const key = await importHmacKey(secret, 'sign');
  const signature = await crypto.subtle.sign(
    'HMAC',
    key,
    new TextEncoder().encode(signingInput)
  );

  return `${signingInput}.${encodeBase64Url(signature)}`;
}

/**
 * Verifies an HS256 JWT signature, mandatory finite `exp`, and optional finite `nbf` claims.
 * Fails closed on malformed tokens, wrong algorithm, whitespace/CRLF injection, invalid signatures, or out-of-window tokens.
 */
export async function verifyJWT<T extends Record<string, unknown> = JWTPayload>(
  token: string | null | undefined,
  secret: string | null | undefined,
  options: VerifyJWTOptions = {}
): Promise<T | null> {
  try {
    if (typeof token !== 'string' || typeof secret !== 'string' || secret.trim().length === 0) {
      return null;
    }
    if (!BASE64URL_JWT_RE.test(token)) {
      return null;
    }

    const [headerB64, payloadB64, signatureB64] = token.split('.');

    const headerRaw = new TextDecoder().decode(base64UrlToBytes(headerB64));
    const header = JSON.parse(headerRaw) as { alg?: unknown };
    if (!header || typeof header !== 'object' || Array.isArray(header) || header.alg !== 'HS256') {
      return null;
    }

    const encoder = new TextEncoder();
    const signingData = encoder.encode(`${headerB64}.${payloadB64}`);
    const signatureBytes = base64UrlToBytes(signatureB64);

    const primaryKey = await importHmacKey(secret, 'verify');
    let isValid = await crypto.subtle.verify('HMAC', primaryKey, signatureBytes, signingData);

    if (!isValid && options.allowPaddedSecret && secret.length < 32) {
      const paddedKey = await importHmacKey(secret.padEnd(32, '0'), 'verify');
      isValid = await crypto.subtle.verify('HMAC', paddedKey, signatureBytes, signingData);
    }

    if (!isValid) {
      return null;
    }

    const payloadRaw = new TextDecoder().decode(base64UrlToBytes(payloadB64));
    const parsedPayload = JSON.parse(payloadRaw) as unknown;
    if (!parsedPayload || typeof parsedPayload !== 'object' || Array.isArray(parsedPayload)) {
      return null;
    }

    const payload = sanitizeObject(parsedPayload as Record<string, unknown>) as T & {
      exp?: unknown;
      nbf?: unknown;
    };

    if (!Number.isFinite(payload.exp)) {
      return null;
    }

    const leewaySeconds =
      typeof options.leewaySeconds === 'number' && Number.isFinite(options.leewaySeconds) && options.leewaySeconds >= 0
        ? options.leewaySeconds
        : 0;
    const nowSeconds =
      typeof options.nowSeconds === 'number' && Number.isFinite(options.nowSeconds)
        ? options.nowSeconds
        : Date.now() / 1000;

    if (nowSeconds >= (payload.exp as number) + leewaySeconds) {
      return null;
    }

    if (payload.nbf !== undefined) {
      if (!Number.isFinite(payload.nbf)) {
        return null;
      }
      if (nowSeconds + leewaySeconds < (payload.nbf as number)) {
        return null;
      }
    }

    return payload;
  } catch {
    return null;
  }
}

/**
 * Verifies an authenticated member JWT with strict cross-service claim boundary checks.
 */
export async function verifyMemberJWT<T extends Record<string, unknown> = JWTPayload>(
  token: string | null | undefined,
  secret: string | null | undefined,
  options: VerifyMemberJWTOptions = {}
): Promise<T | null> {
  const payload = await verifyJWT<T & JWTPayload>(token, secret, options);
  if (!payload) return null;

  if (payload.type === 'guest') return null;
  if (payload.sso === true && options.allowSso !== true) return null;

  if (!passesAudiencePolicy(payload, options)) {
    return null;
  }

  if (options.requireIssuer && (typeof payload.iss !== 'string' || !payload.iss.trim())) {
    return null;
  }
  if (options.allowedIssuers && payload.iss !== undefined) {
    if (typeof payload.iss !== 'string' || !options.allowedIssuers.includes(payload.iss)) {
      return null;
    }
  }

  if (options.requireEmail !== false) {
    if (typeof payload.email !== 'string' || !payload.email.trim()) {
      return null;
    }
  }

  return payload;
}

/**
 * Verifies a guest-scoped JWT (requires `type === 'guest'`), rejecting forbidden audiences and optional scope mismatches.
 */
export async function verifyGuestJWT<T extends Record<string, unknown> = JWTPayload>(
  token: string | null | undefined,
  secret: string | null | undefined,
  options: VerifyGuestJWTOptions = {}
): Promise<T | null> {
  const payload = await verifyJWT<T & JWTPayload>(token, secret, options);
  if (!payload) return null;

  if (payload.type !== 'guest') return null;

  if (!passesAudiencePolicy(payload, options)) {
    return null;
  }

  if (options.requiredScopeClaim) {
    const { key, value, caseInsensitive } = options.requiredScopeClaim;
    if (typeof key !== 'string' || !key.trim() || typeof value !== 'string' || !value.trim()) {
      return null;
    }
    const rawClaim = payload[key];
    if (typeof rawClaim !== 'string' || !rawClaim.trim()) return null;
    if (caseInsensitive) {
      if (rawClaim.trim().toLowerCase() !== value.trim().toLowerCase()) {
        return null;
      }
    } else if (rawClaim.trim() !== value.trim()) {
      return null;
    }
  }

  return payload;
}

/**
 * Parses an HTTP `Cookie` header into a plain key/value object without mutating values containing `=`
 * and skipping prototype-colliding keys.
 */
export function parseCookies(cookieHeader: string | null | undefined): Record<string, string> {
  const cookies: Record<string, string> = {};
  if (!cookieHeader || typeof cookieHeader !== 'string') return cookies;

  for (const part of cookieHeader.split(';')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const eqIndex = trimmed.indexOf('=');
    if (eqIndex <= 0) continue;
    const key = trimmed.slice(0, eqIndex).trim();
    if (!key || POISONOUS_KEYS.has(key)) continue;
    cookies[key] = trimmed.slice(eqIndex + 1).trim();
  }
  return cookies;
}

/**
 * Reads a named cookie from an HTTP `Request`, safely URI-decoding values containing `%`.
 */
export function getCookie(request: Request, name: string): string | null {
  if (!name || POISONOUS_KEYS.has(name)) return null;
  const cookies = parseCookies(request.headers.get('Cookie'));
  if (!Object.prototype.hasOwnProperty.call(cookies, name)) return null;
  const value = cookies[name];
  if (!value.includes('%')) return value;
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

/**
 * Extracts a JWT from either the named cookie (default `'auth_jwt'`) or `Authorization: Bearer <token>` (case-insensitive scheme).
 */
export function extractAuthToken(
  request: Request,
  options: ExtractAuthTokenOptions = {}
): string | null {
  const cookieName = options.cookieName || 'auth_jwt';
  const readBearer = (): string | null => {
    const header = request.headers.get('Authorization');
    if (!header) return null;
    const match = /^bearer\s+(.+)$/i.exec(header.trim());
    return match && match[1].trim() ? match[1].trim() : null;
  };
  const readCookie = (): string | null => {
    const val = getCookie(request, cookieName);
    return val ? val.trim() || null : null;
  };

  if (options.preferHeader) {
    return readBearer() ?? readCookie();
  }
  return readCookie() ?? readBearer();
}

function hostnameMatchesAllowed(hostname: string, allowedHosts: readonly string[]): boolean {
  const host = hostname.toLowerCase();
  for (const rawPattern of allowedHosts) {
    const pattern = rawPattern.trim().toLowerCase();
    if (!pattern) continue;
    if (pattern.startsWith('*.')) {
      const base = pattern.slice(2);
      if (base && host.endsWith(`.${base}`) && host.length > base.length + 1) {
        return true;
      }
    } else if (host === pattern) {
      return true;
    }
  }
  return false;
}

/**
 * Validates an untrusted redirect/returnTo URL against explicit schemes and allowed host patterns.
 * Returns `fallback` if invalid, containing credentials/backslashes/control chars, or off-origin.
 */
export function resolveTrustedReturnTo<F extends string | null = string>(
  raw: string | null | undefined,
  fallback: F,
  allowedHosts: readonly string[],
  options: ResolveReturnToOptions = {}
): string | F {
  if (typeof raw !== 'string') return fallback;
  const trimmed = raw.trim();
  if (!trimmed || CONTROL_CHARS_RE.test(trimmed) || trimmed.includes('\\') || trimmed.startsWith('//')) {
    return fallback;
  }

  try {
    const urlObj = options.baseOrigin ? new URL(trimmed, options.baseOrigin) : new URL(trimmed);
    if (urlObj.username || urlObj.password) {
      return fallback;
    }

    const hostname = urlObj.hostname.toLowerCase();
    const isLoopback = hostname === 'localhost' || hostname === '127.0.0.1';
    const protocolAllowed =
      urlObj.protocol === 'https:' ||
      (urlObj.protocol === 'http:' &&
        (options.allowHttp === true || (options.allowHttpLocalhost === true && isLoopback)));

    if (!protocolAllowed) {
      return fallback;
    }

    if (!hostnameMatchesAllowed(hostname, allowedHosts)) {
      return fallback;
    }

    return urlObj.toString();
  } catch {
    return fallback;
  }
}
