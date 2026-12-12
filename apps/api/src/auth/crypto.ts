import { randomBytes } from 'node:crypto';
import argon2 from 'argon2';
import { SignJWT, jwtVerify } from 'jose';
import { sha256 } from '@tracea/db';

export const hashPassword = (pw: string) =>
  argon2.hash(pw, { type: argon2.argon2id, memoryCost: 19456, timeCost: 2, parallelism: 1 });
export const verifyPassword = async (hash: string, pw: string) => {
  try {
    return await argon2.verify(hash, pw);
  } catch {
    return false;
  }
};
/** Constant-ish time failure path when the user does not exist. */
let dummy: Promise<string> | null = null;
export const burnPasswordCheck = async (pw: string) =>
  verifyPassword(await (dummy ??= hashPassword(randomToken(16))), pw);

export const randomToken = (bytes = 32) => randomBytes(bytes).toString('base64url');
export const tokenHash = (t: string) => sha256(t);

export interface AccessClaims {
  sub: string; // user id
  tid: string; // tenant id
  role: 'admin' | 'soc_manager' | 'analyst' | 'viewer';
  name: string;
}

export async function signAccess(c: AccessClaims, secret: Uint8Array, issuer: string, ttlSec: number) {
  return new SignJWT({ tid: c.tid, role: c.role, name: c.name })
    .setProtectedHeader({ alg: 'HS256' })
    .setSubject(c.sub)
    .setIssuer(issuer)
    .setAudience('tracea-api')
    .setIssuedAt()
    .setExpirationTime(`${ttlSec}s`)
    .sign(secret);
}

export async function verifyAccess(token: string, secret: Uint8Array, issuer: string): Promise<AccessClaims> {
  const { payload } = await jwtVerify(token, secret, { issuer, audience: 'tracea-api', algorithms: ['HS256'] });
  return {
    sub: String(payload.sub),
    tid: String(payload.tid),
    role: payload.role as AccessClaims['role'],
    name: String(payload.name ?? ''),
  };
}

/** API keys look like `trk_<8 char prefix>_<secret>`; only an argon2id hash of the whole key is stored. */
export function newApiKey() {
  const prefix = randomBytes(6).toString('base64url').slice(0, 8);
  const secret = randomToken(32);
  return { prefix, key: `trk_${prefix}_${secret}` };
}
export function parseApiKey(k: string): { prefix: string } | null {
  const m = /^trk_([A-Za-z0-9_-]{8})_([A-Za-z0-9_-]{30,})$/.exec(k);
  return m ? { prefix: m[1]! } : null;
}
