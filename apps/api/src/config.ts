export interface ApiConfig {
  port: number;
  host: string;
  jwtSecret: Uint8Array;
  jwtIssuer: string;
  accessTtlSec: number;
  refreshTtlSec: number;
  corsOrigins: string[];
  maxBodyBytes: number;
  loginMaxFailures: number;
  loginLockMinutes: number;
  /** Requests per minute per client for routes without their own limit. */
  rateLimitPerMin: number;
  env: Record<string, string | undefined>;
}

export function loadConfig(env: Record<string, string | undefined> = process.env): ApiConfig {
  const secret = env.JWT_SECRET ?? '';
  if (secret.length < 32 || secret.startsWith('CHANGE_ME')) {
    if (env.NODE_ENV === 'production')
      throw new Error('JWT_SECRET must be set to a random value of at least 32 characters');
  }
  return {
    port: Number(env.API_PORT ?? 3000),
    host: env.API_HOST ?? '0.0.0.0',
    jwtSecret: new TextEncoder().encode(secret.length >= 32 ? secret : 'dev-only-secret-dev-only-secret-dev-only'),
    jwtIssuer: 'tracea',
    accessTtlSec: Number(env.ACCESS_TOKEN_TTL_SEC ?? 900),
    refreshTtlSec: Number(env.REFRESH_TOKEN_TTL_SEC ?? 7 * 24 * 3600),
    corsOrigins: (env.CORS_ORIGINS ?? 'http://localhost:5173')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean),
    maxBodyBytes: Number(env.MAX_BODY_BYTES ?? 5 * 1024 * 1024),
    loginMaxFailures: 5,
    loginLockMinutes: 15,
    rateLimitPerMin: Number(env.RATE_LIMIT_PER_MIN ?? 300),
    env,
  };
}
