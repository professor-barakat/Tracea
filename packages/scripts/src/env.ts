import { existsSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

/**
 * Read the repository's .env when a tool runs on the host, so the same command works in bash, PowerShell and cmd
 * without exporting variables first. Values already in the environment win (Docker sets its own).
 */
export function loadRootEnv(): void {
  const file = join(dirname(fileURLToPath(import.meta.url)), '..', '..', '..', '.env');
  if (existsSync(file)) process.loadEnvFile(file);
}
