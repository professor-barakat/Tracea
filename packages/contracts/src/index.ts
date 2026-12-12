import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { Ajv2020 as Ajv2020Class } from 'ajv/dist/2020.js';
import type { ErrorObject, ValidateFunction } from 'ajv';

export * from './types.js';

const require = createRequire(import.meta.url);
// Ajv ships CommonJS; load the 2020-12 build explicitly.
const Ajv2020 = (require('ajv/dist/2020.js') as { default: typeof Ajv2020Class }).default;
const addFormats = (require('ajv-formats') as { default: (a: Ajv2020Class) => unknown }).default;

export const SCHEMA_NAMES = [
  'ingestion-envelope.v1',
  'normalized-event.v1',
  'graph-projection-command.v1',
  'ai-analyze-request.v1',
  'ai-analyze-response.v1',
] as const;
export type SchemaName = (typeof SCHEMA_NAMES)[number];

export const schemaDir = join(dirname(fileURLToPath(import.meta.url)), '..', 'schemas');

export function loadSchema(name: SchemaName): Record<string, unknown> {
  return JSON.parse(readFileSync(join(schemaDir, `${name}.json`), 'utf8')) as Record<string, unknown>;
}

const ajv = new Ajv2020({ allErrors: true, strict: false });
addFormats(ajv);
const cache = new Map<SchemaName, ValidateFunction>();

function compiled(name: SchemaName): ValidateFunction {
  const hit = cache.get(name);
  if (hit) return hit;
  const fn = ajv.compile(loadSchema(name));
  cache.set(name, fn);
  return fn;
}

export interface ValidationIssue {
  path: string;
  message: string;
}
export type ValidationResult<T> = { ok: true; value: T } | { ok: false; issues: ValidationIssue[] };

function toIssues(errors: ErrorObject[] | null | undefined): ValidationIssue[] {
  return (errors ?? []).map((e) => ({
    path: e.instancePath || '/',
    message: `${e.keyword}: ${e.message ?? 'invalid'}`,
  }));
}

export function validate<T>(name: SchemaName, data: unknown): ValidationResult<T> {
  const fn = compiled(name);
  return fn(data) ? { ok: true, value: data as T } : { ok: false, issues: toIssues(fn.errors) };
}

export function assertValid<T>(name: SchemaName, data: unknown): T {
  const r = validate<T>(name, data);
  if (!r.ok) {
    throw new ContractError(name, r.issues);
  }
  return r.value;
}

export class ContractError extends Error {
  constructor(
    public readonly schema: SchemaName,
    public readonly issues: ValidationIssue[],
  ) {
    super(`${schema} validation failed: ${issues.map((i) => `${i.path} ${i.message}`).join('; ')}`);
    this.name = 'ContractError';
  }
}
