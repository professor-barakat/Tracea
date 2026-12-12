/**
 * Writes the ATT&CK mapping table to docs/soc/mitre-mapping.csv (SOC-10).
 *   pnpm --filter @tracea/domain mitre:csv
 */
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { mappingCsv, MAPPING_VERSION, MAPPINGS } from '../src/attack/mappings.js';

const path = join(import.meta.dirname, '..', '..', '..', 'docs', 'soc', 'mitre-mapping.csv');
writeFileSync(path, mappingCsv());
console.log(`wrote ${MAPPINGS.length} mappings, version ${MAPPING_VERSION}, to ${path}`);
