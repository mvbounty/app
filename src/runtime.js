import fs from 'node:fs';
import { getProgram } from './programs.js';

/** Resolve a program argument: a saved program slug (programs/<slug>.json) or a JSON file path. */
export function loadProgramArg(value) {
  if (!value) throw new Error('program argument is required');
  const saved = getProgram(value);
  if (saved) return saved;
  if (fs.existsSync(value)) {
    try {
      return JSON.parse(fs.readFileSync(value, 'utf8'));
    } catch (err) {
      throw new Error(`invalid program JSON in ${value}: ${err.message}`);
    }
  }
  throw new Error(`program not found: ${value}`);
}
