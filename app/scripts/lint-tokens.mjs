// npm run lint: fail when a stylesheet or component uses a literal size, color, radius,
// duration or curve instead of a design token.
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { lintProject } from './token-lint.mjs';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const problems = lintProject(root);

if (problems.length) {
  for (const p of problems) console.error(`${p.file}:${p.line}  ${p.message}`);
  console.error(`\ntoken lint: ${problems.length} problem(s)`);
  process.exit(1);
}
console.log('token lint: ok');
