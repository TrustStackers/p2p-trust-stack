// One-off generator: extract the TSP 1.0 Appendix A test vectors from the
// published specification into test/tsp/vectors/tsp-1.0.json.
//
// Run: node scripts/extract-tsp-vectors.mjs
import { writeFileSync, mkdirSync } from 'node:fs';
import { dirname } from 'node:path';

const SPEC = 'https://raw.githubusercontent.com/trustoverip/tswg-tsp-specification/ccda6b3/spec/spec.md';
const OUT = 'test/tsp/vectors/tsp-1.0.json';

const md = await (await fetch(SPEC)).text();
const lines = md.split('\n');

/** Body of a fenced ```text block that follows the given heading. */
function fencedBlockAfter(heading) {
  const idx = lines.findIndex((l) => l.trim() === heading);
  if (idx < 0) throw new Error(`heading not found: ${heading}`);
  let i = idx;
  while (!lines[i].startsWith('```')) i++;
  const body = [];
  for (i++; !lines[i].startsWith('```'); i++) body.push(lines[i]);
  return body;
}

/** Keys whose value is printed over several lines in the spec's blocks. */
const SECTION_KEYS = new Set(['message', 'payload', 'longForm']);

/** Parse `key value` lines plus multi-line values (message, payload, longForm). */
function parseBlock(body) {
  const out = {};
  let openKey = null;
  for (const raw of body) {
    const line = raw.trim();
    if (!line) continue;
    const tokens = line.split(/\s+/);
    if (tokens.length === 1) {
      // A known section key opens a multi-line value; anything else continues one.
      if (SECTION_KEYS.has(tokens[0])) { openKey = tokens[0]; out[openKey] = ''; }
      else if (openKey) out[openKey] += line;
      else { openKey = tokens[0]; out[openKey] = ''; }
      continue;
    }
    openKey = null;
    out[tokens[0]] = tokens.slice(1).join('');
  }
  return out;
}

function parseIdentifier(name) {
  const out = parseBlock(fencedBlockAfter('`' + name + '`'));
  return out;
}

const doc = {
  source: SPEC,
  tspVersion: '1.0',
  versionString: 'YTSP-BAA',
  identifiers: { alice: parseIdentifier('alice'), bob: parseIdentifier('bob') },
  vectors: {},
};

for (const name of ['direct-signed-only', 'direct-hpke-base', 'control-rfi-direct', 'control-rfa-direct', 'control-rfd']) {
  doc.vectors[name] = parseBlock(fencedBlockAfter('#### ' + name));
}

mkdirSync(dirname(OUT), { recursive: true });
writeFileSync(OUT, JSON.stringify(doc, null, 2) + '\n');
console.log('wrote', OUT);
console.log('alice keys:', Object.keys(doc.identifiers.alice).join(','));
console.log('rfi message length:', doc.vectors['control-rfi-direct'].message.length);
console.log('rfi payload:', doc.vectors['control-rfi-direct'].payload);
