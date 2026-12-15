// Bundles src/main.ts into one self-contained dist/index.html that opens from file://.
import { build } from 'esbuild';
import { createHash } from 'node:crypto';
import { mkdir, readFile, writeFile } from 'node:fs/promises';

const root = new URL('./', import.meta.url).pathname;
const result = await build({
  absWorkingDir: root, entryPoints: ['src/main.ts'], bundle: true, write: false,
  platform: 'browser', format: 'esm', target: 'es2022', tsconfig: '../../tsconfig.json',
  // Strip dependency comments without renaming the globals checked below.
  minifyWhitespace: true, legalComments: 'none',
});
const script = result.outputFiles[0].text.replace(/<\/script/gi, '<\\/script');
// The point of the example: the browser bundle carries no Node transport or Node built-ins.
if (/\bBuffer\b|\bprocess\.|\bnode:/.test(script)) throw new Error('Node-only code entered the browser bundle');
const html = (await readFile(`${root}index.template.html`, 'utf8'))
  .replace('<script type="module" src="./app.js"></script>', () => `<script type="module">${script}</script>`)
  .replace('__APP_HASH__', () => createHash('sha256').update(script).digest('base64'));
await mkdir(`${root}dist`, { recursive: true });
await writeFile(`${root}dist/index.html`, html);
console.log('Built dist/index.html');
