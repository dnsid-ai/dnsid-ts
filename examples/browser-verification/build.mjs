import { build } from 'esbuild';
import { createHash } from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('./', import.meta.url));
await mkdir(`${root}dist`, { recursive: true });
const result = await build({
  absWorkingDir: root,
  entryPoints: ['src/main.ts'],
  outfile: 'app.js',
  write: false,
  bundle: true,
  platform: 'browser',
  format: 'esm',
  target: 'es2022',
  tsconfig: '../../tsconfig.json',
  metafile: true,
});
for (const path of Object.keys(result.metafile.inputs)) {
  if (path.includes('/transport/src/')) throw new Error(`Node transport entered the browser bundle: ${path}`);
}
const bundle = result.outputFiles[0].text;
if (/\bBuffer\b|\bprocess\.|\bnode:/.test(bundle)) throw new Error('Node-only code entered the browser bundle');
const script = bundle.replace(/<\/script/gi, '<\\/script');
let html = await readFile(`${root}index.template.html`, 'utf8');
const configPath = `${root}.local/browser-config.json`;
if (existsSync(configPath)) {
  const config = JSON.stringify(JSON.parse(await readFile(configPath, 'utf8'))).replaceAll('<', '\\u003c');
  html = html.replace(/(<script id="config" type="application\/json">)[\s\S]*?(<\/script>)/, (_, start, end) => start + config + end);
}
html = html.replace('<script type="module" src="./app.js"></script>', () => `<script type="module">${script}</script>`)
  .replace('__APP_HASH__', () => createHash('sha256').update(script).digest('base64'));
await writeFile(`${root}dist/index.html`, html);
console.log('Built self-contained dist/index.html without the Node transport.');
