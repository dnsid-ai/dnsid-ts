import { build } from 'esbuild';
import { createHash } from 'node:crypto';
import { mkdir, readFile, writeFile } from 'node:fs/promises';

const root = new URL('./', import.meta.url).pathname;
const result = await build({
  absWorkingDir: root, entryPoints: ['src/main.ts'], bundle: true, write: false,
  platform: 'browser', format: 'esm', target: 'es2022', tsconfig: '../../tsconfig.json', metafile: true,
});
const script = result.outputFiles[0].text.replace(/<\/script/gi, '<\\/script');
// Browser platform resolution rejects Node built-ins; check imports, not optional Buffer feature detection in CBOR code.
if (Object.values(result.metafile.outputs).some(output => output.imports.length > 0)) {
  throw new Error('Unexpected external import in the self-contained browser bundle');
}
const html = (await readFile(`${root}index.template.html`, 'utf8'))
  .replace('<script type="module" src="./app.js"></script>', () => `<script type="module">${script}</script>`)
  .replace('__APP_HASH__', () => createHash('sha256').update(script).digest('base64'));
await mkdir(`${root}dist`, { recursive: true });
await writeFile(`${root}dist/index.html`, html);
console.log('Built dist/index.html');
