import {cp, mkdir, readFile, rm, writeFile} from 'node:fs/promises';
import {execFileSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
const source = new URL('./logban/', import.meta.url);
const target = new URL('../internal/webui/assets/', import.meta.url);
const index = new URL('./logban/index.html', import.meta.url);
const targetIndex = new URL('../internal/webui/assets/index.html', import.meta.url);
function buildVersion() {
  if (process.env.LOGBAN_VERSION) return process.env.LOGBAN_VERSION;
  try {
    return execFileSync('git', ['describe', '--tags', '--always', '--dirty'], {
      cwd: fileURLToPath(new URL('../', import.meta.url)), encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
  } catch {
    return 'dev';
  }
}
const version = buildVersion();
await rm(target, {recursive:true, force:true});
await mkdir(target, {recursive:true});
await cp(source, target, {recursive:true});
const html = await readFile(index, 'utf8');
await writeFile(targetIndex, html.replaceAll('{{LOGBAN_VERSION}}', version));
console.log(`Built LogBan UI ${version}:`, fileURLToPath(target));
