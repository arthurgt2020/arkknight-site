// Runs after `astro build`: prints every report page to dist/pdf/<name>.pdf with the installed
// Chrome or Edge. If a PDF cannot be made, its button is removed so visitors never hit a dead link,
// and the site still builds.
import { createServer } from 'node:http';
import { mkdir, readFile, readdir, writeFile } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { extname, join, normalize } from 'node:path';
import { chromium } from 'playwright-core';

const DIST = 'dist';
const TYPES = { '.html': 'text/html', '.css': 'text/css', '.js': 'text/javascript', '.svg': 'image/svg+xml', '.json': 'application/json', '.woff2': 'font/woff2', '.woff': 'font/woff' };
const failed = new Set();

const index = JSON.parse(await readFile(join(DIST, 'search-index.json'), 'utf8'));
const jobs = index.filter((d) => d.pdf);
await mkdir(join(DIST, 'pdf'), { recursive: true });

const server = createServer(async (req, res) => {
  const path = normalize(decodeURIComponent(new URL(req.url, 'http://x').pathname));
  const file = join(DIST, path.endsWith('/') || path.endsWith('\\') ? join(path, 'index.html') : path);
  try { const body = await readFile(file); res.writeHead(200, { 'Content-Type': TYPES[extname(file)] ?? 'application/octet-stream' }).end(body); }
  catch { res.writeHead(404).end(); }
});
await new Promise((ok) => server.listen(0, '127.0.0.1', ok));
const base = `http://127.0.0.1:${server.address().port}`;

let browser;
const launch = [{ channel: 'chrome' }, { channel: 'msedge' }, ...(process.env.CHROME_PATH ? [{ executablePath: process.env.CHROME_PATH }] : [])];
for (const opts of launch) if (!browser) browser = await chromium.launch(opts).catch(() => undefined);

if (!browser) {
  console.warn('PDFs: no Chrome or Edge found, so the site is built without PDF buttons.');
  jobs.forEach((d) => failed.add(d.pdf));
} else {
  const queue = [...jobs];
  await Promise.all(Array.from({ length: 4 }, async () => {
    const page = await browser.newPage();
    for (let d; (d = queue.shift());) {
      try {
        await page.goto(base + d.url, { waitUntil: 'load', timeout: 20000 });
        await page.pdf({ path: join(DIST, d.pdf), preferCSSPageSize: true, printBackground: true });
      } catch (e) { console.warn(`PDFs: ${d.url} failed (${e.message.split('\n')[0]})`); failed.add(d.pdf); }
    }
  }));
  await browser.close();
}
server.close();

if (failed.size) {
  for (const d of index) if (failed.has(d.pdf)) delete d.pdf;
  await writeFile(join(DIST, 'search-index.json'), JSON.stringify(index));
  for (const name of await readdir(DIST, { recursive: true })) {
    if (!name.endsWith('.html')) continue;
    const html = await readFile(join(DIST, name), 'utf8');
    const next = html.replace(/<a class="pdf" href="([^"]+)"[^>]*>[^<]*<\/a>/g, (m, href) => (failed.has(href) ? '' : m));
    if (next !== html) await writeFile(join(DIST, name), next);
  }
}
console.log(`PDFs: ${jobs.filter((d) => existsSync(join(DIST, `pdf/${d.url.split('/')[2]}.pdf`))).length} of ${jobs.length} made.`);
