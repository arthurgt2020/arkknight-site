import land from '../data/land.json';
import { el, loadCatalog, terms, type Item } from './catalog';

/* Latest research: search and category filters. The full list loads on first use. */
const input = document.getElementById('report-search') as HTMLInputElement;
const filters = document.getElementById('report-filters')!;
const list = document.getElementById('report-list')!;
const initial = [...list.children];
let cat = '';

const row = (d: Item) => el('a', { class: 'row', href: d.url }, el('time', {}, d.date), el('span', { class: 'tag' }, d.cat), el('strong', {}, d.title), el('i', { 'aria-hidden': 'true' }, '↗'));
async function render() {
  filters.querySelectorAll<HTMLElement>('button').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.cat === cat)));
  if (!cat && !input.value.trim()) return list.replaceChildren(...initial);
  let docs: Item[];
  try { docs = await loadCatalog(); } catch { return list.replaceChildren(el('p', {}, 'The report list did not load. Check your connection and try again.')); }
  const q = terms(input.value);
  if (!cat && !q.length) return list.replaceChildren(...initial);
  const hits = docs.filter((d) => d.cat.startsWith('Threat') && (!cat || d.cat === cat) && q.every((w) => d.text.includes(w)));
  const shown = hits.slice(0, 12).map(row);
  if (hits.length > 12) shown.push(el('p', { class: 'meta' }, `Showing 12 of ${hits.length}. `, el('a', { href: '/library/' }, 'See them all in the report library →')));
  if (!hits.length) {
    const clear = el('button', { type: 'button' }, 'Clear filters');
    clear.addEventListener('click', () => { cat = ''; input.value = ''; render(); });
    shown.push(el('p', {}, 'No matching reports. ', clear));
  }
  list.replaceChildren(...shown);
}
filters.addEventListener('click', (e) => {
  const b = (e.target as Element).closest<HTMLElement>('button');
  if (b) { cat = b.dataset.cat!; render(); }
});
input.addEventListener('input', render);

/* Globe */
const atlas = document.getElementById('atlas');
if (atlas) {
  const sites: { name: string; lon: number; lat: number; url: string; date: string }[] = JSON.parse(atlas.dataset.pins!);
  const canvas = atlas.querySelector('canvas')!, ctx = canvas.getContext('2d')!, box = canvas.parentElement!;
  const link = atlas.querySelector<HTMLAnchorElement>('#country')!;
  const reduce = matchMedia('(prefers-reduced-motion: reduce)');
  const rad = Math.PI / 180;

  // land.json: one row per degree of latitude, [lat, start, length, start, length, …]; spacing widens towards the poles.
  const points: number[][] = [];
  for (const [lat, ...runs] of land as number[][]) {
    const y = lat * rad, step = 1.13 / Math.cos(y);
    for (let r = 0; r < runs.length; r += 2) for (let k = runs[r]; k < runs[r] + runs[r + 1]; k++) {
      const x = k * step * rad;
      points.push([Math.cos(y) * Math.sin(x), Math.sin(y), Math.cos(y) * Math.cos(x)]);
    }
  }

  let index = 0, lon = sites[0].lon, lat = sites[0].lat, frame = 0;
  ctx.scale(2, 2);
  const pins = sites.map((s, i) => {
    const b = el('button', { type: 'button', class: 'pin', title: s.name, 'aria-label': `Select ${s.name}` });
    b.addEventListener('click', () => select(i));
    box.append(b);
    return b;
  });

  function paint() {
    const a = lon * rad, b = lat * rad, A = Math.sin(a), B = Math.cos(a), C = Math.sin(b), D = Math.cos(b);
    const project = (x: number, y: number) => {
      x = x * rad - a; y *= rad;
      const z = Math.cos(y) * Math.cos(x);
      return [200 * Math.cos(y) * Math.sin(x), 200 * (C * z - D * Math.sin(y)), D * z + C * Math.sin(y)];
    };
    ctx.clearRect(0, 0, 540, 450);
    ctx.save();
    ctx.translate(270, 225);
    const g = ctx.createRadialGradient(55, -25, 60, 0, 0, 203);
    g.addColorStop(0, '#160d12'); g.addColorStop(.93, '#260e14'); g.addColorStop(1, '#53131e');
    ctx.beginPath(); ctx.arc(0, 0, 201, 0, 7); ctx.fillStyle = g; ctx.fill();
    ctx.strokeStyle = '#ff495974'; ctx.lineWidth = 1; ctx.stroke();
    ctx.beginPath(); ctx.arc(0, 0, 214, 0, 7); ctx.setLineDash([1, 6]); ctx.stroke(); ctx.setLineDash([]);
    ctx.strokeStyle = '#ff9f9f20'; ctx.lineWidth = .65;
    for (let j = -180; j < 180; j += 15) for (const parallel of [false, true]) {
      if (parallel && Math.abs(j) >= 90) continue;
      const end = parallel ? 180 : 90;
      let visible = false;
      ctx.beginPath();
      for (let t = -end; t <= end; t += 2) {
        const [x, y, z] = parallel ? project(t, j) : project(j, t);
        if (z >= 0) visible ? ctx.lineTo(x, y) : ctx.moveTo(x, y);
        visible = z >= 0;
      }
      ctx.stroke();
    }
    ctx.fillStyle = '#ff4656';
    for (const [x, y, z] of points) {
      const depth = z * B + x * A, f = D * depth + C * y;
      if (f < 0) continue;
      const size = .43 + .81 * f;
      ctx.fillRect(200 * (x * B - z * A) - size, 200 * (C * depth - D * y) - size, size * 2, size * 2);
    }
    ctx.restore();
    pins.forEach((pin, i) => {
      const [x, y, z] = project(sites[i].lon, sites[i].lat);
      pin.hidden = z < .03;
      pin.style.left = (270 + x) / 5.4 + '%';
      pin.style.top = (225 + y) / 4.5 + '%';
      pin.setAttribute('aria-pressed', String(i === index));
    });
  }

  function select(i: number) {
    index = (i + sites.length) % sites.length;
    const s = sites[index];
    link.href = s.url;
    link.replaceChildren(el('span', {}, `Country report · ${s.date}`), `${s.name} ↗`);
    cancelAnimationFrame(frame);
    const from = [lon, lat], turn = ((s.lon - lon + 540) % 360) - 180, start = performance.now();
    const tick = (t: number) => {
      const k = reduce.matches ? 1 : 1 - Math.pow(1 - Math.min(1, Math.max(0, t - start) / 620), 3);
      lon = from[0] + turn * k; lat = from[1] + (s.lat - from[1]) * k;
      paint();
      if (k < 1) frame = requestAnimationFrame(tick);
    };
    tick(start);
  }
  atlas.querySelectorAll<HTMLElement>('[data-step]').forEach((b) => b.addEventListener('click', () => select(index + Number(b.dataset.step))));

  let origin: number | null = null;
  canvas.addEventListener('pointerdown', (e) => { origin = e.clientX; canvas.setPointerCapture(e.pointerId); });
  canvas.addEventListener('pointercancel', () => { origin = null; });
  canvas.addEventListener('pointerup', (e) => {
    if (origin !== null && Math.abs(e.clientX - origin) > 28) select(index + (e.clientX < origin ? 1 : -1));
    origin = null;
  });
  select(0);
}
