// Search, report library, ATT&CK explorer and bookmarks share one finder.
import { el, loadCatalog, terms, type Item } from './catalog';
import { bookmarks, persistent, refresh } from './bookmarks';

const target = document.getElementById('tool')!;
const kind = target.dataset.tool!;
const button = (text: string, fn: () => void) => { const b = el('button', { type: 'button' }, text); b.addEventListener('click', fn); return b; };

function result(d: Item) {
  const actions = el('div', { class: 'actions' }, el('button', { type: 'button', 'data-save': d.url }));
  if (d.pdf) actions.append(el('a', { class: 'pdf', href: d.pdf, download: '', 'aria-label': `Download PDF: ${d.title}` }, 'PDF ↓'));
  return el('div', { class: 'result' },
    el('a', { href: d.url }, el('span', { class: 'meta' }, [d.label === d.cat ? d.cat : `${d.cat} · ${d.label}`, d.date].filter(Boolean).join(' · ')), el('strong', {}, d.title)), actions);
}

function start(catalog: Item[]) {
  const tagged = catalog.filter((d) => d.tags.length);
  const reports = catalog.filter((d) => d.cat.startsWith('Threat'));
  const isTech = kind === 'techniques', isSaved = kind === 'saved', isSearch = kind === 'search';
  const source = () => isSaved ? bookmarks().map((u) => catalog.find((d) => d.url === u)).filter((d) => !!d)
    : isSearch ? catalog : isTech ? tagged : reports;
  const counts: Record<string, number> = {};
  for (const d of tagged) for (const t of d.tags) counts[t] = (counts[t] || 0) + 1;
  const techniques = Object.keys(counts).sort((a, b) => counts[b] - counts[a] || a.localeCompare(b));

  const lead = isTech ? `${techniques.length} distinct technique IDs across ${tagged.length} tagged reports. Select an ID to see its reports.`
    : isSaved ? (persistent ? 'Saved in this browser on this device.' : 'Storage is unavailable. Bookmarks last until you leave this page.')
    : isSearch ? 'Search reports, projects, videos and experience by title or full text.'
    : `${reports.length} published reports. Open a title to read it here, or download the PDF.`;

  const find = el('input', { type: 'search', id: 'find', autocomplete: 'off', placeholder: 'Title, topic or technique' }) as HTMLInputElement;
  const scope = el('select', { id: 'scope' }) as HTMLSelectElement;
  scope.add(new Option('All collections', ''));
  for (const c of new Set((isSaved ? catalog : source()).map((d) => d.cat))) scope.add(new Option(c, c));
  const ids = el('div', { id: 'ids' }), status = el('div', { id: 'quantity', role: 'status' }), out = el('div', {});
  target.replaceChildren(el('p', { class: 'lead' }, lead),
    el('div', { class: 'finder' }, el('label', {}, 'Search', find), el('label', {}, 'Collection', scope)), ids, status, out);

  let tech = '', expanded = false, limit = 18;
  function draw() {
    const q = terms(find.value);
    const docs = source();
    let matches = docs.filter((d) => (!scope.value || scope.value === d.cat) && q.every((w) => d.text.includes(w)));
    if (q.length) {
      const inTitle = (d: Item) => Number(q.every((w) => d.title.toLowerCase().includes(w)));
      matches.sort((a, b) => inTitle(b) - inTitle(a));
    }
    if (isTech) {
      const all = techniques.filter((t) => matches.some((d) => d.tags.includes(t)));
      ids.replaceChildren(...all.slice(0, expanded ? all.length : 12).map((t) => {
        const b = button(`${t} · ${matches.filter((d) => d.tags.includes(t)).length}`, () => { tech = tech === t ? '' : t; limit = 18; draw(); });
        b.setAttribute('aria-pressed', String(tech === t));
        return b;
      }));
      if (all.length > 12) ids.append(button(expanded ? 'Show fewer' : `All ${all.length} IDs`, () => { expanded = !expanded; draw(); }));
      if (tech) {
        matches = matches.filter((d) => d.tags.includes(tech));
        ids.append(button(`Clear ${tech} ×`, () => { tech = ''; draw(); }),
          el('a', { href: `https://attack.mitre.org/techniques/${tech.replace('.', '/')}/`, target: '_blank', rel: 'noopener' }, `MITRE ${tech} ↗`));
      }
    }
    status.textContent = `${matches.length} result${matches.length === 1 ? '' : 's'}`;
    out.replaceChildren(...matches.slice(0, limit).map(result));
    if (matches.length > limit) out.append(button('Show more ↓', () => { limit += 24; draw(); }));
    if (!matches.length) {
      if (isSaved && !docs.length) out.append(el('p', {}, 'No bookmarks yet. Choose Bookmark on a report to keep it here. ', el('a', { href: '/library/' }, 'Browse reports →')));
      else out.append(button('Clear filters', () => { find.value = ''; scope.value = ''; tech = ''; draw(); }));
    }
    refresh();
  }
  const reset = () => { limit = 18; tech = ''; draw(); };
  find.addEventListener('input', reset);
  scope.addEventListener('change', reset);
  if (isSaved) document.addEventListener('bookmarks', draw);
  draw();
  if (isSearch) find.focus({ preventScroll: true });
}

function load() {
  loadCatalog().then(start).catch(() => target.replaceChildren(el('p', { class: 'lead' }, 'The report list did not load. Check your connection, then try again.'), button('Try again', load)));
}
load();
