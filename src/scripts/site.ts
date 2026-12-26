// Runs on every page: menu, "/" shortcut, bookmarks, list filter, reading progress and section jump.
import { refresh } from './bookmarks';

refresh();

const menu = document.getElementById('menu')!;
const nav = document.getElementById('nav')!;
const toggle = (open: boolean) => { menu.setAttribute('aria-expanded', String(open)); nav.classList.toggle('open', open); };
menu.addEventListener('click', () => toggle(menu.getAttribute('aria-expanded') !== 'true'));
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape' && nav.classList.contains('open')) { toggle(false); menu.focus(); }
  if (e.key !== '/' || e.ctrlKey || e.metaKey || e.altKey || (e.target as Element).closest('input,textarea,select')) return;
  e.preventDefault();
  const find = document.getElementById('find');
  if (find) find.focus(); else document.querySelector<HTMLAnchorElement>('.utilities a')!.click();
});

const filter = document.querySelector<HTMLInputElement>('[data-filter]');
if (filter) {
  const cards = [...document.querySelectorAll<HTMLElement>('.grid .card')].map((c) => ({ c, text: c.textContent!.toLowerCase() }));
  const run = () => {
    const q = filter.value.toLowerCase().trim();
    let n = 0;
    for (const { c, text } of cards) { c.hidden = !text.includes(q); if (!c.hidden) n++; }
    filter.nextElementSibling!.textContent = n ? `${n} result${n === 1 ? '' : 's'}` : 'No matches';
  };
  filter.addEventListener('input', run);
  run();
}

const article = document.querySelector('[data-report]');
if (article) {
  const meter = document.getElementById('meter')!;
  const progress = () => { meter.style.transform = `scaleX(${Math.min(1, scrollY / Math.max(1, document.documentElement.scrollHeight - innerHeight))})`; };
  addEventListener('scroll', progress, { passive: true });
  progress();

  const headings = [...article.querySelectorAll<HTMLElement>(':scope > h2')];
  if (headings.length > 1) {
    const select = document.createElement('select');
    select.className = 'toc';
    select.setAttribute('aria-label', 'Jump to report section');
    select.add(new Option('Jump to section…', ''));
    headings.forEach((h) => select.add(new Option(h.textContent!, h.id)));
    select.addEventListener('change', () => { document.getElementById(select.value)?.scrollIntoView(); select.selectedIndex = 0; });
    headings[0].before(select);
  }
}
