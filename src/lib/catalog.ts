// One list of everything on the site. It feeds the home page list, search, the report library,
// the ATT&CK explorer, bookmarks and "Related research", so new files show up in all of them.
import { getCollection } from 'astro:content';
import { fmt, published, shortTitle, weeklyTitle } from '../utils';

export interface Doc {
  url: string;
  title: string;
  cat: string;
  label: string; // "Intel Drop 96", "UAE", "ARTEX"…
  date: string;
  time: number;
  order: number;
  tags: string[];
  pdf?: string;
  body: string;
  summary: string;
}

export const CATS = {
  intel: 'Threat Intel Drop',
  hunting: 'Threat Hunting Drop',
  weekly: 'Threat Landscape',
  research: 'Threat Actor Research',
  redkuppi: 'RedKuppi Series',
  projects: 'Projects',
  about: 'About',
};
export const REPORT_CATS = [CATS.intel, CATS.hunting, CATS.weekly, CATS.research];

const plain = (md = '') =>
  md.replace(/\]\([^)]*\)/g, ' ').replace(/[#*`>|[\]_]+/g, ' ').replace(/\s+/g, ' ').trim();

// A project whose text is still a TODO is listed, but gets no page of its own.
export const hasPage = (p: any) => !!p.body?.trim() && !/^TODO\b/.test(p.body.trim());

let cache: Promise<Doc[]> | undefined;
export const getCatalog = () => (cache && import.meta.env.PROD ? cache : (cache = build()));

async function build(): Promise<Doc[]> {
  const [intel, hunts, weekly, research, episodes, projects, experience, certs] = await Promise.all([
    getCollection('intel', published), getCollection('hunts', published), getCollection('weekly', published),
    getCollection('research', published), getCollection('redkuppi', published), getCollection('projects'),
    getCollection('experience'), getCollection('certifications'),
  ]);
  const report = (dir: 'intel' | 'hunting' | 'weekly' | 'research', e: any, title: string, label: string, summary: string): Doc => ({
    url: `/${dir}/${e.id}/`, title, cat: CATS[dir], label, date: fmt(e.data.date), time: +e.data.date,
    order: e.data.drop ?? 0, tags: e.data.attack ?? [], pdf: `/pdf/${e.id}.pdf`, summary,
    body: plain([e.data.title, summary, e.data.actor, ...(e.data.languages ?? []), e.body].filter(Boolean).join(' ')),
  });
  const docs: Doc[] = [
    ...intel.map((e) => report('intel', e, shortTitle(e.data.title), e.data.drop ? `Intel Drop ${e.data.drop}` : 'Intel', e.data.summary)),
    ...hunts.map((e) => report('hunting', e, shortTitle(e.data.title), e.data.drop ? `Hunt Drop ${e.data.drop}` : 'Hunt', e.data.hypothesis)),
    ...weekly.map((e) => report('weekly', e, weeklyTitle(e.data.title), e.data.region, e.data.summary)),
    ...research.map((e) => report('research', e, e.data.title, e.data.actor, e.data.summary)),
    ...episodes.map((e): Doc => ({
      url: `/redkuppi/${e.id}/`, title: e.data.title, cat: CATS.redkuppi, label: e.data.series, date: fmt(e.data.publishDate),
      time: +e.data.publishDate, order: e.data.episode, tags: [], summary: e.data.summary,
      body: plain([e.data.title, e.data.summary, ...e.data.tags, e.body].join(' ')),
    })),
    ...projects.filter(hasPage).map((e): Doc => ({
      url: `/projects/${e.id}/`, title: e.data.title, cat: CATS.projects, label: 'Project', date: '', time: +e.data.date,
      order: 0, tags: [], summary: e.data.summary, body: plain([e.data.title, e.data.summary, ...e.data.stack, ...e.data.flow.flatMap((b) => b.items.map((i) => `${i.title} ${i.text ?? ''}`)), e.body].join(' ')),
    })),
    {
      url: '/projects/', title: 'Projects', cat: CATS.projects, label: 'Projects', date: '', time: 1, order: 0, tags: [], summary: '',
      body: plain(projects.flatMap((p) => [p.data.title, p.data.summary, ...p.data.stack]).join(' ')),
    },
    {
      url: '/about/', title: 'About Arthur T.', cat: CATS.about, label: 'About', date: '', time: 0, order: 0, tags: [], summary: '',
      body: plain([...experience.flatMap((e) => [e.data.role, e.data.company, e.data.summary ?? '', ...e.data.highlights]), ...certs.map((c) => `${c.data.name} ${c.data.issuer}`)].join(' ')),
    },
  ];
  return docs.sort((a, b) => b.time - a.time || a.cat.localeCompare(b.cat) || b.order - a.order);
}

// Related = shared ATT&CK techniques (1 point each) plus shared distinctive words (20 each).
// A word is distinctive when both reports use it in their title or summary and few reports mention it at all.
const COMMON = new Set('about after becomes central eight forged joint phone stopped suspended attack attacks before behind being campaign critical cyber exploited fixed flaw from hackers hidden hunting inside into threat through using week weekly with without which their there these those under until where while your'.split(' '));
const words = (d: Doc) => new Set((`${d.title} ${d.summary}`.toLowerCase().match(/[a-z][a-z0-9]{4,}/g) ?? []).filter((w) => !COMMON.has(w)));

export async function getRelated(url: string, max = 3) {
  const docs = (await getCatalog()).filter((d) => REPORT_CATS.includes(d.cat) && d.cat !== CATS.weekly);
  const me = docs.find((d) => d.url === url);
  if (!me) return [];
  const all = docs.map((d) => ({ d, w: words(d) }));
  const mentions = (w: string) => docs.filter((d) => d.body.toLowerCase().includes(w)).length;
  const mine = [...words(me)].filter((w) => mentions(w) <= 7);
  return all
    .filter((x) => x.d.url !== url)
    .map(({ d, w }) => {
      const shared = [...mine.filter((x) => w.has(x)), ...me.tags.filter((t) => d.tags.includes(t))];
      return { doc: d, why: shared.slice(0, 3).join(', '), score: shared.reduce((n, x) => n + (/^T\d{4}/.test(x) ? 1 : 20), 0) };
    })
    .filter((x) => x.score > 0)
    .sort((a, b) => b.score - a.score || b.doc.time - a.doc.time)
    .slice(0, max);
}
