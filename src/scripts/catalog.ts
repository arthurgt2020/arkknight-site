export interface Item { url: string; title: string; cat: string; label: string; date: string; tags: string[]; pdf?: string; text: string }
let cache: Promise<Item[]> | undefined;
export const loadCatalog = () =>
  (cache ??= fetch('/search-index.json').then((r) => { if (!r.ok) throw new Error(String(r.status)); return r.json(); })
    .catch((e) => { cache = undefined; throw e; }));
export const terms = (q: string) => q.toLowerCase().trim().split(/\s+/).filter(Boolean);

// Small DOM helper: el('a', { href, class }, child, child)
export function el(tag: string, attrs: Record<string, string> = {}, ...kids: (Node | string)[]) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
  e.append(...kids);
  return e;
}
