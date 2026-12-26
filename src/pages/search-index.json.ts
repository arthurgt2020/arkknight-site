import type { APIRoute } from 'astro';
import { getCatalog } from '../lib/catalog';

// Loaded only by the search, library, ATT&CK, bookmarks and home list scripts.
export const GET: APIRoute = async () =>
  new Response(JSON.stringify((await getCatalog()).map(({ url, title, cat, label, date, tags, pdf, body }) =>
    ({ url, title, cat, label, date, tags, pdf, text: `${title} ${label} ${cat} ${tags.join(' ')} ${body}`.toLowerCase() }))),
    { headers: { 'Content-Type': 'application/json' } });
