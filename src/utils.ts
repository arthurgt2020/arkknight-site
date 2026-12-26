export const fmt = (d: Date) =>
  d.toLocaleDateString('en-GB', { timeZone: 'UTC', year: 'numeric', month: 'short', day: 'numeric' });
export const fmtMonth = (d: Date) =>
  d.toLocaleDateString('en-GB', { timeZone: 'UTC', year: 'numeric', month: 'short' });
export const published = <T extends { data: { draft?: boolean } }>(e: T) =>
  import.meta.env.DEV || !e.data.draft;

// Newest first: by drop number when both have one, otherwise by date.
export const byDropDesc = (a: any, b: any) =>
  (b.data.drop ?? 0) - (a.data.drop ?? 0) || +b.data.date - +a.data.date;

// YouTube video id from a Shorts, watch or youtu.be link (RedKuppi thumbnails and embeds).
export const youtubeId = (url?: string) =>
  url?.match(/(?:shorts\/|v=|youtu\.be\/|embed\/)([\w-]{11})/)?.[1];

// "Intel Drop 96 | Card skimmers…" → "Card skimmers…". Weekly titles keep the part before the bar.
export const shortTitle = (title: string) => title.split(' | ').pop()!;
export const weeklyTitle = (title: string) => title.split(' | ')[0];

export const PROJECT_STATUS = { active: 'In progress', completed: 'Completed', planned: 'Planned' };

export const seriesLabel = (d: { series: string; seriesNo?: number }) => (d.seriesNo ? `${d.series} #${d.seriesNo}` : d.series);
