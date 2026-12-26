const KEY = 'ark.studio.favorites';
export let persistent = true;
let saved = new Set<string>();
try { saved = new Set(JSON.parse(localStorage.getItem(KEY) || '[]')); } catch { persistent = false; }

export const bookmarks = () => [...saved].reverse();

export function refresh() {
  document.querySelectorAll('[data-saved-count]').forEach((e) => { e.textContent = 'Bookmarks' + (saved.size ? ` (${saved.size})` : ''); });
  document.querySelectorAll<HTMLElement>('[data-save]').forEach((b) => {
    const on = saved.has(b.dataset.save!);
    b.setAttribute('aria-pressed', String(on));
    b.textContent = on ? '✓ Saved' : 'Bookmark';
    b.title = on ? 'Remove bookmark' : 'Save in this browser';
  });
}

document.addEventListener('click', (e) => {
  const url = (e.target as Element).closest<HTMLElement>('[data-save]')?.dataset.save;
  if (!url) return;
  if (!saved.delete(url)) saved.add(url);
  try { localStorage.setItem(KEY, JSON.stringify([...saved])); } catch { persistent = false; }
  refresh();
  document.dispatchEvent(new Event('bookmarks'));
});
