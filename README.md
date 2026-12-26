# arkknight.si

Personal site of **Arthur T.**: portfolio, threat intelligence, threat hunting, blog and the RedKuppi Series.

Built with [Astro](https://astro.build), hosted on GitHub Pages, DNS on Cloudflare.

## Run locally
```bash
npm install
npm run dev      # http://localhost:4321
npm run build    # output in dist/
```

## Add content
Copy a file from `templates/` into the matching folder under `src/content/`, fill in the front matter, and set `draft: false`.

| Section | Folder | Template |
|---|---|---|
| Intel | `src/content/intel/` | `templates/intel.md` |
| Hunting | `src/content/hunts/` | `templates/hunts.md` |
| Blog | `src/content/posts/` | `templates/posts.md` |
| RedKuppi | `src/content/redkuppi/` | `templates/redkuppi.md` |
| Certifications | `src/content/certifications/` | `templates/certification.yaml` |
| Experience / Projects | `src/content/experience/`, `src/content/projects/` | see existing files |

Drafts show in `npm run dev` but are left out of the production build.

## Deploy
Push to `main`. GitHub Actions builds and deploys to Pages (`.github/workflows/deploy.yml`). Pull requests run a build check (`ci.yml`).

## Design and automatic parts

- Colours, type and layout live in `src/styles/global.css`. The logo is `src/components/Logo.astro`.
- `src/lib/catalog.ts` builds one list of all content. The home list, search, report library, ATT&CK explorer and related research all read it, so a new Markdown file appears in each of them.
- Globe pins come from the newest `weekly` report per region. For a new country, add its position to `src/data/countries.ts`.
- `npm run build` also prints every report to `dist/pdf/` with Chrome or Edge (`tools/pdfs.mjs`). Without a browser the site still builds, just without PDF buttons.
- A project whose text starts with `TODO` is listed but has no page. Replace the text and its page appears.
- The Blog link joins the menu once there is a first post.
- A project file can hold a `flow` list, which is drawn as a workflow diagram on its page (`src/components/Flow.astro`).
